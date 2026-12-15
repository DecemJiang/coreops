// 文件名: registry_test.go
// 描述: 节点注册令牌与证书签发的集成测试，未配置 TEST_DATABASE_URL 时跳过
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/db"
)

// integrationPool 连接测试库并保证迁移就绪，未配置时跳过
func integrationPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

// insertSite 插入一个测试站点，返回主键
func insertSite(t *testing.T, pool *pgxpool.Pool, name string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(),
		`insert into sites (name) values ($1) returning id`, name,
	).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// testCSR 生成 P-256 私钥与 PEM 编码的 CSR
func testCSR(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// TestRegistrationTokenIsSingleUse 校验同一注册令牌只能换发一次证书
func TestRegistrationTokenIsSingleUse(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	reg := NewRegistry(pool, ca, audit.New(pool))
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	siteID := insertSite(t, pool, "令牌站点-"+suffix)

	nodeID, token, err := reg.CreateNodeWithToken(ctx, siteID, "令牌节点-"+suffix)
	if err != nil {
		t.Fatalf("CreateNodeWithToken: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from nodes where id = $1`, nodeID)
		pool.Exec(context.Background(), `delete from sites where id = $1`, siteID)
	})
	if token == "" {
		t.Fatal("注册令牌为空")
	}

	encKey := "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----"
	if _, _, err := reg.Enroll(ctx, token, testCSR(t), encKey); err != nil {
		t.Fatalf("首次 Enroll: %v", err)
	}
	if _, _, err := reg.Enroll(ctx, token, testCSR(t), encKey); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("二次 Enroll 错误 = %v, 期望 ErrTokenUsed", err)
	}
}

// TestEnrollStoresEncryptionPublicKey 校验注册后节点的加密公钥与证书指纹已落库
func TestEnrollStoresEncryptionPublicKey(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	reg := NewRegistry(pool, ca, audit.New(pool))
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	siteID := insertSite(t, pool, "公钥站点-"+suffix)

	nodeID, token, err := reg.CreateNodeWithToken(ctx, siteID, "公钥节点-"+suffix)
	if err != nil {
		t.Fatalf("CreateNodeWithToken: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from nodes where id = $1`, nodeID)
		pool.Exec(context.Background(), `delete from sites where id = $1`, siteID)
	})

	encKey := "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----"
	_, certPEM, err := reg.Enroll(ctx, token, testCSR(t), encKey)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cert_pem 不是合法 PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	wantFingerprint := hex.EncodeToString(sum[:])

	var (
		gotKey  string
		gotFP   string
		gotStat string
	)
	if err := pool.QueryRow(ctx,
		`select enc_public_key, cert_fingerprint, status from nodes where id = $1`, nodeID,
	).Scan(&gotKey, &gotFP, &gotStat); err != nil {
		t.Fatal(err)
	}
	if gotKey != encKey {
		t.Fatalf("enc_public_key = %q, 期望 %q", gotKey, encKey)
	}
	if gotFP != wantFingerprint {
		t.Fatalf("cert_fingerprint = %q, 期望 %q", gotFP, wantFingerprint)
	}
	if gotStat != "pending" {
		t.Fatalf("status = %q, 期望 pending", gotStat)
	}
}

// TestEnrollWritesAuditEntry 校验注册成功时在同一事务内写入 node.enroll 审计，且详情不含令牌或公钥
func TestEnrollWritesAuditEntry(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	reg := NewRegistry(pool, ca, audit.New(pool))
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	siteID := insertSite(t, pool, "审计节点站点-"+suffix)
	nodeName := "审计节点-" + suffix

	nodeID, token, err := reg.CreateNodeWithToken(ctx, siteID, nodeName)
	if err != nil {
		t.Fatalf("CreateNodeWithToken: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from nodes where id = $1`, nodeID)
		pool.Exec(context.Background(), `delete from sites where id = $1`, siteID)
	})

	encKey := "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----"
	if _, _, err := reg.Enroll(ctx, token, testCSR(t), encKey); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	var (
		actor      *uuid.UUID
		action     string
		targetType string
		targetID   string
		detail     []byte
	)
	if err := pool.QueryRow(ctx,
		`select actor_id, action, target_type, target_id, detail
		 from audit_logs where action = 'node.enroll' and target_id = $1 order by id desc limit 1`,
		nodeID.String(),
	).Scan(&actor, &action, &targetType, &targetID, &detail); err != nil {
		t.Fatalf("查询注册审计: %v", err)
	}
	if actor != nil {
		t.Fatalf("actor_id = %v, 期望 NULL", actor)
	}
	if targetType != "node" || targetID != nodeID.String() {
		t.Fatalf("审计目标 = %s/%s, 期望 node/%s", targetType, targetID, nodeID)
	}
	var fields map[string]any
	if err := json.Unmarshal(detail, &fields); err != nil {
		t.Fatalf("解析审计详情: %v", err)
	}
	if fields["name"] != nodeName {
		t.Fatalf("审计详情 name = %v, 期望 %q", fields["name"], nodeName)
	}
	if fp, _ := fields["fingerprint"].(string); fp == "" {
		t.Fatal("审计详情缺少 fingerprint")
	}
	raw := string(detail)
	if strings.Contains(raw, token) || strings.Contains(raw, encKey) {
		t.Fatal("审计详情不应包含注册令牌或公钥")
	}
}

// insertEmptyNode 插入一个未登记证书指纹的测试节点，返回主键
func insertEmptyNode(t *testing.T, pool *pgxpool.Pool, name string) uuid.UUID {
	t.Helper()
	siteID := insertSite(t, pool, name+"站点")
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(),
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, name,
	).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		// 审计记录不删除，避免破坏审计哈希链
		pool.Exec(b, `delete from nodes where id = $1`, id)
		pool.Exec(b, `delete from sites where id = $1`, siteID)
	})
	return id
}

// TestSetCertFingerprintWritesAudit 校验首次固定证书指纹与 node.fingerprint_pin 审计同事务落库
func TestSetCertFingerprintWritesAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	nodeID := insertEmptyNode(t, pool, "指纹审计节点")
	reg := NewRegistry(pool, ca, audit.New(pool))
	const fp = "abc123"

	if err := reg.SetCertFingerprint(ctx, nodeID, fp); err != nil {
		t.Fatalf("SetCertFingerprint: %v", err)
	}
	var gotFP string
	if err := pool.QueryRow(ctx, `select cert_fingerprint from nodes where id = $1`, nodeID).Scan(&gotFP); err != nil {
		t.Fatal(err)
	}
	if gotFP != fp {
		t.Fatalf("cert_fingerprint = %q, 期望 %q", gotFP, fp)
	}

	var detail []byte
	if err := pool.QueryRow(ctx,
		`select detail from audit_logs where action = 'node.fingerprint_pin' and target_id = $1 order by id desc limit 1`,
		nodeID.String(),
	).Scan(&detail); err != nil {
		t.Fatalf("查询指纹审计: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(detail, &fields); err != nil {
		t.Fatalf("解析审计详情: %v", err)
	}
	if fields["node_id"] != nodeID.String() || fields["fingerprint"] != fp {
		t.Fatalf("审计详情 = %v, 期望 node_id=%s fingerprint=%s", fields, nodeID, fp)
	}
}

// TestSetCertFingerprintAbortsWhenAuditFails 校验审计不可用时指纹不落库
func TestSetCertFingerprintAbortsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	nodeID := insertEmptyNode(t, pool, "指纹审计失败节点")
	broken := NewRegistry(pool, ca, nil)

	if err := broken.SetCertFingerprint(ctx, nodeID, "abc123"); err == nil {
		t.Fatal("审计不可用时固定指纹应失败")
	}
	var gotFP string
	if err := pool.QueryRow(ctx, `select cert_fingerprint from nodes where id = $1`, nodeID).Scan(&gotFP); err != nil {
		t.Fatal(err)
	}
	if gotFP != "" {
		t.Fatalf("审计失败后 cert_fingerprint = %q, 期望为空", gotFP)
	}
}

// TestSetCertFingerprintRejectsMismatch 校验已固定其他指纹时条件更新失败且返回 ErrFingerprintMismatch
func TestSetCertFingerprintRejectsMismatch(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	nodeID := insertEmptyNode(t, pool, "指纹冲突节点")
	reg := NewRegistry(pool, ca, audit.New(pool))

	if err := reg.SetCertFingerprint(ctx, nodeID, "fp-a"); err != nil {
		t.Fatalf("首次固定指纹: %v", err)
	}
	if err := reg.SetCertFingerprint(ctx, nodeID, "fp-b"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("冲突错误 = %v, 期望 ErrFingerprintMismatch", err)
	}
	// 同值重放应幂等成功，不改变已有指纹
	if err := reg.SetCertFingerprint(ctx, nodeID, "fp-a"); err != nil {
		t.Fatalf("同值重放: %v", err)
	}
	var gotFP string
	if err := pool.QueryRow(ctx, `select cert_fingerprint from nodes where id = $1`, nodeID).Scan(&gotFP); err != nil {
		t.Fatal(err)
	}
	if gotFP != "fp-a" {
		t.Fatalf("cert_fingerprint = %q, 期望 fp-a", gotFP)
	}
}

// TestEnrollAbortsWhenAuditFails 校验审计不可用时注册回滚，令牌仍可重试
func TestEnrollAbortsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca := newTestCA(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	siteID := insertSite(t, pool, "审计失败站点-"+suffix)

	broken := NewRegistry(pool, ca, nil)
	nodeID, token, err := broken.CreateNodeWithToken(ctx, siteID, "审计失败节点-"+suffix)
	if err != nil {
		t.Fatalf("CreateNodeWithToken: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from nodes where id = $1`, nodeID)
		pool.Exec(context.Background(), `delete from sites where id = $1`, siteID)
	})

	encKey := "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----"
	if _, _, err := broken.Enroll(ctx, token, testCSR(t), encKey); err == nil {
		t.Fatal("审计不可用时注册应失败")
	}
	var used bool
	if err := pool.QueryRow(ctx,
		`select used_at is not null from node_registration_tokens where node_id = $1`, nodeID,
	).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if used {
		t.Fatal("注册失败后令牌不应被消费")
	}

	reg := NewRegistry(pool, ca, audit.New(pool))
	if _, _, err := reg.Enroll(ctx, token, testCSR(t), encKey); err != nil {
		t.Fatalf("恢复审计后重试注册: %v", err)
	}
}
