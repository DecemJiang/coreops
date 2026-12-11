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
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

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
	reg := NewRegistry(pool, ca)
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
	reg := NewRegistry(pool, ca)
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
