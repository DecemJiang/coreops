// 文件名: nodes_test.go
// 描述: 节点注册接口的集成测试：令牌换证成功、重复使用与无效令牌统一 401
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodes"
)

// enrollCSR 生成 PEM 编码的测试 CSR
func enrollCSR(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// TestEnrollRejectsReusedAndUnknownTokenUniformly 校验注册成功后重复令牌与未知令牌都返回 401 且响应一致
func TestEnrollRejectsReusedAndUnknownTokenUniformly(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	site, err := store.CreateSite(ctx, "注册接口站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registry := nodes.NewRegistry(pool, ca)
	nodeID, token, err := registry.CreateNodeWithToken(ctx, site.ID, "注册接口节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from nodes where id = $1`, nodeID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	mux := http.NewServeMux()
	NewNodes(registry, ca, store, audit.New(pool)).Register(mux, auth.NewSessions(pool, time.Hour))

	enroll := func(body map[string]string) *httptest.ResponseRecorder {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return doJSON(mux, http.MethodPost, "/api/node/enroll", nil, string(raw))
	}
	payload := func(tok string) map[string]string {
		return map[string]string{
			"token":              tok,
			"csr_pem":            enrollCSR(t),
			"enc_public_key_pem": "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----",
			"version":            "0.1.0",
		}
	}

	rec := enroll(payload(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("首次注册状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var resp enrollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	if resp.CertPEM == "" || resp.CAPEM == "" || resp.NodeID != nodeID {
		t.Fatalf("注册响应不完整: %+v", resp)
	}
	if strings.Contains(rec.Body.String(), token) {
		t.Fatal("响应不应回显注册令牌")
	}
	used := enroll(payload(token))
	unknown := enroll(payload("not-a-real-token"))
	if used.Code != http.StatusUnauthorized || unknown.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 used=%d unknown=%d, 期望均为 401", used.Code, unknown.Code)
	}
	if used.Body.String() != unknown.Body.String() {
		t.Fatalf("重复令牌与未知令牌响应不一致: %q vs %q", used.Body.String(), unknown.Body.String())
	}
}
