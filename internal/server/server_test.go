// 文件名: server_test.go
// 描述: HTTP 服务的健康检查单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coreops/coreops/internal/config"
)

// TestHealthz 校验健康检查返回 200 与固定 JSON 正文
func TestHealthz(t *testing.T) {
	s, err := New(config.Config{}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 || rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("got %d %q", rec.Code, rec.Body)
	}
}

// TestTLSConfigVerifiesOptionalClientCert 校验配置证书时启用可选客户端证书校验
func TestTLSConfigVerifiesOptionalClientCert(t *testing.T) {
	s, err := New(config.Config{
		TLSCert: "server.crt",
		TLSKey:  "server.key",
		DataDir: t.TempDir(),
	}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if s.TLSConfig == nil {
		t.Fatal("TLSConfig 为空")
	}
	if s.TLSConfig.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Fatalf("ClientAuth = %v, 期望 VerifyClientCertIfGiven", s.TLSConfig.ClientAuth)
	}
	if s.TLSConfig.ClientCAs == nil {
		t.Fatal("ClientCAs 为空")
	}
}
