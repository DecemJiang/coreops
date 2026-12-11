// 文件名: server_test.go
// 描述: HTTP 服务的健康检查单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// TestStaticSPAFallback 校验静态资源目录下未知路径回退 index.html，且 /api 路径不吞成前端页面
func TestStaticSPAFallback(t *testing.T) {
	dir := t.TempDir()
	index := `<!doctype html><div id="app"></div>`
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(index), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}

	s, err := New(config.Config{WebDir: dir}, Deps{})
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hosts", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `id="app"`) {
		t.Fatalf("SPA 回退失败: %d %q", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "console.log(1)" {
		t.Fatalf("静态文件未按原样返回: %d %q", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/api 路径不应回退 index.html: %d %q", rec.Code, rec.Body)
	}
}

// TestStaticSkippedWithoutDist 校验静态目录不存在时跳过静态服务且不影响启动
func TestStaticSkippedWithoutDist(t *testing.T) {
	s, err := New(config.Config{WebDir: filepath.Join(t.TempDir(), "missing")}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hosts", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("缺少 dist 时应返回 404: %d %q", rec.Code, rec.Body)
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
