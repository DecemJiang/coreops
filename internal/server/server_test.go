// 文件名: server_test.go
// 描述: HTTP 服务的健康检查单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/db"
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

// TestConfigMonitorDefaultsDoNotBreakServer 校验新增监控配置字段零值不影响服务构造与健康检查
func TestConfigMonitorDefaultsDoNotBreakServer(t *testing.T) {
	s, err := New(config.Config{}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		t.Fatal("服务为 nil")
	}
	rec := httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("健康检查失败: %d %q", rec.Code, rec.Body)
	}
}

// TestNewWithMonitorWiringDoesNotRequireSecretKey 校验未配置密钥且无数据库时服务仍可构造
func TestNewWithMonitorWiringDoesNotRequireSecretKey(t *testing.T) {
	s, err := New(config.Config{SecretKey: nil}, Deps{})
	if err != nil {
		t.Fatal(err)
	}
	if s == nil {
		t.Fatal("服务为 nil")
	}
}

// TestMonitorWiring 校验数据库依赖下监控路由与轮询器装配成功，密钥合法与否均不阻止启动
func TestMonitorWiring(t *testing.T) {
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

	cases := []struct {
		name string
		key  []byte
	}{
		{name: "合法密钥", key: bytes.Repeat([]byte{0x42}, 32)},
		{name: "无效短密钥", key: []byte("short")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 取消上下文使轮询器与调度器不实际访问共享库；保留期放大避免误删
			schedCtx, cancel := context.WithCancel(ctx)
			cancel()
			s, err := New(config.Config{
				DataDir:              t.TempDir(),
				SecretKey:            tc.key,
				MonitorRetentionDays: 3650,
			}, Deps{Pool: pool, Ctx: schedCtx})
			if err != nil {
				t.Fatal(err)
			}
			if s == nil {
				t.Fatal("服务为 nil")
			}
			rec := httptest.NewRecorder()
			s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/monitor/problems", nil))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("监控路由未注册: %d %q", rec.Code, rec.Body)
			}
		})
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
