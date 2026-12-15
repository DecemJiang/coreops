// 文件名: auth_ldap_test.go
// 描述: LDAP 登录创建会话并复用用户记录的集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
)

// stubLDAPAuth 模拟已通过 LDAP 校验的认证器
type stubLDAPAuth struct {
	username string
}

// Name 返回认证器名称
func (s stubLDAPAuth) Name() string { return "ldap" }

// Authenticate 直接返回 LDAP 主体，不访问网络
func (s stubLDAPAuth) Authenticate(context.Context, string, string) (auth.Principal, error) {
	return auth.Principal{Username: s.username, DisplayName: s.username, Source: "ldap"}, nil
}

// TestLDAPLoginCreatesSessionAndReusesUser 校验 LDAP 登录返回 200 与 Cookie，且两次登录只建一条用户
func TestLDAPLoginCreatesSessionAndReusesUser(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	username := fmt.Sprintf("ldap-login-%s", uuid.NewString())
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	authn := auth.NewLDAPProvisioner(stubLDAPAuth{username: username}, auth.NewLDAPUserStore(pool))
	handler := Login(authn, sessions, audit.New(pool), "auto", NewLoginThrottle())

	body := `{"username":"` + username + `","password":"secret-password"}`
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次登录状态码 = %d，期望 200，响应 %s", i+1, rec.Code, rec.Body.String())
		}
		var found bool
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName {
				found = true
			}
		}
		if !found {
			t.Fatalf("第 %d 次登录缺少会话 Cookie", i+1)
		}
	}

	var count int
	if err := pool.QueryRow(ctx,
		`select count(*) from users where username = $1`, username,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("用户记录数 = %d, 期望 1", count)
	}
}
