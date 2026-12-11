// 文件名: auth_test.go
// 描述: 登录、登出与当前用户接口的测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
)

// fakeStore 内存版用户存储，供不依赖数据库的测试使用
type fakeStore struct {
	user auth.User
	hash string
}

// FindLocal 返回预置的用户与密码哈希
func (f fakeStore) FindLocal(context.Context, string) (auth.User, string, error) {
	return f.user, f.hash, nil
}

// TestLoginHandlerSetsCookie 校验登录成功返回 200 并下发会话 Cookie
func TestLoginHandlerSetsCookie(t *testing.T) {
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

	// 插入一个本地用户，密码哈希使用 cost 12
	username := fmt.Sprintf("login-test-%d", time.Now().UnixNano())
	hash, err := bcrypt.GenerateFromPassword([]byte("secret-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source, password_hash) values ($1, $2, 'local', $3) returning id`,
		username, "登录测试", string(hash),
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	handler := Login(auth.NewLocal(auth.NewPGUserStore(pool)), sessions, audit.New(pool))

	req := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"`+username+`","password":"secret-password"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("响应缺少会话 Cookie")
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Fatalf("Cookie 属性不符: %+v", cookie)
	}
	if cookie.Secure {
		t.Fatal("非 TLS 请求不应设置 Secure")
	}

	// 携带 Cookie 访问 /api/me 应识别出当前用户
	meReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	RequireUser(sessions)(http.HandlerFunc(Me)).ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("/api/me 状态码 = %d, 期望 200", meRec.Code)
	}
	if !strings.Contains(meRec.Body.String(), username) {
		t.Fatalf("/api/me 响应缺少用户名: %s", meRec.Body.String())
	}
}

// TestLoginRejectsUnicodePasswordMismatch 校验含空格与引号的 Unicode 密码错误时返回 401 而非 500
func TestLoginRejectsUnicodePasswordMismatch(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("other-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	local := auth.NewLocal(fakeStore{
		user: auth.User{Username: "alice", Source: "local"},
		hash: string(hash),
	})

	handler := Login(local, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"alice","password":"密码 含空格 \"引号\""}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 = %d, 期望 401，响应 %s", rec.Code, rec.Body.String())
	}
}
