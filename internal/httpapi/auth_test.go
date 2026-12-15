// 文件名: auth_test.go
// 描述: 登录、登出与当前用户接口的测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/google/uuid"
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
	username := fmt.Sprintf("login-test-%s", uuid.NewString())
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
	authn := auth.NewLocal(auth.NewPGUserStore(pool))
	handler := Login(authn, sessions, audit.New(pool), "auto", NewLoginThrottle())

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

	// 强制 Secure 时，即使请求走明文 HTTP 也应设置 Secure
	secureHandler := Login(authn, sessions, audit.New(pool), "true", NewLoginThrottle())
	secureReq := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"`+username+`","password":"secret-password"}`))
	secureRec := httptest.NewRecorder()
	secureHandler.ServeHTTP(secureRec, secureReq)
	if secureRec.Code != http.StatusOK {
		t.Fatalf("强制 Secure 登录状态码 = %d, 期望 200，响应 %s", secureRec.Code, secureRec.Body.String())
	}
	for _, c := range secureRec.Result().Cookies() {
		if c.Name == sessionCookieName && !c.Secure {
			t.Fatal("强制 Secure 时 Cookie 未设置 Secure")
		}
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

	handler := Login(local, nil, nil, "auto", NewLoginThrottle())
	req := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"username":"alice","password":"密码 含空格 \"引号\""}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 = %d, 期望 401，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestCookieSecureForcedTrueOverHTTP 校验强制 Secure 时明文 HTTP 请求也设置 Secure
func TestCookieSecureForcedTrueOverHTTP(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	if req.TLS != nil {
		t.Fatal("测试请求应为明文 HTTP")
	}
	if !cookieSecure(req, "true") {
		t.Fatal("secure=true 时明文请求也应设置 Secure")
	}
	if cookieSecure(req, "auto") {
		t.Fatal("auto 模式下明文请求不应设置 Secure")
	}
	if cookieSecure(req, "false") {
		t.Fatal("secure=false 时不应设置 Secure")
	}
}

// TestLoginRejectsOversizedBody 校验登录请求体超过 8 KiB 时返回 413
func TestLoginRejectsOversizedBody(t *testing.T) {
	handler := Login(nil, nil, nil, "auto", NewLoginThrottle())
	body := `{"username":"alice","password":"` + strings.Repeat("a", 9<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("状态码 = %d, 期望 413，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestLoginThrottleLocksAfterFiveFailures 校验同一用户名+IP 连续失败 5 次后返回 429
func TestLoginThrottleLocksAfterFiveFailures(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	local := auth.NewLocal(fakeStore{
		user: auth.User{Username: "alice", Source: "local"},
		hash: string(hash),
	})
	handler := Login(local, nil, nil, "auto", NewLoginThrottle())
	body := `{"username":"alice","password":"wrong-password"}`

	for i := 0; i < maxLoginFailures; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body)))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败状态码 = %d, 期望 401", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("锁定后状态码 = %d, 期望 429，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestLoginThrottleReset 校验登录成功后清除失败计数
func TestLoginThrottleReset(t *testing.T) {
	throttle := NewLoginThrottle()
	key := "alice|192.0.2.1"
	for i := 0; i < maxLoginFailures; i++ {
		throttle.Fail(key)
	}
	if !throttle.Locked(key) {
		t.Fatal("5 次失败后应处于锁定状态")
	}
	throttle.Reset(key)
	if throttle.Locked(key) {
		t.Fatal("Reset 后不应再锁定")
	}
	throttle.Fail(key)
	if throttle.Locked(key) {
		t.Fatal("Reset 后单次失败不应锁定")
	}
}

// throttleSize 在持锁状态下读取限流表大小
func throttleSize(t *LoginThrottle) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// throttleSweepTime 在持锁状态下读取最近一次清理时间
func throttleSweepTime(t *LoginThrottle) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastSweep
}

// TestLoginThrottleBoundedUnderSpray 校验大量不同用户名不会让限流表超过上限，且新键不会被误锁定
func TestLoginThrottleBoundedUnderSpray(t *testing.T) {
	throttle := NewLoginThrottle()
	for i := 0; i < 2*maxThrottleEntries; i++ {
		throttle.Fail(fmt.Sprintf("user-%d|192.0.2.%d", i, i%256))
	}
	if got := throttleSize(throttle); got > maxThrottleEntries {
		t.Fatalf("限流表大小 = %d, 期望不超过 %d", got, maxThrottleEntries)
	}
	if throttle.Locked("fresh-user|192.0.2.9") {
		t.Fatal("达到上限后新键不应被锁定")
	}
}

// TestLoginWorksAtThrottleCap 校验限流表达到上限后正确凭据仍可登录
func TestLoginWorksAtThrottleCap(t *testing.T) {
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

	username := fmt.Sprintf("login-cap-test-%s", uuid.NewString())
	hash, err := bcrypt.GenerateFromPassword([]byte("secret-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source, password_hash) values ($1, $2, 'local', $3) returning id`,
		username, "限流上限测试", string(hash),
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	throttle := NewLoginThrottle()
	for i := 0; i < 2*maxThrottleEntries; i++ {
		throttle.Fail(fmt.Sprintf("spray-%d|192.0.2.%d", i, i%256))
	}

	handler := Login(
		auth.NewLocal(auth.NewPGUserStore(pool)),
		auth.NewSessions(pool, time.Hour),
		audit.New(pool),
		"auto",
		throttle,
	)
	rec := httptest.NewRecorder()
	body := `{"username":"` + username + `","password":"secret-password"}`
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("达到上限后正确凭据登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestLoginThrottleSweepThrottled 校验 30 秒内不会重复执行全表清理
func TestLoginThrottleSweepThrottled(t *testing.T) {
	throttle := NewLoginThrottle()
	throttle.Fail("alice|192.0.2.1")
	first := throttleSweepTime(throttle)
	if first.IsZero() {
		t.Fatal("首次调用应执行清理")
	}
	throttle.Fail("bob|192.0.2.2")
	if got := throttleSweepTime(throttle); !got.Equal(first) {
		t.Fatalf("30 秒内不应重复清理：first=%v got=%v", first, got)
	}
}

// TestLoginThrottleKeyHashed 校验限流键为定长哈希且不含原始用户名
func TestLoginThrottleKeyHashed(t *testing.T) {
	long := strings.Repeat("u", 8<<10)
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	key := loginThrottleKey(req, long)
	if len(key) != sha256.Size*2 {
		t.Fatalf("键长度 = %d, 期望 %d", len(key), sha256.Size*2)
	}
	if strings.Contains(key, "u") {
		t.Fatal("键中不应包含原始用户名")
	}
}
