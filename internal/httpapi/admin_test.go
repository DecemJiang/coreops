// 文件名: admin_test.go
// 描述: 用户管理接口与停用生效的数据库集成测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/coreops/coreops/internal/admin"
	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
)

// newAdminTestMux 构造带管理接口、登录与 /api/me 的测试路由
func newAdminTestMux(pool *pgxpool.Pool, sessions *auth.Sessions) *http.ServeMux {
	mux := http.NewServeMux()
	invStore := inventory.NewPGStore(pool)
	auditor := audit.New(pool)
	local := auth.NewLocal(auth.NewPGUserStore(pool))
	mux.HandleFunc("POST /api/login", Login(local, sessions, auditor, "auto", NewLoginThrottle()))
	mux.Handle("GET /api/me", RequireUser(sessions)(http.HandlerFunc(Me)))
	NewAdmin(admin.NewService(admin.NewPGStore(pool)), invStore,
		inventory.NewService(invStore), auditor).Register(mux, sessions)
	return mux
}

// TestAdminRoutesRequirePlatformAdmin 集成：管理接口未登录 401，普通用户 403
func TestAdminRoutesRequirePlatformAdmin(t *testing.T) {
	_, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)

	rec := doJSON(mux, http.MethodGet, "/api/users", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 GET /api/users 状态码 = %d, 期望 401", rec.Code)
	}
	rec = doJSON(mux, http.MethodPost, "/api/users", nil, `{}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 POST /api/users 状态码 = %d, 期望 401", rec.Code)
	}

	userID := insertTestUser(t, pool, false)
	cookie := newTestSession(t, sessions, userID)
	id := uuid.NewString()
	requests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/users", ""},
		{http.MethodPost, "/api/users", `{"username":"nobody","password":"Password123"}`},
		{http.MethodPut, "/api/users/" + id, `{"display_name":"x","is_platform_admin":false,"is_active":true}`},
		{http.MethodPut, "/api/users/" + id + "/password", `{"password":"Password123"}`},
	}
	for _, req := range requests {
		rec := doJSON(mux, req.method, req.path, cookie, req.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("普通用户 %s %s 状态码 = %d, 期望 403，响应 %s",
				req.method, req.path, rec.Code, rec.Body.String())
		}
	}
}

// TestAdminCreatesUserAndPasswordNotLeaked 集成：创建用户 201、响应与审计不含密码，
// 新用户可登录，重复用户名 409，非法密码 400 且不写审计
func TestAdminCreatesUserAndPasswordNotLeaked(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)

	adminID := insertTestUser(t, pool, true)
	adminCookie := newTestSession(t, sessions, adminID)

	username := "admin-created-" + uuid.NewString()
	password := "SecretPassw0rd!"
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})

	rec := doJSON(mux, http.MethodPost, "/api/users", adminCookie,
		fmt.Sprintf(`{"username":"  %s  ","display_name":"新建用户","password":%q}`, username, password))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建用户状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(strings.ToLower(body), "password") {
		t.Fatalf("响应不得包含密码字段: %s", body)
	}
	var created admin.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Username != username || !created.IsActive || created.Source != "local" {
		t.Fatalf("创建用户响应不符: %+v", created)
	}

	// 密码以 bcrypt cost 12 存储，不得存明文
	var hash string
	if err := pool.QueryRow(ctx,
		`select password_hash from users where id = $1`, created.ID,
	).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == password {
		t.Fatal("密码不得以明文存储")
	}
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost != 12 {
		t.Fatalf("密码哈希 cost = %d, err = %v, 期望 12", cost, err)
	}

	// 新用户使用创建密码登录成功
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	if rec.Code != http.StatusOK {
		t.Fatalf("新用户登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}

	// user.create 审计 detail 不含密码
	var detail string
	if err := pool.QueryRow(ctx,
		`select detail::text from audit_logs where action = 'user.create' and target_id = $1 order by id desc limit 1`,
		username,
	).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, password) {
		t.Fatalf("user.create 审计 detail 不得包含密码: %s", detail)
	}

	// 非法密码 400 且不写审计
	auditCount := func() int {
		var n int
		if err := pool.QueryRow(ctx,
			`select count(*) from audit_logs where action = 'user.create'`, // 合法请求不会因其它测试干扰，比较增量
		).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := auditCount()
	badUsername := "bad-pass-" + uuid.NewString()
	rec = doJSON(mux, http.MethodPost, "/api/users", adminCookie,
		fmt.Sprintf(`{"username":%q,"display_name":"非法","password":"short"}`, badUsername))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法密码状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if got := auditCount(); got != before {
		t.Fatalf("非法密码后 user.create 审计数 = %d, 期望保持 %d", got, before)
	}

	// 重复用户名 409 且不新增 user.create 审计
	beforeDup := adminAuditCount(t, pool, "user.create", username)
	rec = doJSON(mux, http.MethodPost, "/api/users", adminCookie,
		fmt.Sprintf(`{"username":%q,"display_name":"重复","password":%q}`, username, password))
	if rec.Code != http.StatusConflict {
		t.Fatalf("重复用户名状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "user.create", username); got != beforeDup {
		t.Fatalf("重复用户名后 user.create 审计数 = %d, 期望保持 %d", got, beforeDup)
	}
}

// TestDisableUserRevokesSessionsAndLogin 集成：停用后旧会话 401、本地登录 401，重新启用后可登录
func TestDisableUserRevokesSessionsAndLogin(t *testing.T) {
	_, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	username := "disable-target-" + uuid.NewString()
	password := "Password123!"
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})
	rec := doJSON(mux, http.MethodPost, "/api/users", adminCookie,
		fmt.Sprintf(`{"username":%q,"display_name":"停用目标","password":%q}`, username, password))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建用户状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created admin.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// 新用户登录建立会话
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	if rec.Code != http.StatusOK {
		t.Fatalf("登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var userCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			userCookie = c
		}
	}
	if userCookie == nil {
		t.Fatal("登录响应缺少会话 Cookie")
	}

	// 停用用户
	rec = doJSON(mux, http.MethodPut, "/api/users/"+created.ID.String(), adminCookie, `{"display_name":"停用目标","is_platform_admin":false,"is_active":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("停用状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(mux, http.MethodGet, "/api/me", userCookie, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("停用后旧会话 /api/me 状态码 = %d, 期望 401", rec.Code)
	}
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("停用后本地登录状态码 = %d, 期望 401，响应 %s", rec.Code, rec.Body.String())
	}

	// 重新启用后可登录
	rec = doJSON(mux, http.MethodPut, "/api/users/"+created.ID.String(), adminCookie, `{"display_name":"停用目标","is_platform_admin":false,"is_active":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("启用状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))
	if rec.Code != http.StatusOK {
		t.Fatalf("重新启用后登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestAdminCannotDisableOrDemoteSelf 集成：管理员不能停用自己或取消自己的平台管理员
func TestAdminCannotDisableOrDemoteSelf(t *testing.T) {
	_, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminID := insertTestUser(t, pool, true)
	adminCookie := newTestSession(t, sessions, adminID)

	rec := doJSON(mux, http.MethodPut, "/api/users/"+adminID.String(), adminCookie,
		`{"display_name":"管理员","is_platform_admin":true,"is_active":false}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("停用自己状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodPut, "/api/users/"+adminID.String(), adminCookie,
		`{"display_name":"管理员","is_platform_admin":false,"is_active":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("取消自己平台管理员状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodGet, "/api/me", adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("失败操作后自己的 /api/me 状态码 = %d, 期望 200", rec.Code)
	}
}

// TestAdminUpdateUnknownUserWritesNoAudit 集成：更新不存在的用户返回 404 且不写 user.update 审计
func TestAdminUpdateUnknownUserWritesNoAudit(t *testing.T) {
	_, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	unknownID := uuid.New()
	before := adminAuditCount(t, pool, "user.update", unknownID.String())
	rec := doJSON(mux, http.MethodPut, "/api/users/"+unknownID.String(), adminCookie,
		`{"display_name":"不存在","is_platform_admin":false,"is_active":true}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("更新不存在用户状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "user.update", unknownID.String()); got != before {
		t.Fatalf("更新不存在用户后 user.update 审计数 = %d, 期望保持 %d", got, before)
	}
}

// TestResetPasswordLocalOnly 集成：本地用户重置后旧密码 401、新密码可登录、旧会话失效；
// LDAP 用户重置返回 400；审计 detail 不含密码
func TestResetPasswordLocalOnly(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	username := "reset-target-" + uuid.NewString()
	oldPassword := "OldPassword1!"
	newPassword := "NewPassword2!"
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})
	rec := doJSON(mux, http.MethodPost, "/api/users", adminCookie,
		fmt.Sprintf(`{"username":%q,"display_name":"重置目标","password":%q}`, username, oldPassword))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建用户状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created admin.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// 旧密码登录建立旧会话
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, oldPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("旧密码登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var oldCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			oldCookie = c
		}
	}
	if oldCookie == nil {
		t.Fatal("登录响应缺少会话 Cookie")
	}

	// 重置密码
	rec = doJSON(mux, http.MethodPut, "/api/users/"+created.ID.String()+"/password", adminCookie,
		fmt.Sprintf(`{"password":%q}`, newPassword))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("重置密码状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, oldPassword))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("旧密码登录状态码 = %d, 期望 401，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodPost, "/api/login", nil,
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, newPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("新密码登录状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodGet, "/api/me", oldCookie, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("重置后旧会话 /api/me 状态码 = %d, 期望 401", rec.Code)
	}

	// LDAP 用户不能重置密码
	ldapUsername := "ldap-reset-" + uuid.NewString()
	var ldapID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, $2, 'ldap') returning id`,
		ldapUsername, "LDAP 用户",
	).Scan(&ldapID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, ldapID)
	})
	beforeLDAPReset := adminAuditCount(t, pool, "user.password_reset", ldapID.String())
	rec = doJSON(mux, http.MethodPut, "/api/users/"+ldapID.String()+"/password", adminCookie,
		fmt.Sprintf(`{"password":%q}`, newPassword))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("LDAP 用户重置密码状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "user.password_reset", ldapID.String()); got != beforeLDAPReset {
		t.Fatalf("LDAP 用户重置密码后 user.password_reset 审计数 = %d, 期望保持 %d", got, beforeLDAPReset)
	}

	// user.password_reset 审计 detail 不含新密码
	var detail string
	if err := pool.QueryRow(ctx,
		`select detail::text from audit_logs where action = 'user.password_reset' and target_id = $1 order by id desc limit 1`,
		created.ID.String(),
	).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(detail, newPassword) || strings.Contains(detail, oldPassword) {
		t.Fatalf("user.password_reset 审计 detail 不得包含密码: %s", detail)
	}
}

// TestDisabledLDAPUserCannotProvision 集成：LDAP 用户显示名不可改，停用后 Upsert 返回 ErrInvalidCredentials
func TestDisabledLDAPUserCannotProvision(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	username := "ldap-disabled-" + uuid.NewString()
	var userID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, $2, 'ldap') returning id`,
		username, "LDAP 显示名",
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	// 修改 LDAP 用户显示名返回 400 且不写 user.update 审计
	beforeUpdate := adminAuditCount(t, pool, "user.update", userID.String())
	rec := doJSON(mux, http.MethodPut, "/api/users/"+userID.String(), adminCookie,
		`{"display_name":"新显示名","is_platform_admin":false,"is_active":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("修改 LDAP 显示名状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "user.update", userID.String()); got != beforeUpdate {
		t.Fatalf("修改 LDAP 显示名后 user.update 审计数 = %d, 期望保持 %d", got, beforeUpdate)
	}

	// 保留显示名可停用 LDAP 用户
	rec = doJSON(mux, http.MethodPut, "/api/users/"+userID.String(), adminCookie,
		`{"display_name":"LDAP 显示名","is_platform_admin":false,"is_active":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("停用 LDAP 用户状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "user.update", userID.String()); got != beforeUpdate+1 {
		t.Fatalf("停用 LDAP 用户后 user.update 审计数 = %d, 期望 %d", got, beforeUpdate+1)
	}

	store := auth.NewLDAPUserStore(pool)
	if _, err := store.Upsert(ctx, username, "LDAP 显示名"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("停用 LDAP 用户 Upsert 应返回 ErrInvalidCredentials，实际 %v", err)
	}
}

// adminAuditCount 统计指定动作与目标（targetID 为空串时不限目标）的审计条数
func adminAuditCount(t *testing.T, pool *pgxpool.Pool, action, targetID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`select count(*) from audit_logs where action = $1 and ($2 = '' or target_id = $2)`,
		action, targetID,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
