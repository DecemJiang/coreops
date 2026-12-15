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
	"net/http/httptest"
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
	NewInventory(invStore, auditor).Register(mux, sessions)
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

// TestGroupCRUDAndMembership 集成：组 CRUD、成员整体替换、重名 409、成员不存在 400，
// 删除组清理成员与组授权并写入 group.create/update/delete 审计
func TestGroupCRUDAndMembership(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	suffix := uuid.NewString()
	userIDs := make([]uuid.UUID, 0, 2)
	for i, name := range []string{"group-u1-" + suffix, "group-u2-" + suffix} {
		var id uuid.UUID
		if err := pool.QueryRow(ctx,
			`insert into users (username, display_name, source) values ($1, $2, 'local') returning id`,
			name, fmt.Sprintf("组成员%d", i+1),
		).Scan(&id); err != nil {
			t.Fatal(err)
		}
		userIDs = append(userIDs, id)
		t.Cleanup(func() {
			pool.Exec(context.Background(), `delete from users where id = $1`, id)
		})
	}

	groupName := "group-" + suffix
	t.Cleanup(func() {
		pool.Exec(context.Background(),
			`delete from grants where subject_type = 'group'
			 and subject_id in (select id from user_groups where name like $1)`, groupName+"%")
		pool.Exec(context.Background(), `delete from user_groups where name like $1`, groupName+"%")
	})

	// 创建带成员的组
	rec := doJSON(mux, http.MethodPost, "/api/groups", adminCookie,
		fmt.Sprintf(`{"name":"  %s  ","description":"研发组","member_ids":["%s","%s"]}`,
			groupName, userIDs[0], userIDs[1]))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建组状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created admin.Group
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == uuid.Nil || created.Name != groupName || len(created.Members) != 2 {
		t.Fatalf("创建组响应不符: %+v", created)
	}

	// GET /api/groups 返回成员用户名与显示名
	rec = doJSON(mux, http.MethodGet, "/api/groups", adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列出组状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var groups []admin.Group
	if err := json.Unmarshal(rec.Body.Bytes(), &groups); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range groups {
		if g.ID != created.ID {
			continue
		}
		found = true
		if len(g.Members) != 2 {
			t.Fatalf("组列表成员数 = %d, 期望 2", len(g.Members))
		}
		for _, m := range g.Members {
			if m.ID == uuid.Nil || m.Username == "" || m.DisplayName == "" {
				t.Fatalf("组成员信息不完整: %+v", m)
			}
		}
	}
	if !found {
		t.Fatalf("GET /api/groups 未返回新建组 %s", created.ID)
	}

	// PUT 整体替换成员
	rec = doJSON(mux, http.MethodPut, "/api/groups/"+created.ID.String(), adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"仅保留成员2","member_ids":["%s"]}`, groupName, userIDs[1]))
	if rec.Code != http.StatusOK {
		t.Fatalf("更新组状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var updated admin.Group
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if len(updated.Members) != 1 || updated.Members[0].ID != userIDs[1] {
		t.Fatalf("更新组成员 = %+v, 期望仅成员2 %s", updated.Members, userIDs[1])
	}

	// 重名 409
	beforeDup := adminAuditCount(t, pool, "group.create", groupName)
	rec = doJSON(mux, http.MethodPost, "/api/groups", adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"重复","member_ids":[]}`, groupName))
	if rec.Code != http.StatusConflict {
		t.Fatalf("重名创建组状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "group.create", groupName); got != beforeDup {
		t.Fatalf("重名创建组后 group.create 审计数 = %d, 期望保持 %d", got, beforeDup)
	}

	// 成员不存在 400 且不写审计
	badName := groupName + "-bad"
	beforeBad := adminAuditCount(t, pool, "group.create", badName)
	rec = doJSON(mux, http.MethodPost, "/api/groups", adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"非法成员","member_ids":["%s"]}`, badName, uuid.NewString()))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("成员不存在状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "group.create", badName); got != beforeBad {
		t.Fatalf("成员不存在后 group.create 审计数 = %d, 期望保持 %d", got, beforeBad)
	}

	// 插入组授权，删除组后应被清理
	if _, err := pool.Exec(ctx,
		`insert into grants (subject_type, subject_id, actions, scope_type)
		 values ('group', $1, $2, 'global')`,
		created.ID, []string{"cmdb:read"},
	); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(mux, http.MethodDelete, "/api/groups/"+created.ID.String(), adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("删除组状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}

	var memberCount, grantCount, groupCount int
	if err := pool.QueryRow(ctx,
		`select count(*) from user_group_members where group_id = $1`, created.ID,
	).Scan(&memberCount); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`select count(*) from grants where subject_type = 'group' and subject_id = $1`, created.ID,
	).Scan(&grantCount); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`select count(*) from user_groups where id = $1`, created.ID,
	).Scan(&groupCount); err != nil {
		t.Fatal(err)
	}
	if memberCount != 0 || grantCount != 0 || groupCount != 0 {
		t.Fatalf("删除组后残留 members=%d grants=%d groups=%d, 期望均为 0",
			memberCount, grantCount, groupCount)
	}

	if got := adminAuditCount(t, pool, "group.create", groupName); got != 1 {
		t.Fatalf("group.create 审计数 = %d, 期望 1", got)
	}
	if got := adminAuditCount(t, pool, "group.update", created.ID.String()); got != 1 {
		t.Fatalf("group.update 审计数 = %d, 期望 1", got)
	}
	if got := adminAuditCount(t, pool, "group.delete", created.ID.String()); got != 1 {
		t.Fatalf("group.delete 审计数 = %d, 期望 1", got)
	}
}

// TestRoleCRUDAndValidation 集成：角色 CRUD、未知动作与 platform:admin 400 且不写审计、
// 重名 409、被授权引用时删除 409，撤销授权后可删除并写入 role.create/update/delete 审计
func TestRoleCRUDAndValidation(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	suffix := uuid.NewString()
	roleName := "role-" + suffix
	roleNameV2 := roleName + "-v2"
	t.Cleanup(func() {
		pool.Exec(context.Background(),
			`delete from grants where role_id in (select id from roles where name like $1)`, roleName+"%")
		pool.Exec(context.Background(), `delete from roles where name like $1`, roleName+"%")
	})

	// 非法动作 400 且不写审计
	beforeInvalid := adminAuditCount(t, pool, "role.create", "")
	for _, actions := range []string{`["unknown:action"]`, `["platform:admin"]`, `[]`} {
		rec := doJSON(mux, http.MethodPost, "/api/roles", adminCookie,
			fmt.Sprintf(`{"name":%q,"description":"非法","actions":%s}`, roleName+"-bad", actions))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法动作 %s 状态码 = %d, 期望 400，响应 %s", actions, rec.Code, rec.Body.String())
		}
	}
	if got := adminAuditCount(t, pool, "role.create", ""); got != beforeInvalid {
		t.Fatalf("非法动作后 role.create 审计数 = %d, 期望保持 %d", got, beforeInvalid)
	}

	// 创建角色，重复动作被去重
	rec := doJSON(mux, http.MethodPost, "/api/roles", adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"终端角色","actions":["host:terminal","cmdb:read","host:terminal"]}`,
			roleName))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建角色状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created admin.Role
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == uuid.Nil || created.Name != roleName || len(created.Actions) != 2 {
		t.Fatalf("创建角色响应不符: %+v", created)
	}

	// 重名 409 且不写审计
	beforeDup := adminAuditCount(t, pool, "role.create", roleName)
	rec = doJSON(mux, http.MethodPost, "/api/roles", adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"重复","actions":["cmdb:read"]}`, roleName))
	if rec.Code != http.StatusConflict {
		t.Fatalf("重名创建角色状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "role.create", roleName); got != beforeDup {
		t.Fatalf("重名创建角色后 role.create 审计数 = %d, 期望保持 %d", got, beforeDup)
	}

	// 列表包含新角色
	rec = doJSON(mux, http.MethodGet, "/api/roles", adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列出角色状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var roles []admin.Role
	if err := json.Unmarshal(rec.Body.Bytes(), &roles); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range roles {
		if r.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("GET /api/roles 未返回新建角色 %s", created.ID)
	}

	// 更新角色
	rec = doJSON(mux, http.MethodPut, "/api/roles/"+created.ID.String(), adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"只读角色","actions":["monitor:view","audit:view"]}`, roleNameV2))
	if rec.Code != http.StatusOK {
		t.Fatalf("更新角色状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var updated admin.Role
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Name != roleNameV2 || len(updated.Actions) != 2 {
		t.Fatalf("更新角色响应不符: %+v", updated)
	}

	// 更新非法动作 400 且不写审计
	beforeBadUpdate := adminAuditCount(t, pool, "role.update", created.ID.String())
	rec = doJSON(mux, http.MethodPut, "/api/roles/"+created.ID.String(), adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"非法","actions":["platform:admin"]}`, roleNameV2))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("更新非法动作状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "role.update", created.ID.String()); got != beforeBadUpdate {
		t.Fatalf("更新非法动作后 role.update 审计数 = %d, 期望保持 %d", got, beforeBadUpdate)
	}

	// 授权引用角色时删除返回 409
	grantUser := insertTestUser(t, pool, false)
	if _, err := pool.Exec(ctx,
		`insert into grants (subject_type, subject_id, actions, scope_type, role_id)
		 values ('user', $1, $2, 'global', $3)`,
		grantUser, []string{"monitor:view"}, created.ID,
	); err != nil {
		t.Fatal(err)
	}
	beforeDelete := adminAuditCount(t, pool, "role.delete", created.ID.String())
	rec = doJSON(mux, http.MethodDelete, "/api/roles/"+created.ID.String(), adminCookie, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("被引用角色删除状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "role.delete", created.ID.String()); got != beforeDelete {
		t.Fatalf("被引用角色删除后 role.delete 审计数 = %d, 期望保持 %d", got, beforeDelete)
	}

	// 撤销授权后删除成功
	if _, err := pool.Exec(ctx, `delete from grants where role_id = $1`, created.ID); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(mux, http.MethodDelete, "/api/roles/"+created.ID.String(), adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("删除角色状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	var roleCount int
	if err := pool.QueryRow(ctx, `select count(*) from roles where id = $1`, created.ID).Scan(&roleCount); err != nil {
		t.Fatal(err)
	}
	if roleCount != 0 {
		t.Fatalf("删除角色后剩余 %d 行, 期望 0", roleCount)
	}

	if got := adminAuditCount(t, pool, "role.create", roleName); got != 1 {
		t.Fatalf("role.create 审计数 = %d, 期望 1", got)
	}
	if got := adminAuditCount(t, pool, "role.update", created.ID.String()); got != 1 {
		t.Fatalf("role.update 审计数 = %d, 期望 1", got)
	}
	if got := adminAuditCount(t, pool, "role.delete", created.ID.String()); got != 1 {
		t.Fatalf("role.delete 审计数 = %d, 期望 1", got)
	}
}

// TestGroupRoleRoutesRequireAdmin 集成：组/角色接口未登录 401，普通用户 403
func TestGroupRoleRoutesRequireAdmin(t *testing.T) {
	_, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	userCookie := newTestSession(t, sessions, insertTestUser(t, pool, false))

	id := uuid.NewString()
	requests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/groups", ""},
		{http.MethodPost, "/api/groups", `{"name":"g","member_ids":[]}`},
		{http.MethodPut, "/api/groups/" + id, `{"name":"g","member_ids":[]}`},
		{http.MethodDelete, "/api/groups/" + id, ""},
		{http.MethodGet, "/api/roles", ""},
		{http.MethodPost, "/api/roles", `{"name":"r","actions":["cmdb:read"]}`},
		{http.MethodPut, "/api/roles/" + id, `{"name":"r","actions":["cmdb:read"]}`},
		{http.MethodDelete, "/api/roles/" + id, ""},
	}
	for _, req := range requests {
		rec := doJSON(mux, req.method, req.path, nil, req.body)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("未登录 %s %s 状态码 = %d, 期望 401，响应 %s",
				req.method, req.path, rec.Code, rec.Body.String())
		}
		rec = doJSON(mux, req.method, req.path, userCookie, req.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("普通用户 %s %s 状态码 = %d, 期望 403，响应 %s",
				req.method, req.path, rec.Code, rec.Body.String())
		}
	}
}

// TestListGrantsAdminRejectsInvalidQueryWithoutDB 无数据库校验：授权列表非法查询参数返回 400
func TestListGrantsAdminRejectsInvalidQueryWithoutDB(t *testing.T) {
	h := &Admin{}
	for _, query := range []string{"subject_type=bad", "subject_id=bad"} {
		req := httptest.NewRequest(http.MethodGet, "/api/grants/all?"+query, nil)
		rec := httptest.NewRecorder()
		h.listGrants(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("查询 %s 状态码 = %d, 期望 400，响应 %s", query, rec.Code, rec.Body.String())
		}
	}
}

// TestAdminCreatesAndDeletesGrants 集成：管理员创建组授权引用角色、按主体筛选查看并撤销，
// 写 grant.delete 审计，重复删除 404，普通用户访问两接口 403
func TestAdminCreatesAndDeletesGrants(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	userCookie := newTestSession(t, sessions, insertTestUser(t, pool, false))

	suffix := uuid.NewString()
	groupName := "grant-admin-group-" + suffix
	roleName := "grant-admin-role-" + suffix
	var groupID, roleID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into user_groups (name, description) values ($1, '') returning id`, groupName,
	).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into roles (name, description, actions) values ($1, '', $2) returning id`,
		roleName, []string{"monitor:view"},
	).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from grants where subject_type = 'group' and subject_id = $1`, groupID)
		pool.Exec(ctx, `delete from roles where id = $1`, roleID)
		pool.Exec(ctx, `delete from user_groups where id = $1`, groupID)
	})

	// 管理员创建组授权并引用角色
	body := fmt.Sprintf(
		`{"subject_type":"group","subject_id":%q,"role_id":%q,"scope_type":"global"}`, groupID, roleID)
	rec := doJSON(mux, http.MethodPost, "/api/grants", adminCookie, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建组角色授权状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created grantView
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == uuid.Nil || created.SubjectType != "group" || created.SubjectID != groupID ||
		created.RoleID == nil || *created.RoleID != roleID {
		t.Fatalf("创建组授权响应不符: %+v", created)
	}

	// 按主体筛选查看，返回角色名与组名
	rec = doJSON(mux, http.MethodGet,
		fmt.Sprintf("/api/grants/all?subject_type=group&subject_id=%s", groupID), adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("查询全部授权状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var grants []admin.AdminGrant
	if err := json.Unmarshal(rec.Body.Bytes(), &grants); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range grants {
		if g.ID != created.ID {
			continue
		}
		found = true
		if g.SubjectType != "group" || g.SubjectName != groupName ||
			g.RoleID == nil || *g.RoleID != roleID || g.RoleName != roleName {
			t.Fatalf("授权列表条目不符: %+v", g)
		}
	}
	if !found || len(grants) != 1 {
		t.Fatalf("授权列表 = %+v, 期望仅包含 %s", grants, created.ID)
	}

	// 非法查询参数 400
	for _, query := range []string{"subject_type=bad", "subject_id=bad"} {
		rec = doJSON(mux, http.MethodGet, "/api/grants/all?"+query, adminCookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法查询 %s 状态码 = %d, 期望 400，响应 %s", query, rec.Code, rec.Body.String())
		}
	}

	// 普通用户访问两接口 403
	rec = doJSON(mux, http.MethodGet, "/api/grants/all", userCookie, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户查询全部授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodDelete, "/api/grants/"+created.ID.String(), userCookie, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户撤销授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	// 撤销授权返回 204 并写 grant.delete 审计
	before := adminAuditCount(t, pool, "grant.delete", created.ID.String())
	rec = doJSON(mux, http.MethodDelete, "/api/grants/"+created.ID.String(), adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("撤销授权状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "grant.delete", created.ID.String()); got != before+1 {
		t.Fatalf("撤销授权后 grant.delete 审计数 = %d, 期望 %d", got, before+1)
	}
	var detail string
	if err := pool.QueryRow(ctx,
		`select detail::text from audit_logs where action = 'grant.delete' and target_id = $1 order by id desc limit 1`,
		created.ID.String(),
	).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"subject_type"`, `"subject_id"`, `"actions"`, `"scope_type"`} {
		if !strings.Contains(detail, key) {
			t.Fatalf("grant.delete 审计 detail 缺少 %s: %s", key, detail)
		}
	}
	var count int
	if err := pool.QueryRow(ctx, `select count(*) from grants where id = $1`, created.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("撤销后授权仍存在，剩余 %d 行", count)
	}

	// 重复删除 404 且不新增审计
	rec = doJSON(mux, http.MethodDelete, "/api/grants/"+created.ID.String(), adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("重复撤销状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	if got := adminAuditCount(t, pool, "grant.delete", created.ID.String()); got != before+1 {
		t.Fatalf("重复删除后 grant.delete 审计数 = %d, 期望保持 %d", got, before+1)
	}
}

// TestRoleUpdateTakesEffectImmediately 集成：用户经组授权引用角色获得 monitor:view，
// 管理员更新角色移除该动作后下一次 GET /api/grants 不再包含
func TestRoleUpdateTakesEffectImmediately(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	userID := insertTestUser(t, pool, false)
	userCookie := newTestSession(t, sessions, userID)

	suffix := uuid.NewString()
	groupName := "role-effect-group-" + suffix
	roleName := "role-effect-role-" + suffix
	var groupID, roleID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into user_groups (name, description) values ($1, '') returning id`, groupName,
	).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into roles (name, description, actions) values ($1, '', $2) returning id`,
		roleName, []string{"monitor:view"},
	).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into user_group_members (group_id, user_id) values ($1, $2)`, groupID, userID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into grants (subject_type, subject_id, actions, scope_type, role_id)
		 values ('group', $1, '{}', 'global', $2)`, groupID, roleID,
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from grants where subject_type = 'group' and subject_id = $1`, groupID)
		pool.Exec(ctx, `delete from roles where id = $1`, roleID)
		pool.Exec(ctx, `delete from user_groups where id = $1`, groupID)
	})

	hasAction := func(action string) bool {
		rec := doJSON(mux, http.MethodGet, "/api/grants", userCookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/grants 状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
		}
		var grants []grantView
		if err := json.Unmarshal(rec.Body.Bytes(), &grants); err != nil {
			t.Fatal(err)
		}
		for _, g := range grants {
			for _, a := range g.Actions {
				if string(a) == action {
					return true
				}
			}
		}
		return false
	}

	if !hasAction("monitor:view") {
		t.Fatal("初始有效授权应包含 monitor:view")
	}

	rec := doJSON(mux, http.MethodPut, "/api/roles/"+roleID.String(), adminCookie,
		fmt.Sprintf(`{"name":%q,"description":"","actions":["audit:view"]}`, roleName))
	if rec.Code != http.StatusOK {
		t.Fatalf("更新角色状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if hasAction("monitor:view") {
		t.Fatal("角色移除动作后有效授权仍包含 monitor:view")
	}
	if !hasAction("audit:view") {
		t.Fatal("角色更新后有效授权应包含 audit:view")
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
