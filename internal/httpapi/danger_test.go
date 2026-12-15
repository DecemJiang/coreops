// 文件名: danger_test.go
// 描述: 危险命令规则管理 HTTP 接口测试：管理员权限、CRUD 与审计、参数校验及审计失败关闭
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/danger"
)

// dangerRulesTestLockKey 跨包/跨进程串行化危险规则测试的 advisory lock 常量键
const dangerRulesTestLockKey int64 = 842026122

// lockDangerRulesTest 获取危险规则测试 advisory lock，清理阶段在所有数据清理之后释放
func lockDangerRulesTest(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取危险规则测试锁连接失败: %v", err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock($1)`, dangerRulesTestLockKey); err != nil {
		conn.Release()
		t.Fatalf("获取危险规则测试 advisory lock 失败: %v", err)
	}
	// t.Cleanup 按后进先出执行：本清理先注册，晚于后续注册的数据清理执行
	t.Cleanup(func() {
		b := context.Background()
		defer conn.Release()
		if _, err := conn.Exec(b, `select pg_advisory_unlock($1)`, dangerRulesTestLockKey); err != nil {
			t.Errorf("释放危险规则测试 advisory lock 失败: %v", err)
		}
	})
}

// dangerHTTPFixture 危险规则 HTTP 接口测试环境，负责路由注册与按唯一后缀清理规则
type dangerHTTPFixture struct {
	ctx         context.Context
	pool        *pgxpool.Pool
	store       *danger.Store
	sessions    *auth.Sessions
	mux         *http.ServeMux
	suffix      string
	adminCookie *http.Cookie
}

// newDangerHTTPFixture 连接测试库并注册危险规则路由（使用真实审计服务）
func newDangerHTTPFixture(t *testing.T) *dangerHTTPFixture {
	t.Helper()
	ctx, pool := integrationPool(t)
	// 与 danger 包测试共享同一 advisory lock，避免与 200 条启用上限测试交错
	lockDangerRulesTest(t, ctx, pool)
	suffix := uuid.NewString()
	store := danger.NewStore(pool)
	svc := danger.NewService(store, audit.New(pool))
	adminID := insertTestUser(t, pool, true)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewDanger(svc).Register(mux, sessions)
	t.Cleanup(func() {
		// audit_logs 只追加，不清理；仅按名称唯一后缀清理本测试规则
		pool.Exec(context.Background(), `delete from danger_rules where name like '%' || $1 || '%'`, suffix)
	})
	return &dangerHTTPFixture{
		ctx:         ctx,
		pool:        pool,
		store:       store,
		sessions:    sessions,
		mux:         mux,
		suffix:      suffix,
		adminCookie: newTestSession(t, sessions, adminID),
	}
}

// name 生成带唯一后缀的规则名称，便于清理
func (f *dangerHTTPFixture) name(label string) string {
	return label + "-" + f.suffix
}

// TestDangerRuleHTTPRequiresAdmin 验证未登录 401，普通用户访问全部读写接口均 403
func TestDangerRuleHTTPRequiresAdmin(t *testing.T) {
	f := newDangerHTTPFixture(t)
	regularCookie := newTestSession(t, f.sessions, insertTestUser(t, f.pool, false))
	id := uuid.NewString()
	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/danger-rules", ""},
		{http.MethodPost, "/api/danger-rules", `{"name":"x","pattern":"x","action":"block"}`},
		{http.MethodPut, "/api/danger-rules/" + id, `{"name":"x","pattern":"x","action":"block"}`},
		{http.MethodDelete, "/api/danger-rules/" + id, ""},
	}
	for _, rt := range routes {
		rec := doJSON(f.mux, rt.method, rt.path, nil, rt.body)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("未登录 %s %s 状态码 = %d，期望 401", rt.method, rt.path, rec.Code)
		}
		rec = doJSON(f.mux, rt.method, rt.path, regularCookie, rt.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("普通用户 %s %s 状态码 = %d，期望 403，响应 %s", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}
}

// TestDangerRuleHTTPCRUD 验证创建默认启用、列表可见、更新默认启用、删除及三类审计记录
func TestDangerRuleHTTPCRUD(t *testing.T) {
	f := newDangerHTTPFixture(t)
	name := f.name("rule-rm")

	// POST 省略 enabled 默认 true，返回 201 且含 id
	createBody := fmt.Sprintf(`{"name":%q,"pattern":"rm\\s+-rf\\s+/","action":"block","description":"禁止删根"}`, name)
	rec := doJSON(f.mux, http.MethodPost, "/api/danger-rules", f.adminCookie, createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created danger.Rule
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析创建响应失败: %v (%s)", err, rec.Body.String())
	}
	if created.ID == uuid.Nil || created.Name != name || !created.Enabled ||
		created.Action != danger.ActionBlock || created.Description != "禁止删根" {
		t.Fatalf("创建响应字段不符: %+v", created)
	}

	// 先更新为禁用，验证 PUT 省略 enabled 时默认回 true
	disableBody := fmt.Sprintf(`{"name":%q,"pattern":"rm\\s+-rf\\s+/","action":"block","enabled":false,"description":"禁止删根"}`, name)
	rec = doJSON(f.mux, http.MethodPut, "/api/danger-rules/"+created.ID.String(), f.adminCookie, disableBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("禁用更新状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var disabled danger.Rule
	if err := json.Unmarshal(rec.Body.Bytes(), &disabled); err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled {
		t.Fatalf("显式 enabled=false 应禁用规则: %+v", disabled)
	}

	// GET 列表包含该规则
	rec = doJSON(f.mux, http.MethodGet, "/api/danger-rules", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var list []danger.Rule
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析列表失败: %v (%s)", err, rec.Body.String())
	}
	found := false
	for _, r := range list {
		if r.ID == created.ID {
			found = true
			if r.Enabled {
				t.Fatalf("列表应反映禁用状态: %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("列表未包含新建规则 %s", created.ID)
	}

	// PUT 省略 enabled 默认 true 并修改字段
	updateBody := fmt.Sprintf(`{"name":%q,"pattern":"^reboot$","action":"confirm","description":"重启需确认"}`, name)
	rec = doJSON(f.mux, http.MethodPut, "/api/danger-rules/"+created.ID.String(), f.adminCookie, updateBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("更新状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var updated danger.Rule
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Pattern != "^reboot$" || updated.Action != danger.ActionConfirm || !updated.Enabled ||
		updated.Description != "重启需确认" {
		t.Fatalf("更新响应字段不符: %+v", updated)
	}

	// DELETE 返回 204，列表不再包含
	rec = doJSON(f.mux, http.MethodDelete, "/api/danger-rules/"+created.ID.String(), f.adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("删除状态码 = %d，期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(f.mux, http.MethodGet, "/api/danger-rules", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删除后列表状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.ID == created.ID {
			t.Fatalf("删除后列表仍包含规则 %s", created.ID)
		}
	}

	// 审计表存在创建/更新（两次）/删除记录
	for action, want := range map[string]int{
		"danger_rule.create": 1,
		"danger_rule.update": 2,
		"danger_rule.delete": 1,
	} {
		var count int
		if err := f.pool.QueryRow(f.ctx,
			`select count(*) from audit_logs where action = $1 and target_type = 'danger_rule' and target_id = $2`,
			action, created.ID.String()).Scan(&count); err != nil {
			t.Fatalf("查询审计 %s 失败: %v", action, err)
		}
		if count != want {
			t.Fatalf("审计 %s 数量 = %d，期望 %d", action, count, want)
		}
	}
}

// TestDangerRuleHTTPValidation 验证非法名称/正则/动作/重名返回 400，不存在规则 PUT/DELETE 返回 404
func TestDangerRuleHTTPValidation(t *testing.T) {
	f := newDangerHTTPFixture(t)
	seededName := f.name("seeded")
	seededBody := fmt.Sprintf(`{"name":%q,"pattern":"^seeded$","action":"block"}`, seededName)
	rec := doJSON(f.mux, http.MethodPost, "/api/danger-rules", f.adminCookie, seededBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("准备规则状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var seeded danger.Rule
	if err := json.Unmarshal(rec.Body.Bytes(), &seeded); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		label string
		body  string
	}{
		{"空名称", `{"name":"","pattern":"x","action":"block"}`},
		{"非法正则", fmt.Sprintf(`{"name":%q,"pattern":"(","action":"block"}`, f.name("bad-regex"))},
		{"未知动作", fmt.Sprintf(`{"name":%q,"pattern":"x","action":"warn"}`, f.name("bad-action"))},
		{"重名", fmt.Sprintf(`{"name":%q,"pattern":"x","action":"block"}`, seededName)},
	}
	for _, tc := range cases {
		rec = doJSON(f.mux, http.MethodPost, "/api/danger-rules", f.adminCookie, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("创建用例 %s 状态码 = %d，期望 400，响应 %s", tc.label, rec.Code, rec.Body.String())
		}
		if body := strings.TrimSpace(rec.Body.String()); body != "invalid rule" {
			t.Fatalf("创建用例 %s 响应体应返回固定安全文案，实际 %q", tc.label, body)
		}
	}

	missing := uuid.NewString()
	validBody := fmt.Sprintf(`{"name":%q,"pattern":"x","action":"block"}`, f.name("missing"))
	rec = doJSON(f.mux, http.MethodPut, "/api/danger-rules/"+missing, f.adminCookie, validBody)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("更新不存在规则状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(f.mux, http.MethodDelete, "/api/danger-rules/"+missing, f.adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删除不存在规则状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestDangerRuleHTTPAuditFailClosed 验证审计服务不可用时创建返回 500 且规则未落库
func TestDangerRuleHTTPAuditFailClosed(t *testing.T) {
	f := newDangerHTTPFixture(t)
	deadSvc := danger.NewService(f.store, nil)
	mux := http.NewServeMux()
	NewDanger(deadSvc).Register(mux, f.sessions)

	name := f.name("audit-fail")
	body := fmt.Sprintf(`{"name":%q,"pattern":"^fail$","action":"block","enabled":false}`, name)
	rec := doJSON(mux, http.MethodPost, "/api/danger-rules", f.adminCookie, body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("审计失败状态码 = %d，期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	var count int
	if err := f.pool.QueryRow(f.ctx,
		`select count(*) from danger_rules where name = $1`, name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("审计失败仍落库规则 %d 条", count)
	}
}
