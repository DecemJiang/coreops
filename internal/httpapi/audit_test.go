// 文件名: audit_test.go
// 描述: 审计写入失败时敏感操作必须中止（fail closed）的集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodes"
	"github.com/coreops/coreops/internal/rbac"
)

// auditTamperLockKey 跨包/跨进程串行化审计链篡改测试用的 advisory lock 常量键
const auditTamperLockKey int64 = 842026121

// readOnlyAuditHTTPPool 创建只读事务连接池：快照查询可成功，但审计写入失败用于验证导出返回 500
func readOnlyAuditHTTPPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatalf("解析测试数据库连接串失败: %v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET default_transaction_read_only = on`)
		return err
	}
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("创建只读连接池失败: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping 只读连接池失败: %v", err)
	}
	return pool
}

// failingGrants 模拟授权查询失败，用于验证审计接口按 500 处理
type failingGrants struct{}

// ListGrantsForUser 始终返回错误
func (failingGrants) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return nil, fmt.Errorf("授权查询失败")
}

// TestSensitiveActionAbortsWhenAuditFails 校验审计写库失败时删除主机返回 500 且主机仍在
func TestSensitiveActionAbortsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "审计失败站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "审计失败节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "审计失败主机-" + suffix, Address: "10.10.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where id = $1`, host.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
	})

	// 用已关闭的连接池构造审计服务，使所有审计写入失败
	dead, err := db.Connect(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(dead)).Register(mux, sessions)

	rec := doJSON(mux, http.MethodDelete, "/api/hosts/"+host.ID.String(),
		newTestSession(t, sessions, adminID), "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("状态码 = %d, 期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	if _, err := store.GetHost(ctx, host.ID); err != nil {
		t.Fatalf("审计失败时主机不应被删除: %v", err)
	}
}

// TestCreateHostAppendsAudit 校验成功建主机后恰好追加一条 host.create，target_id 为新主机 ID
func TestCreateHostAppendsAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "正向审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "正向审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	body := fmt.Sprintf(`{"node_id":%q,"name":"audit-host-%s","address":"10.11.0.1","port":22,"os":"linux"}`,
		node.ID.String(), suffix)
	rec := doJSON(mux, http.MethodPost, "/api/hosts", newTestSession(t, sessions, adminID), body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created inventory.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析响应失败: %v，响应 %s", err, rec.Body.String())
	}

	var count int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host.create' and target_id = $1`,
		created.ID.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("host.create 审计条数 = %d, 期望 1（主机 %s）", count, created.ID)
	}
}

// TestSuccessfulWritesAppendAudit 表驱动校验各类成功写操作都追加了对应 action 的审计
func TestSuccessfulWritesAppendAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "表驱动审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "表驱动审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "表驱动审计主机-" + suffix, Address: "10.12.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	subjectID := insertTestUser(t, pool, false)

	domainName := "表驱动审计域-" + suffix
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where site_id = $1`, site.ID)
		pool.Exec(b, `delete from business_domains where name = $1`, domainName)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	nodeCA, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	NewNodes(nodes.NewRegistry(pool, nodeCA, audit.New(pool)), nodeCA, store, audit.New(pool)).Register(mux, sessions)

	accountBody := fmt.Sprintf(`{"alias":"app","username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString([]byte("cipher")))
	cases := []struct {
		name   string
		action string
		method string
		path   string
		body   string
		status int
	}{
		{"建站点", "site.create", http.MethodPost, "/api/sites",
			fmt.Sprintf(`{"name":"表驱动新站点-%s"}`, suffix), http.StatusCreated},
		{"建节点", "node.create", http.MethodPost, "/api/nodes",
			fmt.Sprintf(`{"site_id":%q,"name":"表驱动新节点-%s"}`, site.ID.String(), suffix), http.StatusCreated},
		{"建业务域", "domain.create", http.MethodPost, "/api/domains",
			fmt.Sprintf(`{"name":%q}`, domainName), http.StatusCreated},
		{"建主机账户", "host_account.create", http.MethodPost,
			"/api/hosts/" + host.ID.String() + "/accounts", accountBody, http.StatusNoContent},
		{"建授权", "grant.create", http.MethodPost, "/api/grants",
			fmt.Sprintf(`{"subject_id":%q,"actions":["host:terminal"],"scope_type":"global"}`, subjectID.String()),
			http.StatusCreated},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSON(mux, tc.method, tc.path, cookie, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("状态码 = %d, 期望 %d，响应 %s", rec.Code, tc.status, rec.Body.String())
			}
			var count int
			if err := pool.QueryRow(ctx,
				`select count(*) from audit_logs where action = $1 and actor_id = $2`,
				tc.action, adminID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count == 0 {
				t.Fatalf("未找到 action = %q 的审计记录", tc.action)
			}
		})
	}
}

// TestMalformedWritesLeaveNoAudit 校验纯校验失败时不留下审计记录
func TestMalformedWritesLeaveNoAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "非法请求站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "非法请求节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "非法请求主机-" + suffix, Address: "10.13.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	countAudit := func() int {
		var n int
		if err := pool.QueryRow(ctx, `select count(*) from audit_logs where actor_id = $1`, adminID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := countAudit()

	badHost := fmt.Sprintf(`{"node_id":%q,"name":"bad","address":"","port":0}`, node.ID.String())
	if rec := doJSON(mux, http.MethodPost, "/api/hosts", cookie, badHost); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法主机状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	badAccount := fmt.Sprintf(`{"alias":"","username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString([]byte("cipher")))
	if rec := doJSON(mux, http.MethodPost, "/api/hosts/"+host.ID.String()+"/accounts", cookie, badAccount); rec.Code != http.StatusBadRequest {
		t.Fatalf("空别名账户状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "bad.csv", "wrong,header\n"); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 CSV 状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	if after := countAudit(); after != before {
		t.Fatalf("非法请求新增了 %d 条审计, 期望 0", after-before)
	}
}

// TestAuditHTTPPermissions 校验未登录、无授权、仅范围授权、全局 allow、含 deny 与平台管理员的访问结果
func TestAuditHTTPPermissions(t *testing.T) {
	ctx, pool := integrationPool(t)
	svc := audit.New(pool)
	inv := inventory.NewPGStore(pool)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewAudit(svc, inv).Register(mux, sessions)

	noGrant := insertTestUser(t, pool, false)
	scoped := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, scoped, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{uuid.New()})
	global := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, global, []rbac.Action{rbac.ActionAuditView}, "global", nil)
	denied := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, denied, []rbac.Action{rbac.ActionAuditView}, "global", nil)
	if _, err := pool.Exec(ctx,
		`insert into grants (subject_id, actions, scope_type, scope_ids, effect)
		 values ($1, $2, 'host', $3, 'deny')`,
		denied, []string{string(rbac.ActionAuditView)}, []uuid.UUID{uuid.New()},
	); err != nil {
		t.Fatal(err)
	}
	admin := insertTestUser(t, pool, true)

	paths := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/audit/logs"},
		{http.MethodGet, "/api/audit/export?format=jsonl"},
		{http.MethodPost, "/api/audit/verify"},
	}

	// 未登录一律 401
	for _, p := range paths {
		rec := doJSON(mux, p.method, p.path, nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("未登录 %s %s 状态码 = %d, 期望 401", p.method, p.path, rec.Code)
		}
	}

	// 无授权、仅 scoped host allow、全局 allow + 任意 scoped deny 一律 403
	for _, uid := range []struct {
		name string
		id   uuid.UUID
	}{{"无授权", noGrant}, {"仅范围授权", scoped}, {"含deny", denied}} {
		cookie := newTestSession(t, sessions, uid.id)
		for _, p := range paths {
			rec := doJSON(mux, p.method, p.path, cookie, "")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s用户 %s %s 状态码 = %d, 期望 403，响应 %s",
					uid.name, p.method, p.path, rec.Code, rec.Body.String())
			}
		}
	}

	// 全局 allow 与平台管理员 logs/export 均 200（verify 需整链有效，另行测试）
	for _, uid := range []struct {
		name string
		id   uuid.UUID
	}{{"全局allow", global}, {"平台管理员", admin}} {
		cookie := newTestSession(t, sessions, uid.id)
		for _, p := range paths[:2] {
			rec := doJSON(mux, p.method, p.path, cookie, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("%s用户 %s %s 状态码 = %d, 期望 200，响应 %s",
					uid.name, p.method, p.path, rec.Code, rec.Body.String())
			}
		}
		verify := doJSON(mux, http.MethodPost, "/api/audit/verify", cookie, "")
		if verify.Code != http.StatusOK {
			t.Fatalf("%s用户 verify 状态码 = %d, 期望 200，响应 %s",
				uid.name, verify.Code, verify.Body.String())
		}
	}

	// 验链仅允许 POST，GET 返回 405
	adminCookie := newTestSession(t, sessions, admin)
	if rec := doJSON(mux, http.MethodGet, "/api/audit/verify", adminCookie, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/audit/verify 状态码 = %d, 期望 405", rec.Code)
	}

	// 授权查询失败按 500 处理
	failMux := http.NewServeMux()
	NewAudit(svc, failingGrants{}).Register(failMux, sessions)
	failUser := insertTestUser(t, pool, false)
	failRec := doJSON(failMux, http.MethodGet, "/api/audit/logs",
		newTestSession(t, sessions, failUser), "")
	if failRec.Code != http.StatusInternalServerError {
		t.Fatalf("授权查询失败状态码 = %d, 期望 500，响应 %s", failRec.Code, failRec.Body.String())
	}
}

// TestAuditHTTPLogsFiltersAndPagination 校验审计列表过滤、分页排序、字段格式与非法参数拒绝
func TestAuditHTTPLogsFiltersAndPagination(t *testing.T) {
	ctx, pool := integrationPool(t)
	svc := audit.New(pool)
	inv := inventory.NewPGStore(pool)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewAudit(svc, inv).Register(mux, sessions)

	admin := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, admin)
	actor := insertTestUser(t, pool, false)
	var actorName string
	if err := pool.QueryRow(ctx, `select username from users where id = $1`, actor).Scan(&actorName); err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("auditlogs-%s", uuid.NewString())
	action := "test.httpaudit." + marker
	hostID := uuid.NewString()
	for i := 0; i < 3; i++ {
		detail := map[string]any{"marker": marker, "n": i}
		if i == 1 {
			detail["host_id"] = hostID
		}
		if err := svc.Log(ctx, audit.Entry{
			ActorID:    &actor,
			Action:     action,
			TargetType: "test",
			TargetID:   fmt.Sprintf("%s-%d", marker, i),
			Detail:     detail,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 分页查询：total=3，返回最新两条且按 id 降序
	rec := doJSON(mux, http.MethodGet,
		"/api/audit/logs?action="+url.QueryEscape(action)+"&limit=2&offset=0", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	var page audit.LogPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("解析列表响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if page.Total != 3 {
		t.Fatalf("total = %d, 期望 3", page.Total)
	}
	if len(page.Items) != 2 {
		t.Fatalf("items 数量 = %d, 期望 2", len(page.Items))
	}
	if page.Items[0].ID <= page.Items[1].ID {
		t.Fatalf("items 未按 id 降序: %d, %d", page.Items[0].ID, page.Items[1].ID)
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, item := range page.Items {
		if item.Action != action {
			t.Fatalf("action = %q, 期望 %q", item.Action, action)
		}
		if !hex64.MatchString(item.Hash) || !hex64.MatchString(item.PrevHash) {
			t.Fatalf("hash 非 64 位 hex: prev=%q hash=%q", item.PrevHash, item.Hash)
		}
		var detail map[string]any
		if err := json.Unmarshal(item.Detail, &detail); err != nil {
			t.Fatalf("detail 不是 JSON 对象: %s (%v)", string(item.Detail), err)
		}
		if detail["marker"] != marker {
			t.Fatalf("detail.marker = %v, 期望 %q", detail["marker"], marker)
		}
	}

	// offset 翻页到第三条
	last := doJSON(mux, http.MethodGet,
		"/api/audit/logs?action="+url.QueryEscape(action)+"&limit=2&offset=2", cookie, "")
	if last.Code != http.StatusOK {
		t.Fatalf("翻页状态码 = %d，响应 %s", last.Code, last.Body.String())
	}
	var lastPage audit.LogPage
	if err := json.Unmarshal(last.Body.Bytes(), &lastPage); err != nil {
		t.Fatal(err)
	}
	if len(lastPage.Items) != 1 {
		t.Fatalf("翻页结果 items 数量 = %d, 期望 1", len(lastPage.Items))
	}
	if lastPage.Items[0].ID >= page.Items[1].ID {
		t.Fatalf("翻页结果 id=%d 应小于 %d", lastPage.Items[0].ID, page.Items[1].ID)
	}

	// actor 精确过滤
	actorRec := doJSON(mux, http.MethodGet,
		"/api/audit/logs?action="+url.QueryEscape(action)+"&actor="+url.QueryEscape(actorName), cookie, "")
	if actorRec.Code != http.StatusOK {
		t.Fatalf("actor 过滤状态码 = %d，响应 %s", actorRec.Code, actorRec.Body.String())
	}
	var actorPage audit.LogPage
	if err := json.Unmarshal(actorRec.Body.Bytes(), &actorPage); err != nil {
		t.Fatal(err)
	}
	if actorPage.Total != 3 {
		t.Fatalf("actor 过滤 total = %d, 期望 3", actorPage.Total)
	}

	// host_id 过滤命中 detail.host_id 记录
	hostRec := doJSON(mux, http.MethodGet,
		"/api/audit/logs?action="+url.QueryEscape(action)+"&host_id="+hostID, cookie, "")
	if hostRec.Code != http.StatusOK {
		t.Fatalf("host_id 过滤状态码 = %d，响应 %s", hostRec.Code, hostRec.Body.String())
	}
	var hostPage audit.LogPage
	if err := json.Unmarshal(hostRec.Body.Bytes(), &hostPage); err != nil {
		t.Fatal(err)
	}
	if hostPage.Total != 1 || len(hostPage.Items) != 1 {
		t.Fatalf("host_id 过滤 total=%d items=%d, 期望 1", hostPage.Total, len(hostPage.Items))
	}

	// 时间相同允许（半开区间合法）
	same := url.QueryEscape("2026-01-01T00:00:00Z")
	sameRec := doJSON(mux, http.MethodGet,
		"/api/audit/logs?from="+same+"&to="+same, cookie, "")
	if sameRec.Code != http.StatusOK {
		t.Fatalf("from==to 状态码 = %d, 期望 200", sameRec.Code)
	}

	// 长度按 rune 计数：100 个中文允许，101 个拒绝
	hundred := strings.Repeat("测", 100)
	boundary := doJSON(mux, http.MethodGet,
		"/api/audit/logs?action="+url.QueryEscape(hundred)+
			"&actor="+url.QueryEscape(hundred)+
			"&target_type="+url.QueryEscape(hundred)+
			"&target_id="+url.QueryEscape(hundred), cookie, "")
	if boundary.Code != http.StatusOK {
		t.Fatalf("100 字符边界状态码 = %d, 期望 200，响应 %s", boundary.Code, boundary.Body.String())
	}

	// 非法参数一律 400
	badQueries := []string{
		"from=bad",
		"to=bad",
		"from=" + url.QueryEscape("2026-01-02T00:00:00Z") + "&to=" + url.QueryEscape("2026-01-01T00:00:00Z"),
		"host_id=bad",
		"limit=0",
		"limit=201",
		"limit=abc",
		"offset=-1",
		"offset=abc",
		"action=" + strings.Repeat("a", 101),
		"action=" + url.QueryEscape(strings.Repeat("测", 101)),
		"actor=" + strings.Repeat("a", 101),
		"target_type=" + strings.Repeat("a", 101),
		"target_id=" + strings.Repeat("a", 101),
	}
	for _, q := range badQueries {
		bad := doJSON(mux, http.MethodGet, "/api/audit/logs?"+q, cookie, "")
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("非法参数 %q 状态码 = %d, 期望 400，响应 %s", q, bad.Code, bad.Body.String())
		}
	}
}

// TestAuditHTTPExport 校验 JSONL/CSV 导出内容、响应头、审计记录与失败不输出
func TestAuditHTTPExport(t *testing.T) {
	ctx, pool := integrationPool(t)
	svc := audit.New(pool)
	inv := inventory.NewPGStore(pool)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewAudit(svc, inv).Register(mux, sessions)

	admin := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, admin)

	marker := fmt.Sprintf("auditexport-%s", uuid.NewString())
	action := "test.httpaudit." + marker
	for i := 0; i < 3; i++ {
		if err := svc.Log(ctx, audit.Entry{
			ActorID:    &admin,
			Action:     action,
			TargetType: "test",
			TargetID:   fmt.Sprintf("%s-%d", marker, i),
			Detail:     map[string]any{"marker": marker, "n": i},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// JSONL 导出
	rec := doJSON(mux, http.MethodGet,
		"/api/audit/export?format=jsonl&action="+url.QueryEscape(action), cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("JSONL 导出状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("JSONL Content-Type = %q", ct)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.Contains(cd, "attachment") || !strings.Contains(cd, ".jsonl") {
		t.Fatalf("JSONL Content-Disposition = %q", cd)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSONL 行数 = %d, 期望 3，响应 %s", len(lines), rec.Body.String())
	}
	for _, line := range lines {
		var v audit.LogView
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("JSONL 行无法解析: %v (%s)", err, line)
		}
		if v.Action != action {
			t.Fatalf("JSONL 导出包含非目标 action %q", v.Action)
		}
		if len(v.Hash) != 64 || len(v.PrevHash) != 64 {
			t.Fatalf("JSONL hash 长度异常: %q %q", v.PrevHash, v.Hash)
		}
	}

	// 本次导出应先写入 audit.export 审计
	var exportCount int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'audit.export' and actor_id = $1 and detail->>'action' = $2`,
		admin, action).Scan(&exportCount); err != nil {
		t.Fatal(err)
	}
	if exportCount < 1 {
		t.Fatalf("未找到本次导出的 audit.export 审计记录")
	}

	// CSV 导出
	csvRec := doJSON(mux, http.MethodGet,
		"/api/audit/export?format=csv&action="+url.QueryEscape(action), cookie, "")
	if csvRec.Code != http.StatusOK {
		t.Fatalf("CSV 导出状态码 = %d，响应 %s", csvRec.Code, csvRec.Body.String())
	}
	if ct := csvRec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Fatalf("CSV Content-Type = %q", ct)
	}
	if cd := csvRec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".csv") {
		t.Fatalf("CSV Content-Disposition = %q", cd)
	}
	rows, err := csv.NewReader(strings.NewReader(csvRec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("CSV 解析失败: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("CSV 行数 = %d, 期望 4（表头+3）", len(rows))
	}
	wantHeader := []string{"id", "ts", "actor_id", "actor_username", "action",
		"target_type", "target_id", "detail", "prev_hash", "hash"}
	if strings.Join(rows[0], ",") != strings.Join(wantHeader, ",") {
		t.Fatalf("CSV 表头 = %v, 期望 %v", rows[0], wantHeader)
	}
	for _, row := range rows[1:] {
		if row[4] != action {
			t.Fatalf("CSV 行 action = %q, 期望 %q", row[4], action)
		}
	}

	// 缺少或非法 format 返回 400
	for _, path := range []string{"/api/audit/export", "/api/audit/export?format=xml"} {
		bad := doJSON(mux, http.MethodGet, path, cookie, "")
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("%s 状态码 = %d, 期望 400", path, bad.Code)
		}
	}

	// 审计服务不可用（nil pool）时导出返回 500 且不输出任何导出数据
	failMux := http.NewServeMux()
	NewAudit(audit.New(nil), inv).Register(failMux, sessions)
	failed := doJSON(failMux, http.MethodGet,
		"/api/audit/export?format=jsonl&action="+url.QueryEscape(action), cookie, "")
	if failed.Code != http.StatusInternalServerError {
		t.Fatalf("审计失败导出状态码 = %d, 期望 500，响应 %s", failed.Code, failed.Body.String())
	}
	if strings.Contains(failed.Body.String(), marker) {
		t.Fatalf("审计失败时导出不应输出数据: %s", failed.Body.String())
	}

	// 只读连接池让快照查询成功但审计写入失败：仍应返回 500、无附件头、无导出数据且不落 audit.export
	var exportBefore int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'audit.export' and detail->>'action' = $1`,
		action).Scan(&exportBefore); err != nil {
		t.Fatal(err)
	}
	roPool := readOnlyAuditHTTPPool(t)
	roMux := http.NewServeMux()
	NewAudit(audit.New(roPool), inv).Register(roMux, sessions)
	roFailed := doJSON(roMux, http.MethodGet,
		"/api/audit/export?format=jsonl&action="+url.QueryEscape(action), cookie, "")
	if roFailed.Code != http.StatusInternalServerError {
		t.Fatalf("只读审计池导出状态码 = %d, 期望 500，响应 %s", roFailed.Code, roFailed.Body.String())
	}
	if cd := roFailed.Header().Get("Content-Disposition"); strings.Contains(cd, "attachment") {
		t.Fatalf("只读审计池导出失败时不应设置附件头: %q", cd)
	}
	if body := roFailed.Body.String(); strings.Contains(body, marker) || strings.Contains(body, action) {
		t.Fatalf("只读审计池导出失败时不应输出审计数据: %s", body)
	}
	var exportAfter int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'audit.export' and detail->>'action' = $1`,
		action).Scan(&exportAfter); err != nil {
		t.Fatal(err)
	}
	if exportAfter != exportBefore {
		t.Fatalf("只读审计池导出失败仍写入 audit.export: before=%d after=%d", exportBefore, exportAfter)
	}
}

// TestAuditHTTPVerify 校验验链接口正常、篡改后指出记录 id，并在清理时恢复审计链
func TestAuditHTTPVerify(t *testing.T) {
	ctx, pool := integrationPool(t)
	svc := audit.New(pool)
	inv := inventory.NewPGStore(pool)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewAudit(svc, inv).Register(mux, sessions)

	admin := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, admin)

	marker := fmt.Sprintf("auditverify-%s", uuid.NewString())
	if err := svc.Log(ctx, audit.Entry{
		ActorID:    &admin,
		Action:     "test.httpaudit.verify",
		TargetType: "test",
		TargetID:   marker,
		Detail:     map[string]any{"marker": marker, "step": 1},
	}); err != nil {
		t.Fatal(err)
	}

	var (
		targetID int64
		detail   []byte
	)
	if err := pool.QueryRow(ctx,
		`select id, detail from audit_logs where action = 'test.httpaudit.verify' and target_id = $1
		 order by id desc limit 1`, marker).Scan(&targetID, &detail); err != nil {
		t.Fatal(err)
	}

	// 与其它包的篡改测试共用同一 advisory lock 串行化篡改与验链区间
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取篡改锁连接失败: %v", err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock($1)`, auditTamperLockKey); err != nil {
		conn.Release()
		t.Fatalf("获取篡改 advisory lock 失败: %v", err)
	}
	// 无论测试成功或失败都还原 detail 并释放 advisory lock，避免污染共享库审计链
	t.Cleanup(func() {
		b := context.Background()
		defer func() {
			if _, err := conn.Exec(b, `select pg_advisory_unlock($1)`, auditTamperLockKey); err != nil {
				t.Errorf("释放篡改 advisory lock 失败: %v", err)
			}
			conn.Release()
		}()
		if _, err := pool.Exec(b,
			`update audit_logs set detail = $1::jsonb where id = $2`, string(detail), targetID); err != nil {
			t.Errorf("还原被篡改审计记录失败: %v", err)
			return
		}
		if err := svc.Verify(b); err != nil {
			t.Errorf("还原后审计链校验失败: %v", err)
		}
	})

	okRec := doJSON(mux, http.MethodPost, "/api/audit/verify", cookie, "")
	if okRec.Code != http.StatusOK {
		t.Fatalf("验链状态码 = %d，响应 %s", okRec.Code, okRec.Body.String())
	}
	var okResp struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if !okResp.OK {
		t.Fatalf("正常审计链验链失败: %s", okRec.Body.String())
	}

	// 篡改该行 detail，不更新 hash
	if _, err := pool.Exec(ctx,
		`update audit_logs set detail = jsonb_set(detail, '{step}', '999') where id = $1`, targetID); err != nil {
		t.Fatal(err)
	}
	badRec := doJSON(mux, http.MethodPost, "/api/audit/verify", cookie, "")
	if badRec.Code != http.StatusOK {
		t.Fatalf("篡改后验链状态码 = %d, 期望 200，响应 %s", badRec.Code, badRec.Body.String())
	}
	var badResp struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(badRec.Body.Bytes(), &badResp); err != nil {
		t.Fatal(err)
	}
	if badResp.OK {
		t.Fatalf("篡改后验链仍返回 ok:true")
	}
	if !strings.Contains(badResp.Message, fmt.Sprintf("%d", targetID)) {
		t.Fatalf("篡改后验链消息未包含记录 id %d: %q", targetID, badResp.Message)
	}
}
