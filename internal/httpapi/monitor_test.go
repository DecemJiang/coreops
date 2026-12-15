// 文件名: monitor_test.go
// 描述: 监控查看 HTTP 接口测试：主机监控视图、告警列表可见性/筛选/分页与 Token 不泄露
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/monitor"
	"github.com/coreops/coreops/internal/rbac"
)

// monitorHTTPFixture 监控 HTTP 接口测试环境，负责基础资源创建、路由注册与逆序清理
type monitorHTTPFixture struct {
	ctx         context.Context
	pool        *pgxpool.Pool
	inv         *inventory.PGStore
	store       *monitor.Store
	svc         *monitor.Service
	sessions    *auth.Sessions
	mux         *http.ServeMux
	suffix      string
	siteID      uuid.UUID
	nodeID      uuid.UUID
	adminID     uuid.UUID
	adminCookie *http.Cookie
}

// httpMonitorSecretKey 返回固定的 32 字节测试密钥
func httpMonitorSecretKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// newMonitorHTTPFixture 创建站点、节点、平台管理员，并注册监控查看路由
func newMonitorHTTPFixture(t *testing.T) *monitorHTTPFixture {
	t.Helper()
	ctx, pool := integrationPool(t)
	inv := inventory.NewPGStore(pool)
	suffix := uuid.NewString()
	site, err := inv.CreateSite(ctx, "monitor-http-site-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := inv.CreateNode(ctx, site.ID, "monitor-http-node-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	store := monitor.NewStore(pool)
	svc := monitor.NewService(store, inv, audit.New(pool), httpMonitorSecretKey())
	adminID := insertTestUser(t, pool, true)
	sessions := auth.NewSessions(pool, time.Hour)
	f := &monitorHTTPFixture{
		ctx:      ctx,
		pool:     pool,
		inv:      inv,
		store:    store,
		svc:      svc,
		sessions: sessions,
		suffix:   suffix,
		siteID:   site.ID,
		nodeID:   node.ID,
		adminID:  adminID,
	}
	f.adminCookie = newTestSession(t, sessions, adminID)
	f.mux = http.NewServeMux()
	NewMonitor(svc).Register(f.mux, sessions)
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from monitor_sources where name like '%' || $1 || '%'`, suffix)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	return f
}

// name 生成带唯一后缀的名称，便于清理
func (f *monitorHTTPFixture) name(label string) string {
	return label + "-" + f.suffix
}

// createHost 创建一台测试主机，返回主机 ID
func (f *monitorHTTPFixture) createHost(t *testing.T, label, address string) uuid.UUID {
	t.Helper()
	h, err := f.inv.CreateHost(f.ctx, inventory.Host{
		NodeID:  f.nodeID,
		Name:    f.name(label),
		Address: address,
		Port:    22,
		OS:      "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	return h.ID
}

// createSource 通过监控服务创建监控源（真实加密 Token），返回源 ID
func (f *monitorHTTPFixture) createSource(t *testing.T, label, webURL, token string) uuid.UUID {
	t.Helper()
	view, err := f.svc.CreateSource(f.ctx, &f.adminID, monitor.SourceInput{
		Name:                f.name(label),
		APIURL:              "http://zabbix.test/api_jsonrpc.php",
		WebURL:              webURL,
		Token:               token,
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	})
	if err != nil {
		t.Fatalf("创建监控源失败: %v", err)
	}
	return view.ID
}

// addGrant 为指定用户写入一条 monitor:view 授权，effect 为 allow 或 deny
func (f *monitorHTTPFixture) addGrant(t *testing.T, userID uuid.UUID, scopeType string, ids []uuid.UUID, effect string) {
	t.Helper()
	if ids == nil {
		ids = []uuid.UUID{}
	}
	if _, err := f.pool.Exec(f.ctx, `
		insert into grants (subject_id, actions, scope_type, scope_ids, effect)
		values ($1, $2, $3, $4, $5)`,
		userID, []string{string(rbac.ActionMonitorView)}, scopeType, ids, effect,
	); err != nil {
		t.Fatal(err)
	}
}

// applySnapshot 通过监控存储层应用一次快照，驱动主机映射、指标与告警落库
func (f *monitorHTTPFixture) applySnapshot(t *testing.T, sourceID uuid.UUID, snap monitor.RemoteSnapshot, now time.Time) {
	t.Helper()
	if err := f.store.ApplySnapshot(f.ctx, sourceID, snap, now, now.Add(time.Minute), 7); err != nil {
		t.Fatalf("应用监控快照失败: %v", err)
	}
}

// monitorHTTPTimePtr 返回时间指针，便于构造可选时间字段
func monitorHTTPTimePtr(t time.Time) *time.Time {
	return &t
}

// TestHostMonitorEndpoint 验证主机监控接口的认证、授权、错误码、指标/告警视图与降级不泄露 last_error
func TestHostMonitorEndpoint(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	h1 := f.createHost(t, "host-1", "10.254.60.1")
	t0 := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)

	srcID := f.createSource(t, "host-monitor-src", "http://zabbix.example/", "host-monitor-token")
	snap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "1001", Name: "z-h1", TechnicalName: f.name("host-1"), Monitored: true},
		},
		Problems: []monitor.RemoteProblem{
			{EventID: "ev-1", TriggerID: "trig/1", Name: "CPU high", Severity: 4, Clock: t0},
		},
		TriggerHosts: map[string][]string{"trig/1": {"1001"}},
		Metrics: map[string]map[string]monitor.RemoteMetric{
			"1001": {
				monitor.MetricCPU:    {Value: "0.42", Clock: monitorHTTPTimePtr(t0)},
				monitor.MetricMemory: {Value: "55", Units: "%", Clock: monitorHTTPTimePtr(t0)},
				monitor.MetricDisk:   {Value: "30", Units: "%", Clock: monitorHTTPTimePtr(t0)},
				monitor.MetricUptime: {Value: "1000", Units: "s", Clock: monitorHTTPTimePtr(t0)},
			},
		},
	}
	f.applySnapshot(t, srcID, snap, t0.Add(time.Minute))

	// 未登录返回 401
	rec := doJSON(f.mux, http.MethodGet, "/api/hosts/"+h1.String()+"/monitor", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录状态码 = %d，期望 401", rec.Code)
	}
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("告警列表未登录状态码 = %d，期望 401", rec.Code)
	}

	// 非法路径 UUID 返回 400
	rec = doJSON(f.mux, http.MethodGet, "/api/hosts/not-a-uuid/monitor", f.adminCookie, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法主机 ID 状态码 = %d，期望 400", rec.Code)
	}

	// 不存在主机返回 404
	rec = doJSON(f.mux, http.MethodGet, "/api/hosts/"+uuid.NewString()+"/monitor", f.adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在主机状态码 = %d，期望 404", rec.Code)
	}

	// 无权用户返回 403
	noGrantID := insertTestUser(t, f.pool, false)
	rec = doJSON(f.mux, http.MethodGet, "/api/hosts/"+h1.String()+"/monitor", newTestSession(t, f.sessions, noGrantID), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无权用户状态码 = %d，期望 403", rec.Code)
	}

	// 主机范围授权用户返回 200，指标 4 项且告警带跳转链接
	scopedID := insertTestUser(t, f.pool, false)
	f.addGrant(t, scopedID, "host", []uuid.UUID{h1}, "allow")
	rec = doJSON(f.mux, http.MethodGet, "/api/hosts/"+h1.String()+"/monitor", newTestSession(t, f.sessions, scopedID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("授权用户状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var view monitor.HostMonitorView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("解析主机监控响应失败: %v (%s)", err, rec.Body.String())
	}
	if len(view.Sources) != 1 {
		t.Fatalf("监控源数 = %d，期望 1", len(view.Sources))
	}
	srcView := view.Sources[0]
	if srcView.SourceID != srcID || srcView.ZabbixHostID != "1001" || srcView.Status != "ok" {
		t.Fatalf("监控源视图字段不符: %+v", srcView)
	}
	if len(srcView.Metrics) != 4 {
		t.Fatalf("指标数 = %d，期望 4", len(srcView.Metrics))
	}
	if srcView.Metrics[0].Key != monitor.MetricCPU || srcView.Metrics[0].Value != "0.42" || srcView.Metrics[0].Label == "" {
		t.Fatalf("CPU 指标不符: %+v", srcView.Metrics[0])
	}
	wantLink := "http://zabbix.example/tr_events.php?triggerid=trig%2F1&eventid=ev-1"
	if len(srcView.Problems) != 1 || srcView.Problems[0].Link != wantLink {
		t.Fatalf("主机告警链接不符: %+v，期望 %q", srcView.Problems, wantLink)
	}

	// 源降级后仍返回旧数据与 degraded 状态，响应不包含 last_error 或错误详情
	failAt := t0.Add(time.Hour)
	if err := f.store.MarkSyncFailure(f.ctx, srcID, "secret degraded detail", failAt, failAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(f.mux, http.MethodGet, "/api/hosts/"+h1.String()+"/monitor", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("降级后状态码 = %d，期望 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "last_error") || strings.Contains(body, "secret degraded detail") {
		t.Fatalf("主机监控响应泄露 last_error: %s", body)
	}
	var degraded monitor.HostMonitorView
	if err := json.Unmarshal(rec.Body.Bytes(), &degraded); err != nil {
		t.Fatal(err)
	}
	if len(degraded.Sources) != 1 || degraded.Sources[0].Status != "degraded" || len(degraded.Sources[0].Metrics) != 4 {
		t.Fatalf("降级源视图不符: %+v", degraded.Sources)
	}
}

// TestMonitorProblemsEndpoint 验证告警列表可见性、查询参数传递、分页与非法参数 400
func TestMonitorProblemsEndpoint(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	h1 := f.createHost(t, "host-1", "10.254.61.1")
	h2 := f.createHost(t, "host-2", "10.254.61.2")
	base := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

	srcID := f.createSource(t, "vis-src", "http://zabbix.test", "vis-token")
	visSnap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "1", Name: "z-h1", TechnicalName: f.name("host-1"), Monitored: true},
			{ZabbixHostID: "2", Name: "z-h2", TechnicalName: f.name("host-2"), Monitored: true},
			{ZabbixHostID: "9", Name: "z-unmapped-" + f.suffix, TechnicalName: "z-unmapped-" + f.suffix, Monitored: true},
		},
		Problems: []monitor.RemoteProblem{
			{EventID: "p1", TriggerID: "t1", Name: "P1 on H1", Severity: 3, Clock: base},
			{EventID: "p2", TriggerID: "t2", Name: "P2 on H2", Severity: 4, Clock: base.Add(time.Minute)},
			{EventID: "p3", TriggerID: "t3", Name: "P3 unmapped", Severity: 5, Clock: base.Add(2 * time.Minute)},
		},
		TriggerHosts: map[string][]string{
			"t1": {"1"},
			"t2": {"2"},
			"t3": {"9"},
		},
		Metrics: map[string]map[string]monitor.RemoteMetric{},
	}
	f.applySnapshot(t, srcID, visSnap, base.Add(5*time.Minute))

	scopedID := insertTestUser(t, f.pool, false)
	f.addGrant(t, scopedID, "host", []uuid.UUID{h1}, "allow")
	deniedID := insertTestUser(t, f.pool, false)
	f.addGrant(t, deniedID, "host", []uuid.UUID{h1}, "allow")
	f.addGrant(t, deniedID, "host", []uuid.UUID{h1}, "deny")
	globalID := insertTestUser(t, f.pool, false)
	f.addGrant(t, globalID, "global", nil, "allow")

	// scoped allow 仅看到 H1 告警且 hosts 仅含 H1
	rec := doJSON(f.mux, http.MethodGet, "/api/monitor/problems", newTestSession(t, f.sessions, scopedID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped 用户状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var page monitor.ProblemPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("解析告警列表失败: %v (%s)", err, rec.Body.String())
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "p1" {
		t.Fatalf("scoped 用户应仅看到 p1: %+v", page)
	}
	if len(page.Items[0].Hosts) != 1 || page.Items[0].Hosts[0].HostID == nil ||
		*page.Items[0].Hosts[0].HostID != h1 {
		t.Fatalf("scoped 告警 hosts 应仅含 H1: %+v", page.Items[0].Hosts)
	}

	// allow 与 deny 同时命中时 deny 优先，无可见告警且 items 为空数组
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems", newTestSession(t, f.sessions, deniedID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("deny 用户状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 0 || len(page.Items) != 0 || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("deny 优先应无可见告警且 items 为 []: %s", rec.Body.String())
	}

	// 全局 allow 无 deny 可见 3 条，包含未映射告警
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems", newTestSession(t, f.sessions, globalID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("全局用户状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("全局用户应看到 3 条告警: %+v", page)
	}
	var foundUnmapped bool
	for _, item := range page.Items {
		switch item.EventID {
		case "p2":
			if len(item.Hosts) != 1 || item.Hosts[0].HostID == nil || *item.Hosts[0].HostID != h2 {
				t.Fatalf("p2 hosts 字段不符: %+v", item.Hosts)
			}
		case "p3":
			foundUnmapped = true
			if len(item.Hosts) != 1 || item.Hosts[0].HostID != nil || item.Hosts[0].ZabbixHostID != "9" {
				t.Fatalf("未映射告警 hosts 字段不符: %+v", item.Hosts)
			}
		}
	}
	if !foundUnmapped {
		t.Fatalf("全局用户应看到未映射告警 p3: %+v", page.Items)
	}

	// 第二个源补充分页与 severity=0 用例数据
	src2 := f.createSource(t, "page-src", "http://zabbix.test", "page-token")
	resolvedA := base.Add(20 * time.Minute)
	resolvedB := base.Add(21 * time.Minute)
	pageSnap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "21", Name: "z-p", TechnicalName: f.name("host-1"), Monitored: true},
		},
		Problems: []monitor.RemoteProblem{
			{EventID: "needle-old", TriggerID: "tn-old", Name: "Needle resolved old", Severity: 4, Clock: base.Add(10 * time.Minute), Resolved: true, ResolvedAt: &resolvedA},
			{EventID: "needle-new", TriggerID: "tn-new", Name: "Needle resolved new", Severity: 4, Clock: base.Add(11 * time.Minute), Resolved: true, ResolvedAt: &resolvedB},
			{EventID: "zero-sev", TriggerID: "tz", Name: "Zero severity problem", Severity: 0, Clock: base.Add(12 * time.Minute)},
		},
		TriggerHosts: map[string][]string{
			"tn-old": {"21"},
			"tn-new": {"21"},
			"tz":     {"21"},
		},
		Metrics: map[string]map[string]monitor.RemoteMetric{},
	}
	f.applySnapshot(t, src2, pageSnap, base.Add(30*time.Minute))

	// status/severity/q/limit/offset 查询参数传递与分页顺序（新在前，offset=1 取较旧一条）
	rec = doJSON(f.mux, http.MethodGet,
		"/api/monitor/problems?status=resolved&severity=4&q=needle&limit=1&offset=1",
		f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("分页查询状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 1 || page.Items[0].EventID != "needle-old" {
		t.Fatalf("分页结果不符: %+v", page)
	}
	if page.Items[0].Status != "resolved" || page.Items[0].Severity != 4 ||
		!strings.Contains(page.Items[0].Link, "tr_events.php?triggerid=tn-old&eventid=needle-old") {
		t.Fatalf("分页条目字段不符: %+v", page.Items[0])
	}

	// severity=0 需与未传区分，只命中 severity=0 的告警
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems?severity=0", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("severity=0 状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "zero-sev" {
		t.Fatalf("severity=0 筛选结果不符: %+v", page)
	}

	// 非法 severity、status、UUID、整数参数均返回 400
	for _, query := range []string{
		"severity=9",
		"severity=abc",
		"source_id=bad",
		"domain_id=bad",
		"host_id=bad",
		"limit=abc",
		"offset=abc",
		"status=bogus",
	} {
		rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems?"+query, f.adminCookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法参数 %s 状态码 = %d，期望 400，响应 %s", query, rec.Code, rec.Body.String())
		}
	}
}

// TestMonitorEndpointsTokenNeverInResponse 验证两个查看接口响应体不包含源 Token 原文、密文或 last_error
func TestMonitorEndpointsTokenNeverInResponse(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	h1 := f.createHost(t, "token-host", "10.254.62.1")
	const token = "super-secret-zabbix-token-xyz"
	srcID := f.createSource(t, "token-src", "http://zabbix.test", token)

	var cipher []byte
	if err := f.pool.QueryRow(f.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, srcID).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	if len(cipher) == 0 || strings.Contains(string(cipher), token) {
		t.Fatalf("源 Token 密文落库异常: len=%d", len(cipher))
	}

	t0 := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	snap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "71", Name: "z-token", TechnicalName: f.name("token-host"), Monitored: true},
		},
		Problems: []monitor.RemoteProblem{
			{EventID: "ev-token", TriggerID: "trig-token", Name: "Token test problem", Severity: 2, Clock: t0},
		},
		TriggerHosts: map[string][]string{"trig-token": {"71"}},
		Metrics: map[string]map[string]monitor.RemoteMetric{
			"71": {monitor.MetricCPU: {Value: "0.1", Clock: monitorHTTPTimePtr(t0)}},
		},
	}
	f.applySnapshot(t, srcID, snap, t0.Add(time.Minute))
	if err := f.store.MarkSyncFailure(f.ctx, srcID, "upstream unavailable", t0.Add(2*time.Minute), t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		"/api/hosts/" + h1.String() + "/monitor",
		"/api/monitor/problems",
	} {
		rec := doJSON(f.mux, http.MethodGet, path, f.adminCookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s 状态码 = %d，期望 200，响应 %s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, token) {
			t.Fatalf("GET %s 响应泄露 Token 原文: %s", path, body)
		}
		if strings.Contains(body, string(cipher)) || strings.Contains(body, "token_ciphertext") {
			t.Fatalf("GET %s 响应泄露 Token 密文: %s", path, body)
		}
		if strings.Contains(body, "last_error") || strings.Contains(body, "upstream unavailable") {
			t.Fatalf("GET %s 响应泄露 last_error: %s", path, body)
		}
	}
}
