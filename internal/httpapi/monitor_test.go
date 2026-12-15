// 文件名: monitor_test.go
// 描述: 监控查看 HTTP 接口测试：主机监控视图、告警列表可见性/筛选/分页与 Token 不泄露
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"bytes"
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
	if err := f.store.ApplySnapshot(f.ctx, sourceID, snap, now, now, now.Add(time.Minute), 7); err != nil {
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
	if err := f.store.MarkSyncFailure(f.ctx, srcID, "secret degraded detail", failAt, failAt, failAt.Add(time.Minute)); err != nil {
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

	problemsBase := "/api/monitor/problems?source_id=" + srcID.String()
	// scoped allow 仅看到 H1 告警且 hosts 仅含 H1
	rec := doJSON(f.mux, http.MethodGet, problemsBase, newTestSession(t, f.sessions, scopedID), "")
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
	rec = doJSON(f.mux, http.MethodGet, problemsBase, newTestSession(t, f.sessions, deniedID), "")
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
	rec = doJSON(f.mux, http.MethodGet, problemsBase, newTestSession(t, f.sessions, globalID), "")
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
		"/api/monitor/problems?status=resolved&severity=4&q=needle&limit=1&offset=1&source_id="+src2.String(),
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
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/problems?severity=0&source_id="+src2.String(), f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("severity=0 状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "zero-sev" {
		t.Fatalf("severity=0 筛选结果不符: %+v", page)
	}

	// 非法 severity、status、UUID、整数、超长 q 参数均返回 400
	for _, query := range []string{
		"severity=9",
		"severity=abc",
		"source_id=bad",
		"domain_id=bad",
		"host_id=bad",
		"limit=abc",
		"offset=abc",
		"status=bogus",
		"q=" + strings.Repeat("x", 201),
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
	if err := f.store.MarkSyncFailure(f.ctx, srcID, "upstream unavailable", t0.Add(2*time.Minute), t0.Add(2*time.Minute), t0.Add(3*time.Minute)); err != nil {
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

// TestMonitorAdminRequiresPlatformAdmin 验证 7 个管理接口仅平台管理员可访问：未登录 401、普通用户 403
func TestMonitorAdminRequiresPlatformAdmin(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	regularCookie := newTestSession(t, f.sessions, insertTestUser(t, f.pool, false))
	id := uuid.NewString()
	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/monitor/sources", ""},
		{http.MethodPost, "/api/monitor/sources", "{}"},
		{http.MethodPut, "/api/monitor/sources/" + id, "{}"},
		{http.MethodDelete, "/api/monitor/sources/" + id, ""},
		{http.MethodPost, "/api/monitor/sources/" + id + "/sync", ""},
		{http.MethodGet, "/api/monitor/sources/" + id + "/hosts", ""},
		{http.MethodPut, "/api/monitor/sources/" + id + "/hosts/1001/mapping", `{"host_id":null}`},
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

// TestMonitorSourceOptionsHTTP 验证来源筛选选项接口：登录后才能访问、无 monitor:view 403、仅返回 id/name 不泄露 Token
func TestMonitorSourceOptionsHTTP(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	const token = "options-secret-token-xyz"
	srcID := f.createSource(t, "options-src", "http://zabbix.test", token)

	rec := doJSON(f.mux, http.MethodGet, "/api/monitor/sources/options", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录状态码 = %d，期望 401", rec.Code)
	}
	regularID := insertTestUser(t, f.pool, false)
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/sources/options", newTestSession(t, f.sessions, regularID), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无 monitor:view 用户状态码 = %d，期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	for _, cookie := range []*http.Cookie{
		f.adminCookie,
		newTestSession(t, f.sessions, func() uuid.UUID {
			id := insertTestUser(t, f.pool, false)
			f.addGrant(t, id, "host", []uuid.UUID{uuid.New()}, "allow")
			return id
		}()),
	} {
		rec = doJSON(f.mux, http.MethodGet, "/api/monitor/sources/options", cookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("有 monitor:view 用户状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, token) || strings.Contains(body, "api_url") ||
			strings.Contains(body, "last_error") || strings.Contains(body, "token") {
			t.Fatalf("来源选项响应泄露敏感字段: %s", body)
		}
		var opts []map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &opts); err != nil {
			t.Fatalf("解析来源选项失败: %v (%s)", err, body)
		}
		var found bool
		for _, o := range opts {
			if len(o) != 2 || o["id"] == nil || o["name"] == nil {
				t.Fatalf("选项应仅含 id/name: %+v", o)
			}
			if o["id"] == srcID.String() {
				found = true
			}
		}
		if !found {
			t.Fatalf("来源选项缺少测试源 %s: %s", srcID, body)
		}
	}
}

// TestMonitorSourceCRUDHTTP 验证监控源创建/列表/更新/删除、无密钥 503、Token 不回显与更新保留密文
func TestMonitorSourceCRUDHTTP(t *testing.T) {
	f := newMonitorHTTPFixture(t)

	// 初始列表应为 [] 而非 null
	rec := doJSON(f.mux, http.MethodGet, "/api/monitor/sources", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var initial []monitor.SourceView
	if err := json.Unmarshal(rec.Body.Bytes(), &initial); err != nil {
		t.Fatalf("解析列表失败: %v (%s)", err, rec.Body.String())
	}
	if initial == nil {
		t.Fatalf("空列表应返回 []: %s", rec.Body.String())
	}

	// 无密钥 Service 创建返回 503
	noKeySvc := monitor.NewService(f.store, f.inv, audit.New(f.pool), nil)
	noKeyMux := http.NewServeMux()
	NewMonitor(noKeySvc).Register(noKeyMux, f.sessions)
	const token = "crud-secret-token-http-xyz"
	name := f.name("crud-src")
	createBody := fmt.Sprintf(
		`{"name":%q,"api_url":"http://zabbix.test/api_jsonrpc.php","web_url":"http://zabbix.test","token":%q,"sync_interval_seconds":60,"metric_keys":{"cpu":"system.cpu.load[percpu,avg1]"}}`,
		name, token)
	rec = doJSON(noKeyMux, http.MethodPost, "/api/monitor/sources", f.adminCookie, createBody)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("无密钥创建状态码 = %d，期望 503，响应 %s", rec.Code, rec.Body.String())
	}

	// 管理员创建返回 201，响应不含 Token 原文/密文字段
	rec = doJSON(f.mux, http.MethodPost, "/api/monitor/sources", f.adminCookie, createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, token) || strings.Contains(body, `"token":`) || strings.Contains(body, "token_ciphertext") {
		t.Fatalf("创建响应泄露 Token: %s", body)
	}
	var created monitor.SourceView
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析创建响应失败: %v (%s)", err, rec.Body.String())
	}
	if created.ID == uuid.Nil || created.Name != name || !created.TokenSet ||
		created.SyncIntervalSeconds != 60 || created.MetricKeys["cpu"] != "system.cpu.load[percpu,avg1]" {
		t.Fatalf("创建响应字段不符: %+v", created)
	}
	var cipherBefore []byte
	if err := f.pool.QueryRow(f.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID).Scan(&cipherBefore); err != nil {
		t.Fatal(err)
	}

	// 列表包含新源且 token_set=true，响应不含 Token
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/sources", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d，期望 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), `"token":`) {
		t.Fatalf("列表响应泄露 Token: %s", rec.Body.String())
	}
	var listed []monitor.SourceView
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("解析列表失败: %v", err)
	}
	var found bool
	for _, src := range listed {
		if src.ID == created.ID {
			found = true
			if !src.TokenSet {
				t.Fatalf("列表 token_set = false，期望 true: %+v", src)
			}
		}
	}
	if !found {
		t.Fatalf("列表未包含新建源 %s", created.ID)
	}

	// PUT 省略 token 只改同步间隔：密文保持不变
	updateBody := fmt.Sprintf(
		`{"name":%q,"api_url":"http://zabbix.test/api_jsonrpc.php","sync_interval_seconds":120}`, name)
	rec = doJSON(f.mux, http.MethodPut, "/api/monitor/sources/"+created.ID.String(), f.adminCookie, updateBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("更新状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), `"token":`) {
		t.Fatalf("更新响应泄露 Token: %s", rec.Body.String())
	}
	var updated monitor.SourceView
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("解析更新响应失败: %v", err)
	}
	if updated.SyncIntervalSeconds != 120 || updated.WebURL != "" || len(updated.MetricKeys) != 0 || !updated.TokenSet {
		t.Fatalf("更新响应字段不符: %+v", updated)
	}
	var cipherAfter []byte
	if err := f.pool.QueryRow(f.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID).Scan(&cipherAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cipherBefore, cipherAfter) {
		t.Fatalf("省略 token 更新后密文发生变化")
	}

	// PUT 不存在返回 404
	rec = doJSON(f.mux, http.MethodPut, "/api/monitor/sources/"+uuid.NewString(), f.adminCookie, updateBody)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("更新不存在源状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// 重名创建返回 409
	rec = doJSON(f.mux, http.MethodPost, "/api/monitor/sources", f.adminCookie, createBody)
	if rec.Code != http.StatusConflict {
		t.Fatalf("重名创建状态码 = %d，期望 409，响应 %s", rec.Code, rec.Body.String())
	}

	// DELETE 返回 204，列表不再包含该源
	rec = doJSON(f.mux, http.MethodDelete, "/api/monitor/sources/"+created.ID.String(), f.adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("删除状态码 = %d，期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/sources", f.adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删除后列表状态码 = %d，期望 200", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	for _, src := range listed {
		if src.ID == created.ID {
			t.Fatalf("删除后列表仍包含源 %s", created.ID)
		}
	}
}

// TestMonitorSourceCreateAuditFailClosedHTTP 验证审计服务不可用导致写审计失败时创建返回 500 且不落库
func TestMonitorSourceCreateAuditFailClosedHTTP(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	// nil 审计服务在 LogTx 内返回错误，模拟审计写库失败触发事务回滚
	deadSvc := monitor.NewService(f.store, f.inv, nil, httpMonitorSecretKey())
	mux := http.NewServeMux()
	NewMonitor(deadSvc).Register(mux, f.sessions)

	name := f.name("audit-fail-src")
	body := fmt.Sprintf(
		`{"name":%q,"api_url":"http://zabbix.test/api_jsonrpc.php","token":"audit-fail-token"}`, name)
	rec := doJSON(mux, http.MethodPost, "/api/monitor/sources", f.adminCookie, body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("审计失败状态码 = %d，期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	var count int
	if err := f.pool.QueryRow(f.ctx,
		`select count(*) from monitor_sources where name = $1`, name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("审计失败仍落库监控源 %d 条", count)
	}
}

// TestMonitorSourcesSyncAndHostsHTTP 验证立即同步刷新 next_sync_at、主机列表筛选/搜索/分页与参数校验
func TestMonitorSourcesSyncAndHostsHTTP(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	f.createHost(t, "alpha-host", "10.254.63.1")
	f.createHost(t, "beta-host", "10.254.63.2")
	srcID := f.createSource(t, "sync-hosts-src", "http://zabbix.test", "sync-hosts-token")

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	snap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "101", Name: "z-alpha", TechnicalName: "z-alpha-tech", IP: "10.254.63.1", Monitored: true},
			{ZabbixHostID: "102", Name: "z-beta", TechnicalName: "z-beta-tech", IP: "10.254.63.2", Monitored: true},
			{ZabbixHostID: "103", Name: "z-gamma", TechnicalName: "z-gamma-tech", IP: "10.254.63.3", Monitored: true},
		},
		Metrics: map[string]map[string]monitor.RemoteMetric{},
	}
	f.applySnapshot(t, srcID, snap, base)

	// 先把 next_sync_at 推到未来，验证 sync 将其重置为当前附近
	if _, err := f.pool.Exec(f.ctx,
		`update monitor_sources set next_sync_at = now() + interval '1 hour' where id = $1`, srcID); err != nil {
		t.Fatal(err)
	}
	rec := doJSON(f.mux, http.MethodPost, "/api/monitor/sources/"+srcID.String()+"/sync", f.adminCookie, "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("立即同步状态码 = %d，期望 202，响应 %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() > 0 && !strings.Contains(rec.Body.String(), "queued") {
		t.Fatalf("立即同步响应体不符: %s", rec.Body.String())
	}
	var nextSync time.Time
	if err := f.pool.QueryRow(f.ctx,
		`select next_sync_at from monitor_sources where id = $1`, srcID).Scan(&nextSync); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(nextSync); d < -time.Minute || d > time.Minute {
		t.Fatalf("next_sync_at 未重置到当前附近: %v", nextSync)
	}

	// 不存在源立即同步返回 404
	rec = doJSON(f.mux, http.MethodPost, "/api/monitor/sources/"+uuid.NewString()+"/sync", f.adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在源同步状态码 = %d，期望 404", rec.Code)
	}

	hostsURL := "/api/monitor/sources/" + srcID.String() + "/hosts"
	getHosts := func(query string) monitor.SourceHostPage {
		t.Helper()
		rec := doJSON(f.mux, http.MethodGet, hostsURL+query, f.adminCookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("主机列表 %q 状态码 = %d，期望 200，响应 %s", query, rec.Code, rec.Body.String())
		}
		var page monitor.SourceHostPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("解析主机列表失败: %v (%s)", err, rec.Body.String())
		}
		return page
	}

	// 默认列表返回全部 3 台，z-alpha 已自动映射，z-gamma 未映射
	all := getHosts("")
	if all.Total != 3 || len(all.Items) != 3 {
		t.Fatalf("全部主机列表不符: %+v", all)
	}
	byID := map[string]monitor.SourceHost{}
	for _, item := range all.Items {
		byID[item.ZabbixHostID] = item
	}
	if byID["101"].HostID == nil || byID["103"].HostID != nil {
		t.Fatalf("自动映射结果不符: %+v", all.Items)
	}

	unmapped := getHosts("?mapping=unmapped")
	if unmapped.Total != 1 || len(unmapped.Items) != 1 || unmapped.Items[0].ZabbixHostID != "103" {
		t.Fatalf("unmapped 筛选不符: %+v", unmapped)
	}
	mapped := getHosts("?mapping=mapped")
	if mapped.Total != 2 || len(mapped.Items) != 2 {
		t.Fatalf("mapped 筛选不符: %+v", mapped)
	}
	for _, item := range mapped.Items {
		if item.HostID == nil {
			t.Fatalf("mapped 筛选返回未映射主机: %+v", item)
		}
	}

	// q 模糊搜索技术名与 IP
	byTech := getHosts("?q=gamma-tech")
	if byTech.Total != 1 || len(byTech.Items) != 1 || byTech.Items[0].ZabbixHostID != "103" {
		t.Fatalf("q 技术名搜索不符: %+v", byTech)
	}
	byIP := getHosts("?q=10.254.63.2")
	if byIP.Total != 1 || len(byIP.Items) != 1 || byIP.Items[0].ZabbixHostID != "102" {
		t.Fatalf("q IP 搜索不符: %+v", byIP)
	}

	// 分页保留 total
	paged := getHosts("?limit=1&offset=1")
	if paged.Total != 3 || len(paged.Items) != 1 {
		t.Fatalf("分页结果不符: %+v", paged)
	}

	// 非法 mapping/limit/offset 均返回 400
	for _, query := range []string{
		"?mapping=bogus",
		"?limit=abc",
		"?limit=0",
		"?limit=501",
		"?limit=-1",
		"?offset=-1",
		"?offset=abc",
		"?q=" + strings.Repeat("x", 201),
	} {
		rec = doJSON(f.mux, http.MethodGet, hostsURL+query, f.adminCookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法参数 %s 状态码 = %d，期望 400，响应 %s", query, rec.Code, rec.Body.String())
		}
	}

	// 不存在源返回 404
	rec = doJSON(f.mux, http.MethodGet, "/api/monitor/sources/"+uuid.NewString()+"/hosts", f.adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在源主机列表状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestMonitorMappingHTTP 验证手工绑定/解绑/恢复自动、审计与 Token 不泄露及各类错误码
func TestMonitorMappingHTTP(t *testing.T) {
	f := newMonitorHTTPFixture(t)
	h1 := f.createHost(t, "map-h1", "10.254.64.1")
	h2 := f.createHost(t, "map-h2", "10.254.64.2")
	hArchived := f.createHost(t, "map-archived", "10.254.64.3")
	if err := f.inv.ArchiveHost(f.ctx, hArchived); err != nil {
		t.Fatal(err)
	}

	const token = "mapping-secret-token-http"
	srcID := f.createSource(t, "mapping-src", "http://zabbix.test", token)
	base := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	snap := monitor.RemoteSnapshot{
		Hosts: []monitor.ZabbixHost{
			{ZabbixHostID: "201", Name: "z-map", TechnicalName: "z-map-tech", IP: "10.254.64.1", Monitored: true},
		},
		Metrics: map[string]map[string]monitor.RemoteMetric{},
	}
	f.applySnapshot(t, srcID, snap, base)
	mappingURL := "/api/monitor/sources/" + srcID.String() + "/hosts/201/mapping"

	// 绑定 h2 返回 200、manual + host_id=h2
	rec := doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, fmt.Sprintf(`{"host_id":%q}`, h2.String()))
	if rec.Code != http.StatusOK {
		t.Fatalf("绑定状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var host monitor.SourceHost
	if err := json.Unmarshal(rec.Body.Bytes(), &host); err != nil {
		t.Fatalf("解析绑定响应失败: %v (%s)", err, rec.Body.String())
	}
	if host.Mapping != "manual" || host.HostID == nil || *host.HostID != h2 {
		t.Fatalf("绑定结果不符: %+v", host)
	}

	// 审计存在且 detail 不含 Token
	var detail string
	if err := f.pool.QueryRow(f.ctx,
		`select detail::text from audit_logs where action = 'monitor.mapping.update' and target_id = $1 order by id desc limit 1`,
		srcID.String()).Scan(&detail); err != nil {
		t.Fatalf("查询映射审计失败: %v", err)
	}
	if strings.Contains(detail, token) {
		t.Fatalf("映射审计 detail 泄露 Token: %s", detail)
	}
	if !strings.Contains(detail, "201") || !strings.Contains(detail, h2.String()) {
		t.Fatalf("映射审计 detail 缺少关键字段: %s", detail)
	}

	// 未知 mode、缺 host_id 键、空对象、非法 host_id 均返回 400
	for _, body := range []string{
		`{}`,
		`{"mode":"bogus"}`,
		`{"mode":"manual"}`,
		`{"mode":"bogus","host_id":null}`,
		`{"host_id":"not-a-uuid"}`,
	} {
		rec = doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法映射请求 %s 状态码 = %d，期望 400，响应 %s", body, rec.Code, rec.Body.String())
		}
	}

	// 解绑返回 manual + host_id=null
	rec = doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, `{"host_id":null}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("解绑状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &host); err != nil {
		t.Fatalf("解析解绑响应失败: %v", err)
	}
	if host.Mapping != "manual" || host.HostID != nil {
		t.Fatalf("解绑结果不符: %+v", host)
	}

	// 恢复自动按 IP 重算，绑定到 h1
	rec = doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, `{"mode":"auto"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复自动状态码 = %d，期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &host); err != nil {
		t.Fatalf("解析自动映射响应失败: %v", err)
	}
	if host.Mapping != "auto" || host.HostID == nil || *host.HostID != h1 {
		t.Fatalf("恢复自动结果不符: %+v", host)
	}

	// 绑定归档主机 409
	rec = doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, fmt.Sprintf(`{"host_id":%q}`, hArchived.String()))
	if rec.Code != http.StatusConflict {
		t.Fatalf("绑定归档主机状态码 = %d，期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	// 绑定不存在主机 404
	rec = doJSON(f.mux, http.MethodPut, mappingURL, f.adminCookie, fmt.Sprintf(`{"host_id":%q}`, uuid.NewString()))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("绑定不存在主机状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	// 未知源 404
	rec = doJSON(f.mux, http.MethodPut,
		"/api/monitor/sources/"+uuid.NewString()+"/hosts/201/mapping", f.adminCookie, `{"mode":"auto"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知源映射状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	// 未知 zhostid 404
	rec = doJSON(f.mux, http.MethodPut,
		"/api/monitor/sources/"+srcID.String()+"/hosts/999/mapping", f.adminCookie, `{"mode":"auto"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知 zhost 映射状态码 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}
}
