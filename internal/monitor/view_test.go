// 文件名: view_test.go
// 描述: 监控查看服务（主机监控视图与全局告警列表）的权限、分页、筛选与清理集成测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// newViewTestEnv 构造带监控查看服务的测试环境
func newViewTestEnv(t *testing.T) (*monitorTestEnv, *Service) {
	t.Helper()
	env := newMonitorTestEnv(t)
	inv := inventory.NewPGStore(env.pool)
	return env, NewService(env.store, inv, env.auditor, pollerTestKey)
}

// viewTestUser 构造测试用户主体
func viewTestUser(e *monitorTestEnv, admin bool) auth.User {
	return auth.User{ID: e.userID, IsPlatformAdmin: admin}
}

// createDomainRow 创建测试业务域并在清理时解除主机引用后删除
func (e *monitorTestEnv) createDomainRow(t *testing.T, label string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := e.pool.QueryRow(e.ctx,
		`insert into business_domains (name) values ($1) returning id`, e.name(label),
	).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		e.pool.Exec(c, `update hosts set domain_id = null where domain_id = $1`, id)
		e.pool.Exec(c, `delete from business_domains where id = $1`, id)
	})
	return id
}

// setHostDomain 设置测试主机所属业务域
func (e *monitorTestEnv) setHostDomain(t *testing.T, hostID, domainID uuid.UUID) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx,
		`update hosts set domain_id = $2 where id = $1`, hostID, domainID); err != nil {
		t.Fatal(err)
	}
}

// createViewSource 创建测试监控源
func (e *monitorTestEnv) createViewSource(t *testing.T, label, webURL string) Source {
	t.Helper()
	src, err := e.store.CreateSource(e.ctx, Source{
		Name:                e.name(label),
		APIURL:              "http://zabbix.test/api_jsonrpc.php",
		WebURL:              webURL,
		TokenCiphertext:     []byte("0123456789abcdef-cipher"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}, nil)
	if err != nil {
		t.Fatalf("创建测试监控源失败: %v", err)
	}
	return src
}

// mapViewHost 插入一条 Zabbix 主机映射记录，hostID 为 nil 表示未映射
func (e *monitorTestEnv) mapViewHost(t *testing.T, sourceID uuid.UUID, zhostID, zname string, hostID *uuid.UUID) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx, `
		insert into monitor_hosts (source_id, zabbix_hostid, name, technical_name, ip, mapping, host_id)
		values ($1, $2, $3, $3, '', 'manual', $4)`,
		sourceID, zhostID, zname, nullableUUID(hostID),
	); err != nil {
		t.Fatal(err)
	}
}

// insertViewProblem 插入告警及其主机关联
func (e *monitorTestEnv) insertViewProblem(t *testing.T, sourceID uuid.UUID, eventID, triggerID, name string, severity int, status string, startedAt time.Time, resolvedAt *time.Time, ack bool, zhostIDs ...string) {
	t.Helper()
	var resolvedArg any
	if resolvedAt != nil {
		resolvedArg = *resolvedAt
	}
	if _, err := e.pool.Exec(e.ctx, `
		insert into monitor_problems
			(source_id, eventid, triggerid, name, severity, status, started_at, resolved_at, acknowledged)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		sourceID, eventID, triggerID, name, severity, status, startedAt, resolvedArg, ack,
	); err != nil {
		t.Fatal(err)
	}
	for _, zh := range zhostIDs {
		if _, err := e.pool.Exec(e.ctx, `
			insert into monitor_problem_hosts (source_id, eventid, zabbix_hostid)
			values ($1, $2, $3) on conflict do nothing`,
			sourceID, eventID, zh,
		); err != nil {
			t.Fatal(err)
		}
	}
}

// insertViewMetric 插入一条指标快照
func (e *monitorTestEnv) insertViewMetric(t *testing.T, sourceID uuid.UUID, zhostID, metric, value, units string, clock *time.Time) {
	t.Helper()
	var clockArg any
	if clock != nil {
		clockArg = *clock
	}
	if _, err := e.pool.Exec(e.ctx, `
		insert into monitor_metrics (source_id, zabbix_hostid, metric, value, units, clock)
		values ($1, $2, $3, $4, $5, $6)`,
		sourceID, zhostID, metric, value, units, clockArg,
	); err != nil {
		t.Fatal(err)
	}
}

// addViewGrant 为当前测试用户写入一条授权
func (e *monitorTestEnv) addViewGrant(t *testing.T, g rbac.Grant) {
	t.Helper()
	g.SubjectID = e.userID
	if _, err := inventory.NewPGStore(e.pool).CreateGrant(e.ctx, g); err != nil {
		t.Fatal(err)
	}
}

// clearViewGrants 清空当前测试用户授权
func (e *monitorTestEnv) clearViewGrants(t *testing.T) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx,
		`delete from grants where subject_id = $1`, e.userID); err != nil {
		t.Fatal(err)
	}
}

// findProblem 按 eventid 在告警列表中查找条目
func findProblem(items []SourceProblem, eventID string) (SourceProblem, bool) {
	for _, item := range items {
		if item.EventID == eventID {
			return item, true
		}
	}
	return SourceProblem{}, false
}

// TestGetHostMonitorForbiddenAndNotFound 验证主机监控视图的 404/403、管理员与主机范围授权
func TestGetHostMonitorForbiddenAndNotFound(t *testing.T) {
	env, svc := newViewTestEnv(t)
	host := env.createHost(t, env.name("h1"), "10.20.0.1", false)
	user := viewTestUser(env, false)
	admin := viewTestUser(env, true)

	if _, err := svc.GetHostMonitor(env.ctx, admin, uuid.New()); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("不存在主机应返回 ErrHostNotFound，实际 %v", err)
	}
	if _, err := svc.GetHostMonitor(env.ctx, user, host); !errors.Is(err, ErrForbidden) {
		t.Fatalf("无权用户应返回 ErrForbidden，实际 %v", err)
	}

	src := env.createViewSource(t, "view-src", "http://zabbix.test")
	env.mapViewHost(t, src.ID, "1001", "z-host-1", &host)

	view, err := svc.GetHostMonitor(env.ctx, admin, host)
	if err != nil {
		t.Fatalf("平台管理员查看失败: %v", err)
	}
	if len(view.Sources) != 1 || view.Sources[0].SourceID != src.ID ||
		view.Sources[0].ZabbixHostID != "1001" || view.Sources[0].ZabbixHostName != "z-host-1" {
		t.Fatalf("管理员视图不符: %+v", view.Sources)
	}

	env.addViewGrant(t, rbac.Grant{
		Actions:   []rbac.Action{rbac.ActionMonitorView},
		ScopeType: "host",
		ScopeIDs:  []uuid.UUID{host},
		Effect:    "allow",
	})
	view, err = svc.GetHostMonitor(env.ctx, user, host)
	if err != nil {
		t.Fatalf("主机范围授权查看失败: %v", err)
	}
	if len(view.Sources) != 1 {
		t.Fatalf("范围授权视图来源数 = %d，期望 1", len(view.Sources))
	}

	// 已归档主机仍允许查看映射数据
	archived := env.createHost(t, env.name("h-arch"), "10.20.0.2", true)
	env.mapViewHost(t, src.ID, "1002", "z-host-arch", &archived)
	env.clearViewGrants(t)
	env.addViewGrant(t, rbac.Grant{
		Actions:   []rbac.Action{rbac.ActionMonitorView},
		ScopeType: "host",
		ScopeIDs:  []uuid.UUID{archived},
		Effect:    "allow",
	})
	view, err = svc.GetHostMonitor(env.ctx, user, archived)
	if err != nil {
		t.Fatalf("已归档主机范围授权查看失败: %v", err)
	}
	if len(view.Sources) != 1 || view.Sources[0].ZabbixHostID != "1002" {
		t.Fatalf("已归档主机视图不符: %+v", view.Sources)
	}
}

// TestGetHostMonitorMetricsAndProblems 验证指标占位、最近 50 条告警排序、降级保留旧数据与链接生成
func TestGetHostMonitorMetricsAndProblems(t *testing.T) {
	env, svc := newViewTestEnv(t)
	host := env.createHost(t, env.name("h1"), "10.20.1.1", false)
	admin := viewTestUser(env, true)
	t0 := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)

	srcA := env.createViewSource(t, "src-a", "http://zabbix.example/")
	srcB := env.createViewSource(t, "src-b", "")
	env.mapViewHost(t, srcA.ID, "1001", "z-a", &host)
	env.mapViewHost(t, srcB.ID, "2001", "z-b", &host)

	// 源 A 仅给 cpu/memory 指标，disk/uptime 应返回空占位
	env.insertViewMetric(t, srcA.ID, "1001", MetricCPU, "0.42", "", &t0)
	env.insertViewMetric(t, srcA.ID, "1001", MetricMemory, "55", "%", &t0)

	// 源 A：52 条未恢复 + 3 条更新的已恢复，期望只返回最近 50 条未恢复告警
	base := t0.Add(time.Hour)
	for i := 0; i < 52; i++ {
		ev := fmt.Sprintf("ev-%02d", i)
		env.insertViewProblem(t, srcA.ID, ev, "trig/1", "problem-"+ev, 3, "problem",
			base.Add(time.Duration(i)*time.Minute), nil, false, "1001")
	}
	for i := 0; i < 3; i++ {
		ev := fmt.Sprintf("res-%d", i)
		resolvedAt := base.Add(2 * time.Hour)
		env.insertViewProblem(t, srcA.ID, ev, "trig/2", "resolved-"+ev, 5, "resolved",
			base.Add(time.Hour+time.Duration(i)*time.Minute), &resolvedAt, true, "1001")
	}
	// 源 B：一条已恢复告警，且 web_url 为空
	env.insertViewProblem(t, srcB.ID, "br-1", "trig/3", "b-problem", 2, "resolved",
		base, &base, false, "2001")

	view, err := svc.GetHostMonitor(env.ctx, admin, host)
	if err != nil {
		t.Fatalf("查询主机监控失败: %v", err)
	}
	if len(view.Sources) != 2 {
		t.Fatalf("来源数 = %d，期望 2", len(view.Sources))
	}
	var gotA, gotB HostMonitorSource
	for _, s := range view.Sources {
		switch s.SourceID {
		case srcA.ID:
			gotA = s
		case srcB.ID:
			gotB = s
		}
	}

	// 指标 4 项按固定顺序，缺项占位
	if len(gotA.Metrics) != 4 {
		t.Fatalf("源 A 指标数 = %d，期望 4", len(gotA.Metrics))
	}
	for i, m := range gotA.Metrics {
		if m.Key != OrderedMetrics[i] || m.Label == "" {
			t.Fatalf("指标顺序/标签不符: %+v", gotA.Metrics)
		}
	}
	if gotA.Metrics[0].Value != "0.42" || gotA.Metrics[0].Clock == nil ||
		gotA.Metrics[1].Value != "55" || gotA.Metrics[1].Units != "%" {
		t.Fatalf("源 A 已有指标不符: %+v", gotA.Metrics)
	}
	if gotA.Metrics[2].Value != "" || gotA.Metrics[2].Clock != nil ||
		gotA.Metrics[3].Value != "" || gotA.Metrics[3].Clock != nil {
		t.Fatalf("源 A 缺项指标占位不符: %+v", gotA.Metrics)
	}

	// 最近 50 条且未恢复优先、开始时间倒序
	if len(gotA.Problems) != 50 {
		t.Fatalf("源 A 告警数 = %d，期望 50", len(gotA.Problems))
	}
	if gotA.Problems[0].EventID != "ev-51" || gotA.Problems[49].EventID != "ev-02" {
		t.Fatalf("源 A 告警排序不符: first=%s last=%s", gotA.Problems[0].EventID, gotA.Problems[49].EventID)
	}
	for i := 1; i < len(gotA.Problems); i++ {
		if gotA.Problems[i].StartedAt.After(gotA.Problems[i-1].StartedAt) {
			t.Fatalf("源 A 告警未按 started_at 倒序: %+v", gotA.Problems)
		}
		if gotA.Problems[i].Status != "problem" {
			t.Fatalf("应只返回未恢复告警: %+v", gotA.Problems[i])
		}
	}
	wantLink := "http://zabbix.example/tr_events.php?triggerid=trig%2F1&eventid=ev-51"
	if gotA.Problems[0].Link != wantLink {
		t.Fatalf("源 A 链接 = %q，期望 %q", gotA.Problems[0].Link, wantLink)
	}

	// 源 B 无指标返回 4 项占位，web_url 为空时 link 为空
	if len(gotB.Metrics) != 4 || len(gotB.Problems) != 1 {
		t.Fatalf("源 B 指标/告警数量不符: metrics=%d problems=%d", len(gotB.Metrics), len(gotB.Problems))
	}
	for _, m := range gotB.Metrics {
		if m.Value != "" || m.Clock != nil {
			t.Fatalf("源 B 缺项指标应占位: %+v", m)
		}
	}
	if gotB.Problems[0].Link != "" {
		t.Fatalf("web_url 为空时 link 应为空，实际 %q", gotB.Problems[0].Link)
	}

	// 源 A 降级后仍返回旧数据与 degraded 状态，且响应不含 last_error
	now := t0.Add(3 * time.Hour)
	if err := env.store.MarkSyncFailure(env.ctx, srcA.ID, "token secret error detail", now, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	view, err = svc.GetHostMonitor(env.ctx, admin, host)
	if err != nil {
		t.Fatalf("降级后查询失败: %v", err)
	}
	for _, s := range view.Sources {
		if s.SourceID == srcA.ID {
			gotA = s
		}
	}
	if gotA.Status != "degraded" || len(gotA.Metrics) != 4 || gotA.Metrics[0].Value != "0.42" || len(gotA.Problems) != 50 {
		t.Fatalf("降级后应保留旧数据并标记 degraded: %+v", gotA)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	if strings.Contains(js, "last_error") || strings.Contains(js, "token secret error detail") {
		t.Fatalf("主机监控响应泄露 last_error: %s", js)
	}
	if strings.Contains(js, "token") {
		t.Fatalf("主机监控响应不应出现 token 字段: %s", js)
	}
}

// TestListProblemsVisibilityScopedAndDeny 验证 scoped allow、主机 deny、全局 allow + scoped deny 与平台管理员可见性
func TestListProblemsVisibilityScopedAndDeny(t *testing.T) {
	env, svc := newViewTestEnv(t)
	admin := viewTestUser(env, true)
	user := viewTestUser(env, false)
	base := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

	h1 := env.createHost(t, env.name("h1"), "10.30.0.1", false)
	h2 := env.createHost(t, env.name("h2"), "10.30.0.2", false)
	_ = env.createHost(t, env.name("h3"), "10.30.0.3", false)
	src := env.createViewSource(t, "vis-src", "http://zabbix.test")
	env.mapViewHost(t, src.ID, "1", "z-h1", &h1)
	env.mapViewHost(t, src.ID, "2", "z-h2", &h2)
	env.mapViewHost(t, src.ID, "9", "z-unmapped", nil)
	env.insertViewProblem(t, src.ID, "p1", "t1", "P1 on H1", 3, "problem", base, nil, false, "1")
	env.insertViewProblem(t, src.ID, "p2", "t2", "P2 on H2", 4, "problem", base.Add(time.Minute), nil, false, "2")
	env.insertViewProblem(t, src.ID, "p3", "t3", "P3 unmapped", 5, "problem", base.Add(2*time.Minute), nil, false, "9")

	// scoped allow 仅 H1
	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "host", ScopeIDs: []uuid.UUID{h1}, Effect: "allow",
	})
	page, err := svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatalf("scoped 查询失败: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "p1" {
		t.Fatalf("scoped 仅应看到 H1 告警: %+v", page)
	}
	if len(page.Items[0].Hosts) != 1 || page.Items[0].Hosts[0].HostID == nil ||
		*page.Items[0].Hosts[0].HostID != h1 || page.Items[0].Hosts[0].HostName != env.name("h1") {
		t.Fatalf("scoped 告警 hosts 应仅含 H1: %+v", page.Items[0].Hosts)
	}

	// 加 H1 deny 后 H1 不可见
	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "host", ScopeIDs: []uuid.UUID{h1}, Effect: "deny",
	})
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 0 || len(page.Items) != 0 || page.Items == nil {
		t.Fatalf("H1 deny 后应无可见告警且 Items 为 [] : %+v", page)
	}

	// 全局 allow + H1 scoped deny：H2 可见，H1 与未映射不可见
	env.clearViewGrants(t)
	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "global", Effect: "allow",
	})
	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "host", ScopeIDs: []uuid.UUID{h1}, Effect: "deny",
	})
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "p2" {
		t.Fatalf("全局 allow + H1 deny 应仅看到 H2: %+v", page)
	}
	if len(page.Items[0].Hosts) != 1 || *page.Items[0].Hosts[0].HostID != h2 {
		t.Fatalf("全局 allow + deny 的 hosts 不符: %+v", page.Items[0].Hosts)
	}

	// 平台管理员看到全部，含未映射条目
	page, err = svc.ListProblems(env.ctx, admin, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("平台管理员应看到全部 3 条告警: %+v", page)
	}
	p3, ok := findProblem(page.Items, "p3")
	if !ok {
		t.Fatalf("缺少未映射告警 p3: %+v", page.Items)
	}
	if len(p3.Hosts) != 1 {
		t.Fatalf("p3 hosts 数 = %d，期望 1", len(p3.Hosts))
	}
	h := p3.Hosts[0]
	if h.HostID != nil || h.DomainID != nil || h.HostName != "" ||
		h.ZabbixHostID != "9" || h.ZabbixHostName != "z-unmapped" {
		t.Fatalf("未映射条目字段不符: %+v", h)
	}
}

// TestListProblemsVisibilityGlobalAllowAndGlobalUser 验证全局 allow 可见未映射告警与降级源提示排序
func TestListProblemsVisibilityGlobalAllowAndGlobalUser(t *testing.T) {
	env, svc := newViewTestEnv(t)
	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	successAt := base.Add(-time.Hour)

	srcA := env.createViewSource(t, "a-src", "http://a.test")
	srcB := env.createViewSource(t, "b-src", "http://b.test")
	for _, src := range []Source{srcA, srcB} {
		if _, err := env.pool.Exec(env.ctx,
			`update monitor_sources set last_success_at = $2 where id = $1`, src.ID, successAt); err != nil {
			t.Fatal(err)
		}
		if err := env.store.MarkSyncFailure(env.ctx, src.ID, "secret last error", base, base, base.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	env.mapViewHost(t, srcA.ID, "u1", "z-unmapped", nil)
	env.insertViewProblem(t, srcA.ID, "up-1", "tu", "Unmapped problem", 4, "problem", base, nil, false, "u1")

	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "global", Effect: "allow",
	})
	for _, u := range []auth.User{viewTestUser(env, false), viewTestUser(env, true)} {
		page, err := svc.ListProblems(env.ctx, u, ProblemFilter{SourceID: &srcA.ID})
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != 1 || len(page.Items) != 1 || page.Items[0].EventID != "up-1" {
			t.Fatalf("全局用户应看到未映射告警: %+v", page)
		}
		// degraded_sources 为全局提示，仅断言本测试创建的两个源存在、字段正确且按名称排序
		idxA, idxB := -1, -1
		for i, d := range page.DegradedSources {
			switch d.ID {
			case srcA.ID:
				idxA = i
			case srcB.ID:
				idxB = i
			}
			if d.ID == srcA.ID || d.ID == srcB.ID {
				if d.LastSuccessAt == nil || !d.LastSuccessAt.Equal(successAt) || d.Name == "" {
					t.Fatalf("degraded_sources 字段不符: %+v", d)
				}
			}
		}
		if idxA < 0 || idxB < 0 {
			t.Fatalf("degraded_sources 缺少本测试源: a=%d b=%d %+v", idxA, idxB, page.DegradedSources)
		}
		if idxA > idxB {
			t.Fatalf("degraded_sources 应按名称排序: %+v", page.DegradedSources)
		}
		raw, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		js := string(raw)
		if strings.Contains(js, "last_error") || strings.Contains(js, "secret last error") {
			t.Fatalf("告警列表泄露 last_error: %s", js)
		}
	}
}

// TestListProblemsMultiHostProblemTrimmed 验证多主机关联告警的 hosts 裁剪与筛选仅匹配可见已映射主机
func TestListProblemsMultiHostProblemTrimmed(t *testing.T) {
	env, svc := newViewTestEnv(t)
	admin := viewTestUser(env, true)
	user := viewTestUser(env, false)
	base := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)

	d2 := env.createDomainRow(t, "domain-2")
	h1 := env.createHost(t, env.name("h1"), "10.40.0.1", false)
	h2 := env.createHost(t, env.name("h2"), "10.40.0.2", false)
	h3 := env.createHost(t, env.name("h3"), "10.40.0.3", false)
	env.setHostDomain(t, h2, d2)
	src := env.createViewSource(t, "multi-src", "http://zabbix.test")
	env.mapViewHost(t, src.ID, "z1", "m-h1", &h1)
	env.mapViewHost(t, src.ID, "z2", "n-h2", &h2)
	env.mapViewHost(t, src.ID, "z3", "a-unmapped", nil)
	env.insertViewProblem(t, src.ID, "multi-1", "tm", "Multi host problem", 4, "problem", base, nil, false, "z1", "z2", "z3")

	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "host", ScopeIDs: []uuid.UUID{h1}, Effect: "allow",
	})
	page, err := svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("scoped 用户应看到多主机关联告警: %+v", page)
	}
	hosts := page.Items[0].Hosts
	if len(hosts) != 1 || hosts[0].HostID == nil || *hosts[0].HostID != h1 || hosts[0].ZabbixHostID != "z1" {
		t.Fatalf("scoped 用户 hosts 应仅保留 H1: %+v", hosts)
	}

	// 按不可见 H2 / H2 业务域 / 未映射 H3 筛选均不命中
	for label, f := range map[string]ProblemFilter{
		"H2":    {SourceID: &src.ID, HostID: &h2},
		"H2域名":  {SourceID: &src.ID, DomainID: &d2},
		"H3未映射": {SourceID: &src.ID, HostID: &h3},
	} {
		p, err := svc.ListProblems(env.ctx, user, f)
		if err != nil {
			t.Fatalf("%s 筛选报错: %v", label, err)
		}
		if p.Total != 0 || len(p.Items) != 0 {
			t.Fatalf("%s 筛选不应命中: %+v", label, p)
		}
	}
	// 按可见 H1 筛选命中
	p, err := svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID, HostID: &h1})
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 1 || len(p.Items) != 1 {
		t.Fatalf("H1 筛选应命中: %+v", p)
	}

	// 全局用户看到 3 个 hosts，按 zabbix_host_name,zabbix_hostid 稳定排序
	page, err = svc.ListProblems(env.ctx, admin, ProblemFilter{SourceID: &src.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || len(page.Items[0].Hosts) != 3 {
		t.Fatalf("全局用户应看到 3 个 hosts: %+v", page)
	}
	gotHosts := page.Items[0].Hosts
	if gotHosts[0].ZabbixHostID != "z3" || gotHosts[1].ZabbixHostID != "z1" || gotHosts[2].ZabbixHostID != "z2" {
		t.Fatalf("hosts 排序不符: %+v", gotHosts)
	}
	if gotHosts[0].HostID != nil || gotHosts[1].HostID == nil || *gotHosts[1].HostID != h1 ||
		gotHosts[2].DomainID == nil || *gotHosts[2].DomainID != d2 {
		t.Fatalf("全局 hosts 映射字段不符: %+v", gotHosts)
	}
	// 全局按 H2 与 H2 业务域筛选命中，按未映射主机 H3 不命中
	if p, err = svc.ListProblems(env.ctx, admin, ProblemFilter{SourceID: &src.ID, HostID: &h2}); err != nil || p.Total != 1 {
		t.Fatalf("全局按 H2 筛选应命中: %+v err=%v", p, err)
	}
	if p, err = svc.ListProblems(env.ctx, admin, ProblemFilter{SourceID: &src.ID, DomainID: &d2}); err != nil || p.Total != 1 {
		t.Fatalf("全局按 H2 域名筛选应命中: %+v err=%v", p, err)
	}
	if p, err = svc.ListProblems(env.ctx, admin, ProblemFilter{SourceID: &src.ID, HostID: &h3}); err != nil || p.Total != 0 {
		t.Fatalf("全局按未映射 H3 筛选不应命中: %+v err=%v", p, err)
	}
}

// TestListProblemsFilterPaginationBeforeVisibility 验证可见性先于分页、筛选校验、q 仅匹配问题名与 limit 上限
func TestListProblemsFilterPaginationBeforeVisibility(t *testing.T) {
	env, svc := newViewTestEnv(t)
	user := viewTestUser(env, false)
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	h1 := env.createHost(t, env.name("h1"), "10.50.0.1", false)
	h2 := env.createHost(t, env.name("h2"), "10.50.0.2", false)
	src := env.createViewSource(t, "filter-src", "http://zabbix.test")
	env.mapViewHost(t, src.ID, "f1", "z-f1", &h1)
	env.mapViewHost(t, src.ID, "f2", "z-f2", &h2)

	// H1：3 条未恢复 + 1 条已恢复
	env.insertViewProblem(t, src.ID, "p-low", "t-low", "Disk full alpha", 1, "problem", base.Add(time.Minute), nil, false, "f1")
	env.insertViewProblem(t, src.ID, "p-high", "t-high", "CPU high beta", 4, "problem", base.Add(3*time.Minute), nil, false, "f1")
	env.insertViewProblem(t, src.ID, "p-other", "needle-trigger", "Disk beta", 4, "problem", base.Add(2*time.Minute), nil, false, "f1")
	resolvedAt := base.Add(4 * time.Minute)
	env.insertViewProblem(t, src.ID, "p-res", "t-res", "Memory needle gamma", 5, "resolved", base.Add(2*time.Minute), &resolvedAt, false, "f1")
	// H2：10 条更新、更高等级告警，不应影响 scoped 用户 count/limit/offset
	for i := 0; i < 10; i++ {
		env.insertViewProblem(t, src.ID, fmt.Sprintf("h2-%d", i), fmt.Sprintf("th2-%d", i), "hidden", 5, "problem",
			base.Add(100*time.Minute+time.Duration(i)*time.Minute), nil, false, "f2")
	}

	env.addViewGrant(t, rbac.Grant{
		Actions: []rbac.Action{rbac.ActionMonitorView}, ScopeType: "host", ScopeIDs: []uuid.UUID{h1}, Effect: "allow",
	})

	// 分页在可见性过滤后：total 只计 H1，顺序稳定
	ids := func(p ProblemPage) []string {
		out := make([]string, 0, len(p.Items))
		for _, it := range p.Items {
			out = append(out, it.EventID)
		}
		return out
	}
	page, err := svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || strings.Join(ids(page), ",") != "p-high,p-other" {
		t.Fatalf("第一页不符: total=%d ids=%v", page.Total, ids(page))
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 2, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || strings.Join(ids(page), ",") != "p-other,p-low" {
		t.Fatalf("第二页不符: total=%d ids=%v", page.Total, ids(page))
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || strings.Join(ids(page), ",") != "p-low" {
		t.Fatalf("第三页不符: total=%d ids=%v", page.Total, ids(page))
	}
	// offset<0 按 0 处理
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 2, Offset: -5})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ids(page), ",") != "p-high,p-other" {
		t.Fatalf("负 offset 应按 0 处理: %v", ids(page))
	}

	// status: 空默认 problem、resolved、all
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Status: "resolved"})
	if err != nil || page.Total != 1 || strings.Join(ids(page), ",") != "p-res" {
		t.Fatalf("resolved 状态筛选不符: %+v err=%v", page, err)
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Status: "all"})
	if err != nil || page.Total != 4 {
		t.Fatalf("all 状态筛选不符: %+v err=%v", page, err)
	}

	// severity 筛选
	sev4 := 4
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Severity: &sev4})
	if err != nil || page.Total != 2 {
		t.Fatalf("severity=4 筛选不符: %+v err=%v", page, err)
	}
	sev0 := 0
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Severity: &sev0})
	if err != nil || page.Total != 0 {
		t.Fatalf("severity=0 筛选不符: %+v err=%v", page, err)
	}

	// q 仅对问题名 ILIKE，不匹配 triggerid
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Status: "all", Query: "NEEDLE"})
	if err != nil || page.Total != 1 || strings.Join(ids(page), ",") != "p-res" {
		t.Fatalf("q 大小写不敏感且仅匹配问题名不符: %+v err=%v", page, err)
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Query: "alpha"})
	if err != nil || page.Total != 1 || strings.Join(ids(page), ",") != "p-low" {
		t.Fatalf("q=alpha 不符: %+v err=%v", page, err)
	}

	// source_id 筛选
	wrongSource := uuid.New()
	if page, err = svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &wrongSource}); err != nil || page.Total != 0 {
		t.Fatalf("错误 source_id 不应命中: %+v err=%v", page, err)
	}
	if page, err = svc.ListProblems(env.ctx, user, ProblemFilter{SourceID: &src.ID}); err != nil || page.Total != 3 {
		t.Fatalf("source_id 筛选不符: %+v err=%v", page, err)
	}

	// 非法 status / severity 返回 ErrInvalid
	for _, f := range []ProblemFilter{
		{Status: "bogus"},
		{Severity: intPtr(-1)},
		{Severity: intPtr(6)},
	} {
		if _, err := svc.ListProblems(env.ctx, user, f); !errors.Is(err, ErrInvalid) {
			t.Fatalf("非法筛选 %+v 应返回 ErrInvalid，实际 %v", f, err)
		}
	}

	// 批量插入 205 条 H1 告警，验证 limit 上限 200 与默认 50
	if _, err := env.pool.Exec(env.ctx, `
		insert into monitor_problems
			(source_id, eventid, triggerid, name, severity, status, started_at, acknowledged)
		select $1, 'bulk-' || g, 'tb-' || g, 'bulk problem ' || g, 2, 'problem',
		       $2::timestamptz + (g || ' minutes')::interval, false
		from generate_series(1, 205) g`, src.ID, base.Add(1000*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pool.Exec(env.ctx, `
		insert into monitor_problem_hosts (source_id, eventid, zabbix_hostid)
		select $1, 'bulk-' || g, 'f1' from generate_series(1, 205) g`, src.ID); err != nil {
		t.Fatal(err)
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 999})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 208 || len(page.Items) != 200 {
		t.Fatalf("limit 上限 200 不符: total=%d len=%d", page.Total, len(page.Items))
	}
	page, err = svc.ListProblems(env.ctx, user, ProblemFilter{Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 208 || len(page.Items) != 50 {
		t.Fatalf("limit 默认 50 不符: total=%d len=%d", page.Total, len(page.Items))
	}
}

// intPtr 返回 int 指针，便于构造可选等级筛选
func intPtr(v int) *int { return &v }

// TestPruneResolvedProblemsKeepsRecent 验证过期已恢复告警清理、级联关联与保留期默认值
func TestPruneResolvedProblemsKeepsRecent(t *testing.T) {
	env, _ := newViewTestEnv(t)
	src := env.createViewSource(t, "prune-src", "http://zabbix.test")
	now := time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return now.Add(d) }

	oldResolvedAt := at(-10 * 24 * time.Hour)
	recentResolvedAt := at(-2 * 24 * time.Hour)
	edgeResolvedAt := at(-8 * 24 * time.Hour)
	midResolvedAt := at(-5 * 24 * time.Hour)
	env.insertViewProblem(t, src.ID, "old", "t-old", "old resolved", 3, "resolved",
		at(-11*24*time.Hour), &oldResolvedAt, false, "p1")
	env.insertViewProblem(t, src.ID, "recent", "t-recent", "recent resolved", 3, "resolved",
		at(-3*24*time.Hour), &recentResolvedAt, false, "p1")
	env.insertViewProblem(t, src.ID, "still-problem", "t-open", "still problem", 4, "problem",
		at(-20*24*time.Hour), nil, false, "p1")
	env.insertViewProblem(t, src.ID, "edge", "t-edge", "edge resolved", 3, "resolved",
		at(-9*24*time.Hour), &edgeResolvedAt, false, "p1")
	env.insertViewProblem(t, src.ID, "mid", "t-mid", "mid resolved", 3, "resolved",
		at(-6*24*time.Hour), &midResolvedAt, false, "p1")

	exists := func(eventID string) (problem, assoc bool) {
		var p, a int
		if err := env.pool.QueryRow(env.ctx,
			`select count(*) from monitor_problems where source_id = $1 and eventid = $2`,
			src.ID, eventID).Scan(&p); err != nil {
			t.Fatal(err)
		}
		if err := env.pool.QueryRow(env.ctx,
			`select count(*) from monitor_problem_hosts where source_id = $1 and eventid = $2`,
			src.ID, eventID).Scan(&a); err != nil {
			t.Fatal(err)
		}
		return p > 0, a > 0
	}

	// retentionDays < 1 按 7 天处理：删除 10 天与 8 天前恢复的告警
	deleted, err := env.store.PruneResolvedProblems(env.ctx, 0, now)
	if err != nil {
		t.Fatalf("清理过期告警失败: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("默认保留期删除数 = %d，期望 2", deleted)
	}
	if p, a := exists("old"); p || a {
		t.Fatalf("过期已恢复告警及其关联应删除: problem=%v assoc=%v", p, a)
	}
	if p, _ := exists("edge"); p {
		t.Fatalf("retentionDays<1 应按 7 天清理 edge")
	}
	for _, id := range []string{"recent", "mid", "still-problem"} {
		if p, _ := exists(id); !p {
			t.Fatalf("告警 %s 不应被删除", id)
		}
	}

	// 显式更长保留期保留 5 天前恢复的告警
	deleted, err = env.store.PruneResolvedProblems(env.ctx, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 0 {
		t.Fatalf("保留期 30 天不应删除，实际 %d", deleted)
	}
	if p, _ := exists("mid"); !p {
		t.Fatalf("保留期 30 天应保留 mid")
	}

	// 显式 3 天保留期删除 5 天前恢复的 mid，2 天前的 recent 保留
	deleted, err = env.store.PruneResolvedProblems(env.ctx, 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("3 天保留期删除数 = %d，期望 1", deleted)
	}
	if p, _ := exists("mid"); p {
		t.Fatalf("3 天保留期应删除 mid")
	}
	if p, _ := exists("recent"); !p {
		t.Fatalf("2 天前恢复的告警应保留")
	}
	if p, _ := exists("still-problem"); !p {
		t.Fatalf("未恢复告警应保留")
	}
}
