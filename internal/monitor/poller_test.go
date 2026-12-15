// 文件名: poller_test.go
// 描述: 监控源轮询器集成测试（DB + fake Zabbix 客户端，未配置 TEST_DATABASE_URL 时跳过）
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// pollerTestKey 轮询器测试固定 32 字节密钥
var pollerTestKey = bytes.Repeat([]byte{0x5a}, 32)

// fakeZabbixClient 可配置返回值与错误的内存假客户端，记录调用参数
type fakeZabbixClient struct {
	mu              sync.Mutex
	hosts           []ZabbixHost
	hostsErr        error
	problems        []RemoteProblem
	problemsErr     error
	triggerHosts    map[string][]string
	triggerHostsErr error
	items           map[string]map[string]RemoteMetric
	itemsErr        error

	hostsCalls     int
	problemsCalls  int
	triggerCalls   int
	itemCalls      int
	lastToken      string
	lastTriggerIDs []string
	lastItemHosts  []string
	lastItemKeys   []string
}

// Hosts 返回配置的主机快照或错误
func (f *fakeZabbixClient) Hosts(_ context.Context, _, token string) ([]ZabbixHost, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hostsCalls++
	f.lastToken = token
	if f.hostsErr != nil {
		return nil, f.hostsErr
	}
	return append([]ZabbixHost(nil), f.hosts...), nil
}

// Problems 返回配置的告警快照或错误
func (f *fakeZabbixClient) Problems(_ context.Context, _, token string) ([]RemoteProblem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.problemsCalls++
	f.lastToken = token
	if f.problemsErr != nil {
		return nil, f.problemsErr
	}
	return append([]RemoteProblem(nil), f.problems...), nil
}

// TriggerHosts 返回配置的 triggerid -> zhostid 映射或错误
func (f *fakeZabbixClient) TriggerHosts(_ context.Context, _, token string, triggerIDs []string) (map[string][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.triggerCalls++
	f.lastToken = token
	f.lastTriggerIDs = append([]string(nil), triggerIDs...)
	if f.triggerHostsErr != nil {
		return nil, f.triggerHostsErr
	}
	out := make(map[string][]string, len(f.triggerHosts))
	for k, v := range f.triggerHosts {
		out[k] = append([]string(nil), v...)
	}
	return out, nil
}

// Items 返回配置的指标快照或错误
func (f *fakeZabbixClient) Items(_ context.Context, _, token string, hostIDs, itemKeys []string) (map[string]map[string]RemoteMetric, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.itemCalls++
	f.lastToken = token
	f.lastItemHosts = append([]string(nil), hostIDs...)
	f.lastItemKeys = append([]string(nil), itemKeys...)
	if f.itemsErr != nil {
		return nil, f.itemsErr
	}
	out := make(map[string]map[string]RemoteMetric, len(f.items))
	for zid, byKey := range f.items {
		out[zid] = make(map[string]RemoteMetric, len(byKey))
		for k, v := range byKey {
			out[zid][k] = v
		}
	}
	return out, nil
}

// counts 在锁内读取四类调用次数
func (f *fakeZabbixClient) counts() (hosts, problems, triggers, items int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hostsCalls, f.problemsCalls, f.triggerCalls, f.itemCalls
}

// setHosts 在锁内替换假客户端主机响应
func (f *fakeZabbixClient) setHosts(hosts []ZabbixHost) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = hosts
}

// setProblems 在锁内替换假客户端告警响应
func (f *fakeZabbixClient) setProblems(problems []RemoteProblem) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.problems = problems
}

// setTriggerHosts 在锁内替换假客户端触发器主机映射
func (f *fakeZabbixClient) setTriggerHosts(m map[string][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.triggerHosts = m
}

// setItems 在锁内替换假客户端指标响应
func (f *fakeZabbixClient) setItems(items map[string]map[string]RemoteMetric) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.items = items
}

// setErrors 在锁内替换假客户端各方法错误
func (f *fakeZabbixClient) setErrors(hostsErr, problemsErr, triggerErr, itemsErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hostsErr = hostsErr
	f.problemsErr = problemsErr
	f.triggerHostsErr = triggerErr
	f.itemsErr = itemsErr
}

// timePtr 返回时间指针，便于构造可选时间字段
func timePtr(t time.Time) *time.Time { return &t }

// createSourceWithToken 创建带加密 Token 的测试监控源
func (e *monitorTestEnv) createSourceWithToken(t *testing.T, label, token string, interval int, metricKeys map[string]string) Source {
	t.Helper()
	cipher, err := SealToken(pollerTestKey, token)
	if err != nil {
		t.Fatalf("加密测试 Token 失败: %v", err)
	}
	if metricKeys == nil {
		metricKeys = map[string]string{}
	}
	src, err := e.store.CreateSource(e.ctx, Source{
		Name:                e.name(label),
		APIURL:              "http://zabbix.test/api_jsonrpc.php",
		WebURL:              "http://zabbix.test",
		TokenCiphertext:     cipher,
		SyncIntervalSeconds: interval,
		MetricKeys:          metricKeys,
	}, nil)
	if err != nil {
		t.Fatalf("创建测试监控源失败: %v", err)
	}
	return src
}

// assertTimeNear 断言时间与期望值差距在容差内
func assertTimeNear(t *testing.T, label string, got, want time.Time, tolerance time.Duration) {
	t.Helper()
	diff := got.Sub(want)
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		t.Fatalf("%s 时间偏差过大: got=%v want=%v diff=%v", label, got, want, diff)
	}
}

// queryProblem 读取单条告警的状态、恢复时间、确认、等级与触发器
func queryProblem(t *testing.T, env *monitorTestEnv, sourceID uuid.UUID, eventID string) (string, *time.Time, bool, int, string) {
	t.Helper()
	var (
		status     string
		resolvedAt *time.Time
		ack        bool
		severity   int
		triggerID  string
	)
	if err := env.pool.QueryRow(env.ctx, `
		select status, resolved_at, acknowledged, severity, triggerid
		from monitor_problems where source_id = $1 and eventid = $2`,
		sourceID, eventID,
	).Scan(&status, &resolvedAt, &ack, &severity, &triggerID); err != nil {
		t.Fatalf("读取告警 %s 失败: %v", eventID, err)
	}
	return status, resolvedAt, ack, severity, triggerID
}

// queryProblemHosts 读取某条告警关联的 zabbix_hostid 集合
func queryProblemHosts(t *testing.T, env *monitorTestEnv, sourceID uuid.UUID, eventID string) map[string]bool {
	t.Helper()
	rows, err := env.pool.Query(env.ctx, `
		select zabbix_hostid from monitor_problem_hosts
		where source_id = $1 and eventid = $2`, sourceID, eventID)
	if err != nil {
		t.Fatalf("读取告警主机关联失败: %v", err)
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var zid string
		if err := rows.Scan(&zid); err != nil {
			t.Fatal(err)
		}
		out[zid] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// queryMetricValue 读取单条指标值；不存在返回 found=false
func queryMetricValue(t *testing.T, env *monitorTestEnv, sourceID uuid.UUID, zhostID, metric string) (string, bool) {
	t.Helper()
	var value string
	err := env.pool.QueryRow(env.ctx, `
		select value from monitor_metrics
		where source_id = $1 and zabbix_hostid = $2 and metric = $3`,
		sourceID, zhostID, metric).Scan(&value)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return "", false
		}
		t.Fatalf("读取指标失败: %v", err)
	}
	return value, true
}

// countRows 执行带参数的 count 查询
func countRows(t *testing.T, env *monitorTestEnv, query string, args ...any) int {
	t.Helper()
	var n int
	if err := env.pool.QueryRow(env.ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("统计查询失败: %v", err)
	}
	return n
}

// TestPollerSyncAppliesSnapshot 验证一次成功同步完成映射、告警、关联、指标与源状态更新
func TestPollerSyncAppliesSnapshot(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "sync-src", "tok-sync", 30, map[string]string{
		MetricCPU:    "custom.cpu",
		MetricMemory: "custom.cpu",
	})
	hIP := env.createHost(t, env.name("by-ip"), "10.20.0.1", false)
	hName := env.createHost(t, env.name("by-name"), "10.20.0.99", false)

	now := time.Now().UTC()
	clock := now.Add(-time.Minute)
	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "101", Name: "z-ip", TechnicalName: "z-ip", IP: "10.20.0.1", Monitored: true},
			{ZabbixHostID: "102", Name: env.name("by-name"), TechnicalName: "z-name", IP: "10.20.0.2", Monitored: true},
			{ZabbixHostID: "103", Name: "unmatched", TechnicalName: "unmatched", IP: "10.20.0.55", Monitored: false},
		},
		problems: []RemoteProblem{
			{EventID: "501", TriggerID: "701", Name: "CPU high", Severity: 4, Clock: now.Add(-10 * time.Minute), Resolved: false, Acknowledged: true},
			{EventID: "502", TriggerID: "702", Name: "resolved event", Severity: 2, Clock: now.Add(-20 * time.Minute), Resolved: true, ResolvedAt: nil},
		},
		triggerHosts: map[string][]string{"701": {"101", "103"}},
		items: map[string]map[string]RemoteMetric{
			"101": {
				"custom.cpu":    {Value: "0.42", Clock: &clock},
				"system.uptime": {Value: "999", Units: "s"},
			},
			"102": {
				"system.uptime": {Value: "12345", Units: "s"},
			},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	before := time.Now()
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("同步失败: %v", err)
	}
	after := time.Now()

	got, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError != "" || got.Status() != "ok" {
		t.Fatalf("源状态应为 ok: status=%s lastError=%q", got.Status(), got.LastError)
	}
	if got.LastAttemptAt == nil || got.LastSuccessAt == nil {
		t.Fatalf("尝试/成功时间不应为空: %+v", got)
	}
	if got.LastSuccessAt.Before(before.Add(-2*time.Second)) || got.LastSuccessAt.After(after.Add(2*time.Second)) {
		t.Fatalf("last_success_at 时间异常: %v", got.LastSuccessAt)
	}
	assertTimeNear(t, "next_sync_at", got.NextSyncAt, after.Add(30*time.Second), 3*time.Second)

	// 映射断言：IP 自动、主机名自动、未匹配为空
	row101, err := env.store.GetSourceHost(env.ctx, src.ID, "101")
	if err != nil || row101.Mapping != "auto" || row101.HostID == nil || *row101.HostID != hIP {
		t.Fatalf("101 映射不符: %+v err=%v", row101, err)
	}
	row102, err := env.store.GetSourceHost(env.ctx, src.ID, "102")
	if err != nil || row102.Mapping != "auto" || row102.HostID == nil || *row102.HostID != hName {
		t.Fatalf("102 映射不符: %+v err=%v", row102, err)
	}
	row103, err := env.store.GetSourceHost(env.ctx, src.ID, "103")
	if err != nil || row103.Mapping != "auto" || row103.HostID != nil || row103.Monitored {
		t.Fatalf("103 映射/监控状态不符: %+v err=%v", row103, err)
	}

	// 告警与恢复时间
	status, resolvedAt, ack, sev, trig := queryProblem(t, env, src.ID, "501")
	if status != "problem" || resolvedAt != nil || !ack || sev != 4 || trig != "701" {
		t.Fatalf("501 告警字段不符: status=%s resolved=%v ack=%v sev=%d trig=%s", status, resolvedAt, ack, sev, trig)
	}
	status2, resolved2, _, sev2, trig2 := queryProblem(t, env, src.ID, "502")
	if status2 != "resolved" || resolved2 == nil || sev2 != 2 || trig2 != "702" {
		t.Fatalf("502 告警字段不符: status=%s resolved=%v sev=%d trig=%s", status2, resolved2, sev2, trig2)
	}
	if resolved2.Before(before.Add(-2*time.Second)) || resolved2.After(after.Add(2*time.Second)) {
		t.Fatalf("502 缺省恢复时间应接近本轮时间: %v", resolved2)
	}

	// 关联：501 关联 101/103，502 无关联
	assoc501 := queryProblemHosts(t, env, src.ID, "501")
	if !assoc501["101"] || !assoc501["103"] || len(assoc501) != 2 {
		t.Fatalf("501 主机关联不符: %v", assoc501)
	}
	if assoc502 := queryProblemHosts(t, env, src.ID, "502"); len(assoc502) != 0 {
		t.Fatalf("502 不应有关联: %v", assoc502)
	}

	// 指标：重复 itemKey 同时映射 cpu/memory；缺失 disk 不写
	if v, ok := queryMetricValue(t, env, src.ID, "101", MetricCPU); !ok || v != "0.42" {
		t.Fatalf("101 cpu 指标不符: v=%q ok=%v", v, ok)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "101", MetricMemory); !ok || v != "0.42" {
		t.Fatalf("101 memory 指标应复用 custom.cpu: v=%q ok=%v", v, ok)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "101", MetricUptime); !ok || v != "999" {
		t.Fatalf("101 uptime 指标不符: v=%q ok=%v", v, ok)
	}
	if _, ok := queryMetricValue(t, env, src.ID, "101", MetricDisk); ok {
		t.Fatalf("缺失 disk 指标不应写入")
	}
	if v, ok := queryMetricValue(t, env, src.ID, "102", MetricUptime); !ok || v != "12345" {
		t.Fatalf("102 uptime 指标不符: v=%q ok=%v", v, ok)
	}

	// Items 调用参数：仅已映射主机、去重 itemKey
	if _, _, _, itemCalls := fake.counts(); itemCalls != 1 {
		t.Fatalf("Items 应调用一次，实际 %d", itemCalls)
	}
	if len(fake.lastItemHosts) != 2 || !containsString(fake.lastItemHosts, "101") || !containsString(fake.lastItemHosts, "102") {
		t.Fatalf("Items hostids 不符: %v", fake.lastItemHosts)
	}
	if len(fake.lastItemKeys) != 3 ||
		!containsString(fake.lastItemKeys, "custom.cpu") ||
		!containsString(fake.lastItemKeys, DefaultMetricKeys[MetricDisk]) ||
		!containsString(fake.lastItemKeys, DefaultMetricKeys[MetricUptime]) {
		t.Fatalf("Items itemKeys 不符: %v", fake.lastItemKeys)
	}
	// triggerid 去重并传给 TriggerHosts
	if len(fake.lastTriggerIDs) != 2 || !containsString(fake.lastTriggerIDs, "701") || !containsString(fake.lastTriggerIDs, "702") {
		t.Fatalf("TriggerHosts triggerids 不符: %v", fake.lastTriggerIDs)
	}
}

// containsString 判断切片是否包含指定字符串
func containsString(items []string, want string) bool {
	for _, it := range items {
		if it == want {
			return true
		}
	}
	return false
}

// TestPollerFirstSyncFetchesMetricsForAutoMappedHosts 验证首次同步通过 MappedHostIDsFor 预热自动映射主机指标拉取
func TestPollerFirstSyncFetchesMetricsForAutoMappedHosts(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "first-sync", "tok-first", 60, nil)
	env.createHost(t, env.name("first-host"), "10.21.0.1", false)

	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "201", Name: "z-first", TechnicalName: "z-first", IP: "10.21.0.1", Monitored: true},
		},
		items: map[string]map[string]RemoteMetric{
			"201": {
				DefaultMetricKeys[MetricCPU]: {Value: "0.7"},
			},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	if _, _, triggerCalls, itemCalls := fake.counts(); triggerCalls != 0 || itemCalls != 1 {
		t.Fatalf("调用次数不符: trigger=%d items=%d", triggerCalls, itemCalls)
	}
	if !containsString(fake.lastItemHosts, "201") {
		t.Fatalf("首次同步应对自动映射主机拉取指标: %v", fake.lastItemHosts)
	}
	if len(fake.lastItemKeys) != len(OrderedMetrics) {
		t.Fatalf("默认应请求 4 个 itemKey: %v", fake.lastItemKeys)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "201", MetricCPU); !ok || v != "0.7" {
		t.Fatalf("首次同步后应有指标: v=%q ok=%v", v, ok)
	}
}

// TestPollerFailureKeepsOldSnapshotAndMarksDegraded 验证拉取失败脱敏记降级、保留旧快照，成功后恢复
func TestPollerFailureKeepsOldSnapshotAndMarksDegraded(t *testing.T) {
	env := newMonitorTestEnv(t)
	const token = "tok-secret-xyz"
	src := env.createSourceWithToken(t, "fail-src", token, 60, nil)
	env.createHost(t, env.name("fail-host"), "10.25.0.1", false)

	now := time.Now().UTC()
	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "301", Name: "z-fail", TechnicalName: "z-fail", IP: "10.25.0.1", Monitored: true},
		},
		problems: []RemoteProblem{
			{EventID: "601", TriggerID: "701", Name: "keep me", Severity: 3, Clock: now.Add(-5 * time.Minute)},
		},
		triggerHosts: map[string][]string{"701": {"301"}},
		items: map[string]map[string]RemoteMetric{
			"301": {DefaultMetricKeys[MetricCPU]: {Value: "0.7"}},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	first, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil || first.LastSuccessAt == nil {
		t.Fatalf("首次同步后应记录成功时间: %+v err=%v", first, err)
	}
	oldSuccess := *first.LastSuccessAt
	oldAttempt := *first.LastAttemptAt

	time.Sleep(2 * time.Millisecond)
	fake.setErrors(nil, errors.New("problem.get failed token="+token+" leaked"), nil, nil)
	err = poller.SyncSource(env.ctx, src.ID)
	if err == nil {
		t.Fatalf("Problems 失败应返回错误")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("返回错误不应包含 Token: %v", err)
	}

	degraded, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if degraded.LastError == "" || strings.Contains(degraded.LastError, token) {
		t.Fatalf("last_error 应已脱敏记录: %q", degraded.LastError)
	}
	if !strings.Contains(degraded.LastError, "***") {
		t.Fatalf("last_error 应替换 Token 为 ***: %q", degraded.LastError)
	}
	if degraded.Status() != "degraded" {
		t.Fatalf("失败后状态应为 degraded，实际 %s", degraded.Status())
	}
	if !degraded.LastSuccessAt.Equal(oldSuccess) {
		t.Fatalf("失败不应改变 last_success_at: old=%v new=%v", oldSuccess, degraded.LastSuccessAt)
	}
	if degraded.LastAttemptAt == nil || !degraded.LastAttemptAt.After(oldAttempt) {
		t.Fatalf("失败应更新 last_attempt_at: %v", degraded.LastAttemptAt)
	}

	// 旧快照保留
	row, err := env.store.GetSourceHost(env.ctx, src.ID, "301")
	if err != nil || row.HostID == nil {
		t.Fatalf("旧主机映射应保留: %+v err=%v", row, err)
	}
	status, _, _, _, _ := queryProblem(t, env, src.ID, "601")
	if status != "problem" {
		t.Fatalf("旧告警应保留: %s", status)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "301", MetricCPU); !ok || v != "0.7" {
		t.Fatalf("旧指标应保留: v=%q ok=%v", v, ok)
	}

	// 恢复：再次成功清空错误
	time.Sleep(2 * time.Millisecond)
	fake.setErrors(nil, nil, nil, nil)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("恢复同步失败: %v", err)
	}
	recovered, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.LastError != "" || recovered.Status() != "ok" {
		t.Fatalf("恢复后应清空错误: %+v", recovered)
	}
	if recovered.LastSuccessAt == nil || !recovered.LastSuccessAt.After(oldSuccess) {
		t.Fatalf("恢复后 last_success_at 应推进: %v", recovered.LastSuccessAt)
	}
}

// TestPollerSyncFailureWhenSecretKeyMissingOrWrong 验证密钥缺失或错误时降级且保留旧快照
func TestPollerSyncFailureWhenSecretKeyMissingOrWrong(t *testing.T) {
	env := newMonitorTestEnv(t)
	const token = "tok-key-secret"
	src := env.createSourceWithToken(t, "key-src", token, 60, nil)
	env.createHost(t, env.name("key-host"), "10.26.0.1", false)

	now := time.Now().UTC()
	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "401", Name: "z-key", TechnicalName: "z-key", IP: "10.26.0.1", Monitored: true},
		},
		problems: []RemoteProblem{
			{EventID: "801", TriggerID: "901", Name: "key problem", Severity: 2, Clock: now.Add(-time.Minute)},
		},
		triggerHosts: map[string][]string{"901": {"401"}},
		items: map[string]map[string]RemoteMetric{
			"401": {DefaultMetricKeys[MetricCPU]: {Value: "0.9"}},
		},
	}
	good := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := good.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("正常同步失败: %v", err)
	}
	old, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil || old.LastSuccessAt == nil {
		t.Fatalf("读取旧源状态失败: %+v err=%v", old, err)
	}
	_, _, _, callsBefore := fake.counts()

	// nil 密钥
	badNil := NewPoller(env.store, fake, nil, 7)
	if err := badNil.SyncSource(env.ctx, src.ID); err == nil {
		t.Fatalf("密钥缺失应返回错误")
	}
	got, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError != "监控密钥未配置或无效" {
		t.Fatalf("密钥缺失错误信息不符: %q", got.LastError)
	}
	if got.Status() != "degraded" || !got.LastSuccessAt.Equal(*old.LastSuccessAt) {
		t.Fatalf("密钥缺失应降级并保留成功时间: %+v", got)
	}
	if _, _, _, callsAfter := fake.counts(); callsAfter != callsBefore {
		t.Fatalf("密钥缺失不应调用 Zabbix 客户端")
	}

	// 错误密钥
	wrongKey := bytes.Repeat([]byte{0x11}, 32)
	badWrong := NewPoller(env.store, fake, wrongKey, 7)
	if err := badWrong.SyncSource(env.ctx, src.ID); err == nil {
		t.Fatalf("错误密钥应返回错误")
	}
	got, err = env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError != "Token 解密失败" {
		t.Fatalf("解密失败错误信息不符: %q", got.LastError)
	}
	if got.Status() != "degraded" || !got.LastSuccessAt.Equal(*old.LastSuccessAt) {
		t.Fatalf("解密失败应降级并保留成功时间: %+v", got)
	}
	if strings.Contains(got.LastError, token) || strings.Contains(got.LastError, string(src.TokenCiphertext)) {
		t.Fatalf("last_error 不应泄露 Token 或密文")
	}

	// 旧快照保留
	if _, err := env.store.GetSourceHost(env.ctx, src.ID, "401"); err != nil {
		t.Fatalf("旧主机快照应保留: %v", err)
	}
	if status, _, _, _, _ := queryProblem(t, env, src.ID, "801"); status != "problem" {
		t.Fatalf("旧告警快照应保留: %s", status)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "401", MetricCPU); !ok || v != "0.9" {
		t.Fatalf("旧指标快照应保留: v=%q ok=%v", v, ok)
	}
}

// TestPollerManualMappingNotOverwrittenAndUnbindNotRefilled 验证手工绑定/解绑不被同步覆盖，自动映射随 IP 变化更新
func TestPollerManualMappingNotOverwrittenAndUnbindNotRefilled(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "manual-src", "tok-manual", 60, nil)
	h1 := env.createHost(t, env.name("manual-h1"), "10.27.0.1", false)
	h2 := env.createHost(t, env.name("manual-h2"), "10.27.0.2", false)
	h3 := env.createHost(t, env.name("manual-h3"), "10.27.0.3", false)

	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "z1", Name: "z1", TechnicalName: "z1", IP: "10.27.0.1", Monitored: true},
			{ZabbixHostID: "z2", Name: "z2", TechnicalName: "z2", IP: "10.27.0.2", Monitored: true},
			{ZabbixHostID: "z3", Name: "z3", TechnicalName: "z3", IP: "10.27.0.99", Monitored: true},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	row1, _ := env.store.GetSourceHost(env.ctx, src.ID, "z1")
	if row1.HostID == nil || *row1.HostID != h1 {
		t.Fatalf("z1 首次应自动映射到 h1: %+v", row1)
	}
	row3, _ := env.store.GetSourceHost(env.ctx, src.ID, "z3")
	if row3.HostID != nil {
		t.Fatalf("z3 首次不应映射: %+v", row3)
	}

	// 手工绑定 z1 到 h2，手工解绑 z2
	if _, err := env.store.SetMapping(env.ctx, src.ID, "z1", MappingRequest{Mode: "manual", HostID: &h2}, nil); err != nil {
		t.Fatalf("手工绑定失败: %v", err)
	}
	if _, err := env.store.SetMapping(env.ctx, src.ID, "z2", MappingRequest{Mode: "manual"}, nil); err != nil {
		t.Fatalf("手工解绑失败: %v", err)
	}

	// z3 IP 变为匹配 h3 的地址后再次同步
	fake.setHosts([]ZabbixHost{
		{ZabbixHostID: "z1", Name: "z1", TechnicalName: "z1", IP: "10.27.0.1", Monitored: true},
		{ZabbixHostID: "z2", Name: "z2", TechnicalName: "z2", IP: "10.27.0.2", Monitored: true},
		{ZabbixHostID: "z3", Name: "z3", TechnicalName: "z3", IP: "10.27.0.3", Monitored: true},
	})
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("二次同步失败: %v", err)
	}

	after1, err := env.store.GetSourceHost(env.ctx, src.ID, "z1")
	if err != nil || after1.Mapping != "manual" || after1.HostID == nil || *after1.HostID != h2 {
		t.Fatalf("z1 手工绑定不应被覆盖: %+v err=%v", after1, err)
	}
	after2, err := env.store.GetSourceHost(env.ctx, src.ID, "z2")
	if err != nil || after2.Mapping != "manual" || after2.HostID != nil {
		t.Fatalf("z2 手工解绑不应被自动回填: %+v err=%v", after2, err)
	}
	after3, err := env.store.GetSourceHost(env.ctx, src.ID, "z3")
	if err != nil || after3.Mapping != "auto" || after3.HostID == nil || *after3.HostID != h3 {
		t.Fatalf("z3 自动映射应随 IP 变化更新到 h3: %+v err=%v", after3, err)
	}
}

// TestPollerProblemsResolvedReconciliationAndRetention 验证告警对账、缺失置恢复保留关联、保留期清理与消失主机清理
func TestPollerProblemsResolvedReconciliationAndRetention(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "prob-src", "tok-prob", 60, nil)
	env.createHost(t, env.name("prob-h1"), "10.28.0.1", false)
	env.createHost(t, env.name("prob-h2"), "10.28.0.2", false)

	now := time.Now().UTC()
	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "z1", Name: "z1", TechnicalName: "z1", IP: "10.28.0.1", Monitored: true},
			{ZabbixHostID: "z2", Name: "z2", TechnicalName: "z2", IP: "10.28.0.2", Monitored: true},
		},
		problems: []RemoteProblem{
			{EventID: "A1", TriggerID: "T1", Name: "A", Severity: 3, Clock: now.Add(-2 * time.Hour)},
			{EventID: "B1", TriggerID: "T2", Name: "B", Severity: 4, Clock: now.Add(-1 * time.Hour)},
			{EventID: "D1", TriggerID: "T4", Name: "D", Severity: 2, Clock: now.Add(-30 * time.Minute)},
		},
		triggerHosts: map[string][]string{
			"T1": {"z1"},
			"T2": {"z1"},
			"T4": {"z2"},
		},
		items: map[string]map[string]RemoteMetric{
			"z1": {DefaultMetricKeys[MetricCPU]: {Value: "1"}},
			"z2": {DefaultMetricKeys[MetricCPU]: {Value: "2"}},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "z2", MetricCPU); !ok || v != "2" {
		t.Fatalf("首次同步 z2 指标不符: v=%q ok=%v", v, ok)
	}
	if assoc := queryProblemHosts(t, env, src.ID, "D1"); !assoc["z2"] {
		t.Fatalf("D1 应关联 z2: %v", assoc)
	}

	// 插入超过 7 天保留期的已恢复告警及关联
	oldResolved := now.Add(-8 * 24 * time.Hour)
	if _, err := env.pool.Exec(env.ctx, `
		insert into monitor_problems
			(source_id, eventid, triggerid, name, severity, status, started_at, resolved_at)
		values ($1, 'OLD1', 'Told', 'old resolved', 1, 'resolved', $2, $3)`,
		src.ID, oldResolved.Add(-time.Hour), oldResolved,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pool.Exec(env.ctx, `
		insert into monitor_problem_hosts (source_id, eventid, zabbix_hostid)
		values ($1, 'OLD1', 'z1')`, src.ID); err != nil {
		t.Fatal(err)
	}

	// 第二次：z2 消失，仅返回 A 与已恢复 C
	rClock := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	fake.setHosts([]ZabbixHost{
		{ZabbixHostID: "z1", Name: "z1", TechnicalName: "z1", IP: "10.28.0.1", Monitored: true},
	})
	fake.setProblems([]RemoteProblem{
		{EventID: "A1", TriggerID: "T1", Name: "A", Severity: 3, Clock: now.Add(-2 * time.Hour)},
		{EventID: "C1", TriggerID: "T3", Name: "C", Severity: 5, Clock: rClock.Add(-10 * time.Minute), Resolved: true, ResolvedAt: &rClock},
	})
	fake.setTriggerHosts(map[string][]string{"T1": {"z1"}, "T3": {"z1"}})
	fake.setItems(map[string]map[string]RemoteMetric{
		"z1": {DefaultMetricKeys[MetricCPU]: {Value: "1.5"}},
	})

	beforeSecond := time.Now()
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("二次同步失败: %v", err)
	}
	afterSecond := time.Now()

	// A 仍 problem 并关联 z1
	if status, _, _, _, _ := queryProblem(t, env, src.ID, "A1"); status != "problem" {
		t.Fatalf("A1 应保持 problem: %s", status)
	}
	if assoc := queryProblemHosts(t, env, src.ID, "A1"); !assoc["z1"] || len(assoc) != 1 {
		t.Fatalf("A1 关联不符: %v", assoc)
	}
	// B 缺失未恢复置 resolved，时间接近本轮，原关联 z1 保留
	bStatus, bResolved, _, _, _ := queryProblem(t, env, src.ID, "B1")
	if bStatus != "resolved" || bResolved == nil {
		t.Fatalf("B1 应被置 resolved: status=%s resolved=%v", bStatus, bResolved)
	}
	if bResolved.Before(beforeSecond.Add(-2*time.Second)) || bResolved.After(afterSecond.Add(2*time.Second)) {
		t.Fatalf("B1 恢复时间应接近本轮同步时间: %v", bResolved)
	}
	if assoc := queryProblemHosts(t, env, src.ID, "B1"); !assoc["z1"] || len(assoc) != 1 {
		t.Fatalf("B1 原关联应保留: %v", assoc)
	}
	// C resolved 时间取 r_clock
	cStatus, cResolved, _, _, _ := queryProblem(t, env, src.ID, "C1")
	if cStatus != "resolved" || cResolved == nil || !cResolved.Equal(rClock) {
		t.Fatalf("C1 恢复时间应取 r_clock: status=%s resolved=%v want=%v", cStatus, cResolved, rClock)
	}
	if assoc := queryProblemHosts(t, env, src.ID, "C1"); !assoc["z1"] || len(assoc) != 1 {
		t.Fatalf("C1 关联不符: %v", assoc)
	}

	// OLD1（超过 7 天）被清理及级联关联
	if n := countRows(t, env, `select count(*) from monitor_problems where source_id = $1 and eventid = 'OLD1'`, src.ID); n != 0 {
		t.Fatalf("超过保留期的已恢复告警应清理: %d", n)
	}
	if n := countRows(t, env, `select count(*) from monitor_problem_hosts where source_id = $1 and eventid = 'OLD1'`, src.ID); n != 0 {
		t.Fatalf("OLD1 关联应级联清理: %d", n)
	}

	// z2 消失后：host 行、metrics、问题关联清理；D 仍保留为 resolved
	if n := countRows(t, env, `select count(*) from monitor_hosts where source_id = $1 and zabbix_hostid = 'z2'`, src.ID); n != 0 {
		t.Fatalf("消失主机 z2 应删除: %d", n)
	}
	if _, ok := queryMetricValue(t, env, src.ID, "z2", MetricCPU); ok {
		t.Fatalf("消失主机 z2 的指标应删除")
	}
	if n := countRows(t, env, `select count(*) from monitor_problem_hosts where source_id = $1 and zabbix_hostid = 'z2'`, src.ID); n != 0 {
		t.Fatalf("消失主机 z2 的问题关联应删除: %d", n)
	}
	if dStatus, dResolved, _, _, _ := queryProblem(t, env, src.ID, "D1"); dStatus != "resolved" || dResolved == nil {
		t.Fatalf("D1 缺失未恢复应置 resolved: status=%s resolved=%v", dStatus, dResolved)
	}
	// z1 指标更新
	if v, ok := queryMetricValue(t, env, src.ID, "z1", MetricCPU); !ok || v != "1.5" {
		t.Fatalf("z1 指标应更新: v=%q ok=%v", v, ok)
	}
}

// TestPollerMetricsMissingItemAndMalformed 验证缺失指标容错、拉取错误不覆盖旧数据、空 hosts 清理主机但保留告警历史
func TestPollerMetricsMissingItemAndMalformed(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "metric-src", "tok-metric", 60, nil)
	env.createHost(t, env.name("metric-host"), "10.29.0.1", false)

	now := time.Now().UTC()
	recentResolved := now.Add(-time.Hour).Truncate(time.Second)
	fake := &fakeZabbixClient{
		hosts: []ZabbixHost{
			{ZabbixHostID: "m1", Name: "m1", TechnicalName: "m1", IP: "10.29.0.1", Monitored: true},
		},
		problems: []RemoteProblem{
			{EventID: "P1", TriggerID: "T1", Name: "active", Severity: 2, Clock: now.Add(-2 * time.Hour)},
			{EventID: "P2", TriggerID: "T2", Name: "resolved recent", Severity: 1, Clock: now.Add(-2 * time.Hour), Resolved: true, ResolvedAt: &recentResolved},
		},
		triggerHosts: map[string][]string{"T1": {"m1"}},
		items: map[string]map[string]RemoteMetric{
			"m1": {
				DefaultMetricKeys[MetricCPU]:    {Value: "0.4"},
				DefaultMetricKeys[MetricUptime]: {Value: "100", Units: "s"},
			},
		},
	}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("首次同步失败: %v", err)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "m1", MetricCPU); !ok || v != "0.4" {
		t.Fatalf("cpu 指标不符: v=%q ok=%v", v, ok)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "m1", MetricUptime); !ok || v != "100" {
		t.Fatalf("uptime 指标不符: v=%q ok=%v", v, ok)
	}
	if n := countRows(t, env, `select count(*) from monitor_metrics where source_id = $1`, src.ID); n != 2 {
		t.Fatalf("缺失指标不应写入，应仅 2 行，实际 %d", n)
	}

	// Items 返回错误（如非法数字解析失败）：本轮失败不覆盖旧数据
	fake.setErrors(nil, nil, nil, errors.New("item.get invalid number"))
	if err := poller.SyncSource(env.ctx, src.ID); err == nil {
		t.Fatalf("Items 错误应返回失败")
	}
	if v, ok := queryMetricValue(t, env, src.ID, "m1", MetricCPU); !ok || v != "0.4" {
		t.Fatalf("失败后旧 cpu 指标应保留: v=%q ok=%v", v, ok)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "m1", MetricUptime); !ok || v != "100" {
		t.Fatalf("失败后旧 uptime 指标应保留: v=%q ok=%v", v, ok)
	}
	got, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil || got.Status() != "degraded" {
		t.Fatalf("失败后源应降级: %+v err=%v", got, err)
	}

	// 空 hosts 响应合法：删除旧主机与指标，但告警历史保留（P1 置 resolved，P2 不变）
	fake.setErrors(nil, nil, nil, nil)
	fake.setHosts(nil)
	fake.setProblems(nil)
	fake.setTriggerHosts(nil)
	fake.setItems(nil)
	beforeEmpty := time.Now()
	if err := poller.SyncSource(env.ctx, src.ID); err != nil {
		t.Fatalf("空 hosts 同步应成功: %v", err)
	}
	afterEmpty := time.Now()
	if n := countRows(t, env, `select count(*) from monitor_hosts where source_id = $1`, src.ID); n != 0 {
		t.Fatalf("空 hosts 响应应删除旧主机: %d", n)
	}
	if n := countRows(t, env, `select count(*) from monitor_metrics where source_id = $1`, src.ID); n != 0 {
		t.Fatalf("删除主机应级联删除指标: %d", n)
	}
	if n := countRows(t, env, `select count(*) from monitor_problems where source_id = $1`, src.ID); n != 2 {
		t.Fatalf("不清告警历史：应保留 2 条告警，实际 %d", n)
	}
	p1Status, p1Resolved, _, _, _ := queryProblem(t, env, src.ID, "P1")
	if p1Status != "resolved" || p1Resolved == nil ||
		p1Resolved.Before(beforeEmpty.Add(-2*time.Second)) || p1Resolved.After(afterEmpty.Add(2*time.Second)) {
		t.Fatalf("P1 应被置 resolved 且时间接近本轮: status=%s resolved=%v", p1Status, p1Resolved)
	}
	p2Status, p2Resolved, _, _, _ := queryProblem(t, env, src.ID, "P2")
	if p2Status != "resolved" || p2Resolved == nil || !p2Resolved.Equal(recentResolved) {
		t.Fatalf("P2 恢复时间不应被改写: status=%s resolved=%v", p2Status, p2Resolved)
	}
	got, err = env.store.GetSource(env.ctx, src.ID)
	if err != nil || got.LastError != "" {
		t.Fatalf("空 hosts 同步成功后应恢复 ok: %+v err=%v", got, err)
	}
}

// TestPollerRunPrunesResolvedProblemsAtStartup 验证 Run 启动时清理超过保留期的已恢复告警且保留近期记录
func TestPollerRunPrunesResolvedProblemsAtStartup(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := env.createSourceWithToken(t, "prune-src", "tok-prune", 60, nil)
	// 源推迟到未来，避免启动扫描触发远程拉取
	if _, err := env.pool.Exec(env.ctx,
		`update monitor_sources set next_sync_at = $2 where id = $1`,
		src.ID, time.Now().UTC().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := env.pool.Exec(env.ctx, `
		insert into monitor_problems
			(source_id, eventid, triggerid, name, severity, status, started_at, resolved_at)
		values
			($1, 'OLD-PRUNE', 'T1', 'old', 1, 'resolved', $2, $3),
			($1, 'RECENT-PRUNE', 'T2', 'recent', 1, 'resolved', $4, $5)`,
		src.ID, now.Add(-9*24*time.Hour), now.Add(-8*24*time.Hour),
		now.Add(-2*24*time.Hour), now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	fake := &fakeZabbixClient{}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	ctx, cancel := context.WithCancel(env.ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		poller.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if n := countRows(t, env,
			`select count(*) from monitor_problems where source_id = $1 and eventid = 'OLD-PRUNE'`, src.ID); n == 0 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("Run 启动时未清理过期已恢复告警")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := countRows(t, env,
		`select count(*) from monitor_problems where source_id = $1 and eventid = 'RECENT-PRUNE'`, src.ID); n != 1 {
		t.Fatalf("保留期内已恢复告警不应被清理: %d", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ctx 取消后 Run 未退出")
	}
}

// TestPollerDueSourcesAndRunCancel 验证 DueSources 到期筛选排序与 Run 在 ctx 取消后及时退出
func TestPollerDueSourcesAndRunCancel(t *testing.T) {
	env := newMonitorTestEnv(t)
	s1 := env.createSourceWithToken(t, "due-1", "tok-1", 60, nil)
	s2 := env.createSourceWithToken(t, "due-2", "tok-2", 60, nil)
	s3 := env.createSourceWithToken(t, "due-3", "tok-3", 60, nil)

	now := time.Now().UTC()
	execAt := func(id uuid.UUID, at time.Time) {
		t.Helper()
		if _, err := env.pool.Exec(env.ctx,
			`update monitor_sources set next_sync_at = $2 where id = $1`, id, at); err != nil {
			t.Fatal(err)
		}
	}
	execAt(s1.ID, now.Add(-2*time.Hour))
	execAt(s2.ID, now.Add(-1*time.Hour))
	execAt(s3.ID, now.Add(time.Hour))

	due, err := env.store.DueSources(env.ctx, now)
	if err != nil {
		t.Fatalf("查询到期源失败: %v", err)
	}
	for i := 1; i < len(due); i++ {
		if due[i].NextSyncAt.Before(due[i-1].NextSyncAt) {
			t.Fatalf("DueSources 未按 next_sync_at 升序: %d %v > %v", i, due[i-1].NextSyncAt, due[i].NextSyncAt)
		}
	}
	var order []uuid.UUID
	var gotS1 *Source
	for i := range due {
		switch due[i].ID {
		case s1.ID:
			order = append(order, s1.ID)
			gotS1 = &due[i]
		case s2.ID:
			order = append(order, s2.ID)
		case s3.ID:
			t.Fatalf("未到期源不应返回: %s", s3.ID)
		}
	}
	if len(order) != 2 || order[0] != s1.ID || order[1] != s2.ID {
		t.Fatalf("到期源顺序不符: %v", order)
	}
	if gotS1 == nil || !bytes.Equal(gotS1.TokenCiphertext, s1.TokenCiphertext) {
		t.Fatalf("DueSources 应携带 Token 密文供解密: %+v", gotS1)
	}

	// 仅保留 s3 到期，Run 启动后立即同步并在取消后退出
	execAt(s1.ID, now.Add(2*time.Hour))
	execAt(s2.ID, now.Add(2*time.Hour))
	execAt(s3.ID, now.Add(-time.Second))
	fake := &fakeZabbixClient{}
	poller := NewPoller(env.store, fake, pollerTestKey, 7)
	ctx, cancel := context.WithCancel(env.ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		poller.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		hostsCalls, _, _, _ := fake.counts()
		if hostsCalls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run 启动后未立即同步到期源")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ctx 取消后 Run 未退出")
	}
}
