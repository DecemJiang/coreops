// 文件名: mapping_test.go
// 描述: 监控领域模型与主机映射纯函数的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestAutoMatchByIP 验证 IP 精确唯一命中时返回对应候选主机 ID
func TestAutoMatchByIP(t *testing.T) {
	a := HostCandidate{ID: uuid.New(), Name: "web-1", Address: "10.0.0.1"}
	b := HostCandidate{ID: uuid.New(), Name: "web-2", Address: "10.0.0.2"}
	z := ZabbixHost{ZabbixHostID: "10001", Name: "some-zabbix-name", TechnicalName: "tech-1", IP: "10.0.0.2"}

	got := AutoMatch(z, []HostCandidate{a, b})
	if got == nil || *got != b.ID {
		t.Fatalf("期望匹配到主机 %s，实际 %v", b.ID, got)
	}
}

// TestAutoMatchByHostnameCaseInsensitive 验证 IP 无命中时按主机名/可见名大小写不敏感精确匹配，非精确不命中
func TestAutoMatchByHostnameCaseInsensitive(t *testing.T) {
	candidates := []HostCandidate{
		{ID: uuid.New(), Name: "Web-Server-01", Address: "10.0.0.1"},
		{ID: uuid.New(), Name: "db-server-01", Address: "10.0.0.2"},
	}

	// TechnicalName 大小写不敏感精确命中
	byTechnical := ZabbixHost{ZabbixHostID: "1", Name: "ignored", TechnicalName: "web-server-01", IP: "10.9.9.9"}
	if got := AutoMatch(byTechnical, candidates); got == nil || *got != candidates[0].ID {
		t.Fatalf("技术名精确匹配失败，got=%v", got)
	}

	// Name 大小写不敏感精确命中
	byName := ZabbixHost{ZabbixHostID: "2", Name: "DB-SERVER-01", TechnicalName: "other", IP: ""}
	if got := AutoMatch(byName, candidates); got == nil || *got != candidates[1].ID {
		t.Fatalf("可见名精确匹配失败，got=%v", got)
	}

	// 前缀/子串不命中
	byPrefix := ZabbixHost{ZabbixHostID: "3", Name: "web-server", TechnicalName: "Web-Server-01-extra", IP: "10.9.9.9"}
	if got := AutoMatch(byPrefix, candidates); got != nil {
		t.Fatalf("非精确匹配不应命中，got=%v", got)
	}
}

// TestAutoMatchAmbiguous 验证歧义场景返回 nil，多个名称命中同一候选时返回该 ID
func TestAutoMatchAmbiguous(t *testing.T) {
	first := HostCandidate{ID: uuid.New(), Name: "web-1", Address: "10.0.0.1"}
	second := HostCandidate{ID: uuid.New(), Name: "web-2", Address: "10.0.0.1"} // 与 first 同 IP

	// 两台候选同 IP，即使其中一台名字也匹配，也返回 nil
	zSameIP := ZabbixHost{ZabbixHostID: "1", Name: "web-1", TechnicalName: "web-1", IP: "10.0.0.1"}
	if got := AutoMatch(zSameIP, []HostCandidate{first, second}); got != nil {
		t.Fatalf("IP 多命中应返回 nil，got=%v", got)
	}

	// IP 无命中，TechnicalName 与 Name 分别命中两个不同候选，返回 nil
	sameNameIP := []HostCandidate{
		{ID: uuid.New(), Name: "alpha", Address: "10.0.0.3"},
		{ID: uuid.New(), Name: "beta", Address: "10.0.0.4"},
	}
	zSplit := ZabbixHost{ZabbixHostID: "2", Name: "beta", TechnicalName: "alpha", IP: "10.9.9.9"}
	if got := AutoMatch(zSplit, sameNameIP); got != nil {
		t.Fatalf("名称分别命中不同候选应返回 nil，got=%v", got)
	}

	// 两者都命中同一候选，去重后唯一，返回该 ID
	shared := HostCandidate{ID: uuid.New(), Name: "shared", Address: "10.0.0.5"}
	other := HostCandidate{ID: uuid.New(), Name: "other", Address: "10.0.0.6"}
	zBoth := ZabbixHost{ZabbixHostID: "3", Name: "SHARED", TechnicalName: "Shared", IP: "10.9.9.9"}
	if got := AutoMatch(zBoth, []HostCandidate{shared, other}); got == nil || *got != shared.ID {
		t.Fatalf("两名称命中同一候选应去重返回该 ID，got=%v", got)
	}
}

// TestResolveMappingsManualPinned 验证手工绑定/手工解绑保持原样，自动映射每次重算
func TestResolveMappingsManualPinned(t *testing.T) {
	candidate := HostCandidate{ID: uuid.New(), Name: "web-1", Address: "10.0.0.1"}
	manualBoundID := uuid.New()
	oldAutoID := uuid.New()

	zHosts := []ZabbixHost{
		{ZabbixHostID: "1", Name: "web-1", TechnicalName: "web-1", IP: "10.0.0.1"},
		{ZabbixHostID: "2", Name: "other", TechnicalName: "other", IP: "10.0.0.2"},
		{ZabbixHostID: "3", Name: "web-1", TechnicalName: "web-1", IP: "10.0.0.1"},
	}
	existing := map[string]Mapping{
		"1": {ZabbixHostID: "1", HostID: nil, Mode: "manual"},            // 手工解绑
		"2": {ZabbixHostID: "2", HostID: &manualBoundID, Mode: "manual"}, // 手工绑定
		"3": {ZabbixHostID: "3", HostID: &oldAutoID, Mode: "auto"},       // 自动且旧 IP
	}

	got := ResolveMappings(zHosts, existing, []HostCandidate{candidate})

	// 手工解绑保持 nil/manual
	if m := got["1"]; m.Mode != "manual" || m.HostID != nil {
		t.Fatalf("手工解绑应保持 manual/nil，got=%+v", m)
	}
	// 手工绑定保持原 hostID/manual
	if m := got["2"]; m.Mode != "manual" || m.HostID == nil || *m.HostID != manualBoundID {
		t.Fatalf("手工绑定应保持不变，got=%+v", m)
	}
	// 自动映射重新计算，按 IP 命中 candidate
	if m := got["3"]; m.Mode != "auto" || m.HostID == nil || *m.HostID != candidate.ID {
		t.Fatalf("自动映射应重新计算为 candidate，got=%+v", m)
	}
}

// TestEffectiveMetricKeys 验证指标 key 覆盖与回退默认，以及 Source.Status 三种状态
func TestEffectiveMetricKeys(t *testing.T) {
	// 覆盖 cpu 保留其他默认
	keys := EffectiveMetricKeys(map[string]string{"cpu": "custom.cpu.key"})
	if keys[MetricCPU] != "custom.cpu.key" {
		t.Fatalf("cpu 覆盖失败: %q", keys[MetricCPU])
	}
	if keys[MetricMemory] != DefaultMetricKeys[MetricMemory] ||
		keys[MetricDisk] != DefaultMetricKeys[MetricDisk] ||
		keys[MetricUptime] != DefaultMetricKeys[MetricUptime] {
		t.Fatalf("其他默认指标 key 被意外修改: %+v", keys)
	}

	// 空串覆盖回退默认
	keys2 := EffectiveMetricKeys(map[string]string{"cpu": "", "disk": "   "})
	if keys2[MetricCPU] != DefaultMetricKeys[MetricCPU] || keys2[MetricDisk] != DefaultMetricKeys[MetricDisk] {
		t.Fatalf("空串应回退默认: %+v", keys2)
	}

	now := time.Now()
	// degraded：LastError 非空优先
	if s := (Source{LastError: "timeout", LastSuccessAt: &now}); s.Status() != "degraded" {
		t.Fatalf("期望 degraded，实际 %q", s.Status())
	}
	// pending：无错误但从未成功
	if s := (Source{LastSuccessAt: nil}); s.Status() != "pending" {
		t.Fatalf("期望 pending，实际 %q", s.Status())
	}
	// ok：已成功且无错误
	if s := (Source{LastSuccessAt: &now}); s.Status() != "ok" {
		t.Fatalf("期望 ok，实际 %q", s.Status())
	}
}
