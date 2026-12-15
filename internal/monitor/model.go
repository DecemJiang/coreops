// 文件名: model.go
// 描述: 监控领域模型、指标 key 默认值与源状态判定
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// 指标 key 常量
const (
	MetricCPU    = "cpu"
	MetricMemory = "memory"
	MetricDisk   = "disk"
	MetricUptime = "uptime"
)

// OrderedMetrics 指标展示与计算的固定顺序
var OrderedMetrics = []string{MetricCPU, MetricMemory, MetricDisk, MetricUptime}

// DefaultMetricKeys 各指标的 Zabbix 官方 Linux 模板默认 item key
var DefaultMetricKeys = map[string]string{
	MetricCPU:    "system.cpu.load[percpu,avg1]",
	MetricMemory: "vm.memory.size[pused]",
	MetricDisk:   "vfs.fs.size[/,pused]",
	MetricUptime: "system.uptime",
}

// MetricLabels 各指标的中文展示标签
var MetricLabels = map[string]string{
	MetricCPU:    "CPU 负载 (1m)",
	MetricMemory: "内存使用率 (%)",
	MetricDisk:   "根分区使用率 (%)",
	MetricUptime: "运行时长 (s)",
}

// EffectiveMetricKeys 逐项取非空覆盖值，否则使用默认 item key
func EffectiveMetricKeys(overrides map[string]string) map[string]string {
	keys := make(map[string]string, len(OrderedMetrics))
	for _, metric := range OrderedMetrics {
		if v := strings.TrimSpace(overrides[metric]); v != "" {
			keys[metric] = v
			continue
		}
		keys[metric] = DefaultMetricKeys[metric]
	}
	return keys
}

// Source 监控源配置与最近同步状态
type Source struct {
	ID                  uuid.UUID
	Name                string
	APIURL              string
	WebURL              string
	TokenCiphertext     []byte
	SyncIntervalSeconds int
	MetricKeys          map[string]string
	CreatedAt           time.Time
	UpdatedAt           time.Time
	LastAttemptAt       *time.Time
	LastSuccessAt       *time.Time
	LastError           string
	NextSyncAt          time.Time
	HostCount           int
	MappedCount         int
}

// Status 返回监控源状态：degraded / pending / ok
func (s Source) Status() string {
	if s.LastError != "" {
		return "degraded"
	}
	if s.LastSuccessAt == nil {
		return "pending"
	}
	return "ok"
}

// ZabbixHost Zabbix 侧主机快照
type ZabbixHost struct {
	ZabbixHostID  string
	Name          string
	TechnicalName string
	IP            string
	Monitored     bool
}

// RemoteProblem Zabbix 侧告警事件快照
type RemoteProblem struct {
	EventID      string
	TriggerID    string
	Name         string
	Severity     int
	Clock        time.Time
	Resolved     bool
	ResolvedAt   *time.Time
	Acknowledged bool
}

// RemoteMetric Zabbix 侧指标最新值
type RemoteMetric struct {
	Value string
	Units string
	Clock *time.Time
}

// RemoteSnapshot 单次拉取得到的 Zabbix 快照
type RemoteSnapshot struct {
	Hosts        []ZabbixHost
	Problems     []RemoteProblem
	TriggerHosts map[string][]string                // triggerid -> zhostid 列表
	Metrics      map[string]map[string]RemoteMetric // zhostid -> metric -> 值
}

// HostCandidate 可参与自动映射的 CoreOps 主机
type HostCandidate struct {
	ID      uuid.UUID
	Name    string
	Address string
}

// Mapping Zabbix 主机到 CoreOps 主机的映射
type Mapping struct {
	ZabbixHostID string
	HostID       *uuid.UUID
	Mode         string // auto | manual
}
