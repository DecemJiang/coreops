// 文件名: view.go
// 描述: 监控查看视图类型与 Zabbix 跳转链接生成
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// MetricValue 主机监控视图中的单指标值，缺项时 Value 为空、Clock 为 nil
type MetricValue struct {
	Key   string     `json:"key"`
	Label string     `json:"label"`
	Value string     `json:"value"`
	Units string     `json:"units"`
	Clock *time.Time `json:"clock"`
}

// ProblemLink 根据源 WebURL 生成 Zabbix 事件原始页面跳转链接，webURL 为空返回空串
func ProblemLink(webURL, triggerID, eventID string) string {
	if webURL == "" {
		return ""
	}
	return strings.TrimRight(webURL, "/") + "/tr_events.php?triggerid=" +
		url.QueryEscape(triggerID) + "&eventid=" + url.QueryEscape(eventID)
}

// SourceProblemHost 告警关联的主机条目；未映射 Zabbix 主机 HostID/DomainID 为 nil 且 HostName 为空串
type SourceProblemHost struct {
	HostID         *uuid.UUID `json:"host_id"`
	HostName       string     `json:"host_name"`
	DomainID       *uuid.UUID `json:"domain_id"`
	ZabbixHostID   string     `json:"zabbix_hostid"`
	ZabbixHostName string     `json:"zabbix_host_name"`
}

// SourceProblem 全局告警列表中的告警视图
type SourceProblem struct {
	SourceID     uuid.UUID           `json:"source_id"`
	SourceName   string              `json:"source_name"`
	EventID      string              `json:"eventid"`
	TriggerID    string              `json:"triggerid"`
	Name         string              `json:"name"`
	Severity     int                 `json:"severity"`
	Status       string              `json:"status"`
	StartedAt    time.Time           `json:"started_at"`
	ResolvedAt   *time.Time          `json:"resolved_at"`
	Acknowledged bool                `json:"acknowledged"`
	Link         string              `json:"link"`
	Hosts        []SourceProblemHost `json:"hosts"`
}

// HostMonitorProblem 主机监控视图中的告警条目
type HostMonitorProblem struct {
	EventID      string     `json:"eventid"`
	TriggerID    string     `json:"triggerid"`
	Name         string     `json:"name"`
	Severity     int        `json:"severity"`
	Status       string     `json:"status"`
	StartedAt    time.Time  `json:"started_at"`
	ResolvedAt   *time.Time `json:"resolved_at"`
	Acknowledged bool       `json:"acknowledged"`
	Link         string     `json:"link"`
}

// HostMonitorSource 主机在单个监控源上的快照视图；不包含 last_error
type HostMonitorSource struct {
	SourceID       uuid.UUID            `json:"source_id"`
	SourceName     string               `json:"source_name"`
	ZabbixHostID   string               `json:"zabbix_hostid"`
	ZabbixHostName string               `json:"zabbix_host_name"`
	Status         string               `json:"status"`
	LastSuccessAt  *time.Time           `json:"last_success_at"`
	Metrics        []MetricValue        `json:"metrics"`
	Problems       []HostMonitorProblem `json:"problems"`

	// webURL 仅供服务层生成告警链接，不参与 JSON 输出
	webURL string
}

// HostMonitorView 主机详情页监控区块视图；无映射时 Sources 为空数组
type HostMonitorView struct {
	Sources []HostMonitorSource `json:"sources"`
}

// ProblemFilter 全局告警列表筛选与分页条件
type ProblemFilter struct {
	Status   string
	Severity *int
	SourceID *uuid.UUID
	DomainID *uuid.UUID
	HostID   *uuid.UUID
	Query    string
	Limit    int
	Offset   int
}

// DegradedSource 降级监控源提示条目，不含 last_error
type DegradedSource struct {
	ID            uuid.UUID  `json:"id"`
	Name          string     `json:"name"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

// ProblemPage 全局告警列表分页响应；Items 与 DegradedSources 为空时为 []
type ProblemPage struct {
	Items           []SourceProblem  `json:"items"`
	Total           int              `json:"total"`
	DegradedSources []DegradedSource `json:"degraded_sources"`
}

// ProblemQuery 存储层告警列表查询条件；Global 为 true 时不过滤主机，
// 否则只返回至少关联 VisibleHostIDs 中主机的告警
type ProblemQuery struct {
	Status         string
	Severity       *int
	SourceID       *uuid.UUID
	DomainID       *uuid.UUID
	HostID         *uuid.UUID
	Query          string
	Limit          int
	Offset         int
	VisibleHostIDs []uuid.UUID
	Global         bool
}
