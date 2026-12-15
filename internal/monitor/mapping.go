// 文件名: mapping.go
// 描述: Zabbix 主机到 CoreOps 主机的自动映射与手工优先规则（纯函数）
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"strings"

	"github.com/google/uuid"
)

// AutoMatch 按设计 §8.2 计算单台 Zabbix 主机的自动映射目标：
// IP 精确唯一命中优先；IP 多命中视为歧义；IP 无命中时用技术名或可见名与候选主机名
// 大小写不敏感精确匹配，按主机 ID 去重后唯一才返回，否则返回 nil。
func AutoMatch(z ZabbixHost, candidates []HostCandidate) *uuid.UUID {
	// IP 匹配：仅当 Zabbix 主机 IP 非空时参与，避免空地址误匹配
	if z.IP != "" {
		var hits []uuid.UUID
		seen := make(map[uuid.UUID]bool)
		for _, c := range candidates {
			if c.Address == z.IP && !seen[c.ID] {
				seen[c.ID] = true
				hits = append(hits, c.ID)
			}
		}
		if len(hits) == 1 {
			id := hits[0]
			return &id
		}
		if len(hits) > 1 {
			return nil
		}
	}

	// 主机名匹配：技术名或可见名任一与候选主机名大小写不敏感精确匹配
	names := []string{z.TechnicalName, z.Name}
	seen := make(map[uuid.UUID]bool)
	var hits []uuid.UUID
	for _, c := range candidates {
		if c.Name == "" || seen[c.ID] {
			continue
		}
		for _, n := range names {
			if n != "" && strings.EqualFold(n, c.Name) {
				seen[c.ID] = true
				hits = append(hits, c.ID)
				break
			}
		}
	}
	if len(hits) != 1 {
		return nil
	}
	id := hits[0]
	return &id
}

// ResolveMappings 计算本轮所有 Zabbix 主机的映射结果：
// 已有手工映射（含手工解绑 HostID 为 nil）原样保留，其余按 AutoMatch 重算为 auto。
func ResolveMappings(zHosts []ZabbixHost, existing map[string]Mapping, candidates []HostCandidate) map[string]Mapping {
	result := make(map[string]Mapping, len(zHosts))
	for _, z := range zHosts {
		if prev, ok := existing[z.ZabbixHostID]; ok && prev.Mode == "manual" {
			result[z.ZabbixHostID] = prev
			continue
		}
		result[z.ZabbixHostID] = Mapping{
			ZabbixHostID: z.ZabbixHostID,
			HostID:       AutoMatch(z, candidates),
			Mode:         "auto",
		}
	}
	return result
}
