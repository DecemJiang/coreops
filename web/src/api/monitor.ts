// 文件名: monitor.ts
// 描述: 监控接口类型定义与封装（主机监控视图、全局告警列表及监控源管理基础类型）
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** 主机监控视图中的单指标值，缺项时 value 为空串 */
export interface MonitorMetric {
  key: string
  label: string
  value: string
  units: string
  clock?: string
}

/** 主机监控视图中的告警条目 */
export interface MonitorProblem {
  eventid: string
  triggerid: string
  name: string
  severity: number
  status: string
  started_at: string
  resolved_at?: string | null
  acknowledged: boolean
  link: string
}

/** 主机在单个监控源上的快照视图 */
export interface HostMonitorSource {
  source_id: string
  source_name: string
  zabbix_hostid: string
  zabbix_host_name: string
  status: string
  last_success_at?: string | null
  metrics: MonitorMetric[]
  problems: MonitorProblem[]
}

/** 主机详情页监控区块视图，无映射时 sources 为空数组 */
export interface HostMonitor {
  sources: HostMonitorSource[]
}

/** 告警关联的主机条目，未映射 Zabbix 主机 host_id/domain_id 为 null 且 host_name 为空串 */
export interface ProblemHost {
  host_id?: string | null
  host_name: string
  domain_id?: string | null
  zabbix_hostid: string
  zabbix_host_name: string
}

/** 全局告警列表中的单条告警 */
export interface ProblemItem {
  source_id: string
  source_name: string
  eventid: string
  triggerid: string
  name: string
  severity: number
  status: string
  started_at: string
  resolved_at?: string | null
  acknowledged: boolean
  link: string
  hosts: ProblemHost[]
}

/** 全局告警列表分页响应 */
export interface ProblemPage {
  items: ProblemItem[]
  total: number
  degraded_sources: { id: string; name: string; last_success_at?: string | null }[]
}

/** 全局告警列表查询条件 */
export interface ProblemQuery {
  status?: string
  severity?: number
  source_id?: string
  domain_id?: string
  host_id?: string
  q?: string
  limit?: number
  offset?: number
}

/** 告警页来源筛选选项，仅含来源 id 与名称 */
export interface MonitorSourceOption {
  id: string
  name: string
}

/** 监控源管理视图，不含 Token 密文 */
export interface MonitorSource {
  id: string
  name: string
  api_url: string
  web_url: string
  sync_interval_seconds: number
  metric_keys: Record<string, string>
  token_set: boolean
  status: string
  last_attempt_at?: string | null
  last_success_at?: string | null
  last_error: string
  host_count: number
  mapped_count: number
}

/** 监控源创建/更新输入；更新时 token 留空表示保持原密文 */
export interface MonitorSourceInput {
  name: string
  api_url: string
  web_url: string
  token: string
  sync_interval_seconds: number
  metric_keys: Record<string, string>
}

/** 监控源下 Zabbix 主机与映射信息视图 */
export interface SourceHost {
  source_id: string
  zabbix_hostid: string
  name: string
  technical_name: string
  ip: string
  monitored: boolean
  mapping: "auto" | "manual"
  host_id?: string | null
  host_name: string
  host_address: string
  last_seen_at: string
}

/** 监控源 Zabbix 主机分页响应 */
export interface SourceHostPage {
  items: SourceHost[]
  total: number
}

/** 监控源主机列表查询条件 */
export interface SourceHostQuery {
  mapping?: string
  q?: string
  limit?: number
  offset?: number
}

/** 手工映射请求体：传 host_id 绑定/解绑，或传 mode=auto 恢复自动匹配 */
export type MappingUpdateBody = { host_id?: string | null; mode?: "auto" }

/** 查询单台主机在各监控源上的状态、指标与最近告警 */
export function getHostMonitor(hostId: string): Promise<HostMonitor> {
  return api.get<HostMonitor>(`/api/hosts/${encodeURIComponent(hostId)}/monitor`)
}

/** 分页查询全局告警列表，仅携带非空/非 undefined 字段并保持固定参数顺序 */
export function listMonitorProblems(q: ProblemQuery = {}): Promise<ProblemPage> {
  const params = new URLSearchParams()
  if (q.status) {
    params.set("status", q.status)
  }
  if (q.severity !== undefined) {
    params.set("severity", String(q.severity))
  }
  for (const key of ["source_id", "domain_id", "host_id", "q"] as const) {
    const value = q[key]
    if (value) {
      params.set(key, value)
    }
  }
  if (q.limit !== undefined) {
    params.set("limit", String(q.limit))
  }
  if (q.offset !== undefined) {
    params.set("offset", String(q.offset))
  }
  const query = params.toString()
  return api.get<ProblemPage>(`/api/monitor/problems${query ? `?${query}` : ""}`)
}

/** 列出告警页来源筛选选项（仅 id/name，不泄露 Token 与配置） */
export function listMonitorSourceOptions(): Promise<MonitorSourceOption[]> {
  return api.get<MonitorSourceOption[]>("/api/monitor/sources/options")
}

/** 列出全部监控源（不含 Token 密文） */
export function listMonitorSources(): Promise<MonitorSource[]> {
  return api.get<MonitorSource[]>("/api/monitor/sources")
}

/** 创建监控源 */
export function createMonitorSource(input: MonitorSourceInput): Promise<MonitorSource> {
  return api.post<MonitorSource>("/api/monitor/sources", input)
}

/** 更新监控源；input.token 为空串时后端保留原密文 */
export function updateMonitorSource(id: string, input: MonitorSourceInput): Promise<MonitorSource> {
  return api.put<MonitorSource>(`/api/monitor/sources/${encodeURIComponent(id)}`, input)
}

/** 删除监控源及其快照 */
export function deleteMonitorSource(id: string): Promise<void> {
  return api.del<void>(`/api/monitor/sources/${encodeURIComponent(id)}`)
}

/** 请求立即同步监控源 */
export function syncMonitorSource(id: string): Promise<void> {
  return api.post<void>(`/api/monitor/sources/${encodeURIComponent(id)}/sync`)
}

/** 查询监控源下的 Zabbix 主机与映射列表，按 mapping/q/limit/offset 固定顺序拼参数 */
export function listMonitorSourceHosts(id: string, params: SourceHostQuery = {}): Promise<SourceHostPage> {
  const query = new URLSearchParams()
  if (params.mapping) {
    query.set("mapping", params.mapping)
  }
  if (params.q) {
    query.set("q", params.q)
  }
  if (params.limit !== undefined) {
    query.set("limit", String(params.limit))
  }
  if (params.offset !== undefined) {
    query.set("offset", String(params.offset))
  }
  const qs = query.toString()
  return api.get<SourceHostPage>(
    `/api/monitor/sources/${encodeURIComponent(id)}/hosts${qs ? `?${qs}` : ""}`,
  )
}

/** 更新单台 Zabbix 主机的手工映射（绑定/解绑/恢复自动） */
export function setMonitorMapping(
  id: string,
  zhostid: string,
  body: MappingUpdateBody,
): Promise<SourceHost> {
  return api.put<SourceHost>(
    `/api/monitor/sources/${encodeURIComponent(id)}/hosts/${encodeURIComponent(zhostid)}/mapping`,
    body,
  )
}
