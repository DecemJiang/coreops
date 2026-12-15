// 文件名: audit.ts
// 描述: 审计日志查询、导出与哈希链校验接口封装
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** AuditLogItem 单条审计记录，detail 原样为 JSON 对象 */
export interface AuditLogItem {
  id: number
  ts: string
  actor_id: string | null
  actor_username: string
  action: string
  target_type: string
  target_id: string
  detail: Record<string, unknown>
  prev_hash: string
  hash: string
}

/** AuditLogPage 审计列表分页响应 */
export interface AuditLogPage {
  items: AuditLogItem[]
  total: number
}

/** AuditQuery 审计列表与导出共用的过滤条件 */
export interface AuditQuery {
  from?: string
  to?: string
  action?: string
  actor?: string
  host_id?: string
  target_type?: string
  target_id?: string
  limit?: number
  offset?: number
}

/** buildAuditQuery 按固定字段顺序拼接查询串，字符串空值跳过并对值做 URL 编码 */
export function buildAuditQuery(query: AuditQuery): string {
  const parts: string[] = []
  const stringKeys = ["from", "to", "action", "actor", "host_id", "target_type", "target_id"] as const
  for (const key of stringKeys) {
    const value = query[key]
    if (typeof value === "string" && value.trim() !== "") {
      parts.push(`${key}=${encodeURIComponent(value)}`)
    }
  }
  const numberKeys = ["limit", "offset"] as const
  for (const key of numberKeys) {
    const value = query[key]
    if (typeof value === "number" && !Number.isNaN(value)) {
      parts.push(`${key}=${encodeURIComponent(String(value))}`)
    }
  }
  return parts.join("&")
}

/** listAuditLogs 按过滤条件分页查询审计日志 */
export function listAuditLogs(query: AuditQuery): Promise<AuditLogPage> {
  return api.get<AuditLogPage>(`/api/audit/logs?${buildAuditQuery(query)}`)
}

/** exportAudit 按过滤条件导出 JSONL/CSV 附件，返回 Blob */
export function exportAudit(format: "jsonl" | "csv", query: AuditQuery): Promise<Blob> {
  const qs = buildAuditQuery(query)
  return api.download(`/api/audit/export?format=${format}${qs ? `&${qs}` : ""}`)
}

/** verifyAuditChain 请求后端重算整条审计哈希链 */
export function verifyAuditChain(): Promise<{ ok: boolean; message?: string }> {
  return api.post<{ ok: boolean; message?: string }>("/api/audit/verify")
}
