// 文件名: cmdb.ts
// 描述: CMDB 资产接口封装：固定/自定义字段读写、变更历史、字段定义与当前用户 cmdb:manage 判定
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** Asset 资产固定字段与自定义字段，与后端 cmdb.Asset JSON 对应 */
export interface Asset {
  host_id: string
  idc: string
  rack: string
  purpose: string
  owner: string
  env: string
  asset_no: string
  cpu_cores: number | null
  mem_mb: number | null
  disk_gb: number | null
  custom: Record<string, unknown>
}

/** AssetChange 单个字段的旧值与新值 */
export interface AssetChange {
  old: unknown
  new: unknown
}

/** AssetHistory 一条资产变更历史 */
export interface AssetHistory {
  actor_id: string | null
  changed_at: string
  changes: Record<string, AssetChange>
}

/** HostAssets 资产响应体，附带最近历史 */
export interface HostAssets extends Asset {
  history: AssetHistory[]
}

/** CmdbField 自定义字段定义 */
export interface CmdbField {
  id: string
  key: string
  label: string
  kind: "text" | "number" | "date"
}

/** AssetPayload 资产更新请求体，仅包含需要修改的字段 */
export interface AssetPayload {
  idc?: string
  rack?: string
  purpose?: string
  owner?: string
  env?: string
  asset_no?: string
  cpu_cores?: number | null
  mem_mb?: number | null
  disk_gb?: number | null
  custom?: Record<string, unknown>
}

/** 查询主机资产与变更历史 */
export function getHostAssets(hostId: string): Promise<HostAssets> {
  return api.get<HostAssets>(`/api/hosts/${hostId}/assets`)
}

/** 列出自定义资产字段定义 */
export function listCmdbFields(): Promise<CmdbField[]> {
  return api.get<CmdbField[]>("/api/cmdb/fields")
}

/** 更新主机资产，仅提交修改过的字段 */
export function updateHostAssets(hostId: string, payload: AssetPayload): Promise<HostAssets> {
  return api.put<HostAssets>(`/api/hosts/${hostId}/assets`, payload)
}

// meResponse / grantView 仅取权限判定所需字段
interface MeResponse {
  is_platform_admin?: boolean
}

interface GrantView {
  actions: string[]
  effect: string
}

/**
 * 判断当前用户是否持有 cmdb:manage 动作授权
 * 平台管理员直接放行；其余用户读取本人授权，存在 allow 的 cmdb:manage 即启用编辑按钮
 * 资源范围与 deny 优先级仍由后端 rbac.Decide 最终判定
 */
export async function canManageCmdb(): Promise<boolean> {
  const me = await api.get<MeResponse>("/api/me")
  if (me.is_platform_admin) {
    return true
  }
  const grants = await api.get<GrantView[]>("/api/grants")
  return grants.some((g) => g.effect === "allow" && g.actions.includes("cmdb:manage"))
}
