// 文件名: hosts.ts
// 描述: 主机与账户接口封装：列表筛选、详情、节点公钥、凭据加密写入、扫描、批量创建与信息采集
// 作者: 江超欢
// 创建日期: 2026-12-11
import { encryptCredential } from "../crypto/credential"

import { api } from "./client"

/** Host 主机元信息，与后端 inventory.Host JSON 对应 */
export interface Host {
  id: string
  node_id: string
  name: string
  address: string
  port: number
  os: string
  domain_id?: string
  tags: Record<string, string>
  ssh_host_key: string
  archived_at?: string
  idc: string
  rack: string
  purpose: string
  owner: string
  env: string
  asset_no: string
  cpu_cores: number | null
  mem_mb: number | null
  disk_gb: number | null
  created_at: string
  updated_at: string
}

/** HostAccount 主机账户元信息，凭据密文不对外输出 */
export interface HostAccount {
  host_id: string
  alias: string
  username: string
  auth_type: string
  updated_at: string
}

/** HostFilters 主机列表筛选条件，Tag 为 k=v */
export interface HostFilters {
  q?: string
  tag?: string
  node_id?: string
  domain_id?: string
  idc?: string
  owner?: string
  env?: string
  purpose?: string
  os?: string
  include_archived?: boolean
  limit?: number
  offset?: number
}

/** HostInput 新增/编辑主机的基础信息，不含资产等专用接口字段 */
export interface HostInput {
  node_id: string
  name: string
  address: string
  port: number
  os: string
  domain_id: string | null
  tags: Record<string, string>
}

/** ScanHostItem 单台地址的扫描结果 */
export interface ScanHostItem {
  address: string
  ok: boolean
  ssh_host_key?: string
  error?: string
}

/** ScanHostsResponse 主机扫描响应，按地址逐条返回结果 */
export interface ScanHostsResponse {
  results: ScanHostItem[]
}

/** BatchCreateHostsInput 批量创建主机的请求参数，密文由节点公钥加密得到 */
export interface BatchCreateHostsInput {
  node_id: string
  port: number
  username: string
  auth_type: string
  ciphertext_b64: string
  hosts: { address: string; ssh_host_key: string }[]
}

/** BatchCreateHostsResponse 批量创建响应，分别返回成功主机与失败地址 */
export interface BatchCreateHostsResponse {
  created: Host[]
  errors: { address: string; error: string }[]
}

/** CollectHostInfo 从主机采集到的基础信息 */
export interface CollectHostInfo {
  hostname: string
  os: string
  cpu_cores?: number | null
  mem_mb?: number | null
  disk_gb?: number | null
}

/** BatchCollectHostInfoResult 单台主机批量采集结果 */
export interface BatchCollectHostInfoResult {
  host_id: string
  status: "updated" | "failed"
  error?: string
  fields?: string[]
}

/** BatchCollectHostInfoResponse 批量采集主机信息响应，汇总成功与失败数量 */
export interface BatchCollectHostInfoResponse {
  updated: number
  failed: number
  results: BatchCollectHostInfoResult[]
}

/** 新增主机 */
export function createHost(input: HostInput): Promise<Host> {
  return api.post<Host>("/api/hosts", input)
}

/** 更新主机基础信息 */
export function updateHost(id: string, input: HostInput): Promise<Host> {
  return api.put<Host>(`/api/hosts/${id}`, input)
}

/** 归档主机（软删除，可通过 restoreHost 恢复） */
export function archiveHost(id: string): Promise<void> {
  return api.del<void>(`/api/hosts/${id}`)
}

/** 列出主机；后端返回裸数组，兼容 {hosts: [...]} 包装 */
export async function listHosts(filters: HostFilters = {}): Promise<Host[]> {
  const params = new URLSearchParams()
  for (const key of ["q", "tag", "node_id", "domain_id", "idc", "owner", "env", "purpose", "os"] as const) {
    const value = filters[key]
    if (value) {
      params.set(key, value)
    }
  }
  if (filters.include_archived) {
    params.set("include_archived", "1")
  }
  if (filters.limit !== undefined) {
    params.set("limit", String(filters.limit))
  }
  if (filters.offset) {
    params.set("offset", String(filters.offset))
  }
  const query = params.toString()
  const data = await api.get<Host[] | { hosts: Host[] }>(`/api/hosts${query ? `?${query}` : ""}`)
  return Array.isArray(data) ? data : data.hosts
}

/** 查询单台主机 */
export function getHost(id: string): Promise<Host> {
  return api.get<Host>(`/api/hosts/${id}`)
}

/** 列出主机账户元信息 */
export function listHostAccounts(hostId: string): Promise<HostAccount[]> {
  return api.get<HostAccount[]>(`/api/hosts/${hostId}/accounts`)
}

/** 取主机所属节点的凭据加密公钥 PEM；无权限或节点无公钥时分别抛 403/404 */
export async function getNodePublicKey(hostId: string): Promise<string> {
  const data = await api.get<{ pem: string }>(`/api/hosts/${hostId}/node-public-key`)
  return data.pem
}

/** 用节点公钥加密密码后按别名写入账户，中心只收到密文 */
export async function addHostAccount(
  hostId: string,
  alias: string,
  username: string,
  authType: string,
  password: string,
): Promise<void> {
  const pem = await getNodePublicKey(hostId)
  const ciphertext_b64 = await encryptCredential(pem, password)
  await api.put<void>(`/api/hosts/${hostId}/accounts/${encodeURIComponent(alias)}`, {
    username,
    auth_type: authType,
    ciphertext_b64,
  })
}

/** 恢复已归档主机 */
export function restoreHost(id: string): Promise<void> {
  return api.post<void>(`/api/hosts/${id}/restore`)
}

/** 设置或清除（传空串）主机 SSH 密钥指纹 */
export function setHostKey(id: string, fingerprint: string): Promise<void> {
  return api.put<void>(`/api/hosts/${id}/host-key`, { fingerprint })
}

/** 按节点 ID 取凭据加密公钥 PEM；无权限或节点无公钥时分别抛 403/404 */
export async function getNodePublicKeyForNode(nodeId: string): Promise<string> {
  const data = await api.get<{ pem: string }>(`/api/nodes/${nodeId}/public-key`)
  return data.pem
}

/** 用指定节点的公钥加密密码，中心只收到密文 */
export async function encryptForNode(nodeId: string, password: string): Promise<string> {
  const pem = await getNodePublicKeyForNode(nodeId)
  return encryptCredential(pem, password)
}

/** 扫描节点可达网段内的主机，探测 SSH 指纹 */
export function scanHosts(input: {
  node_id: string
  range: string
  port: number
  username: string
  ciphertext_b64: string
}): Promise<ScanHostsResponse> {
  return api.post<ScanHostsResponse>("/api/hosts/scan", {
    node_id: input.node_id,
    range: input.range,
    port: input.port,
    username: input.username,
    ciphertext_b64: input.ciphertext_b64,
  })
}

/** 批量创建主机，节点使用同一份加密凭据逐个创建 */
export function batchCreateHosts(input: BatchCreateHostsInput): Promise<BatchCreateHostsResponse> {
  return api.post<BatchCreateHostsResponse>("/api/hosts/batch", input)
}

/** 采集主机硬件与系统信息，account 为账户别名 */
export function collectHostInfo(hostId: string, account: string): Promise<CollectHostInfo> {
  return api.post<CollectHostInfo>(
    `/api/hosts/${hostId}/collect-info?account=${encodeURIComponent(account)}`,
  )
}

/** 批量采集主机信息，account 为账户别名，空白时不传该键 */
export function batchCollectHostInfo(
  hostIds: string[],
  account?: string,
): Promise<BatchCollectHostInfoResponse> {
  const body: { host_ids: string[]; account?: string } = { host_ids: hostIds }
  const trimmed = account?.trim()
  if (trimmed) {
    body.account = trimmed
  }
  return api.post<BatchCollectHostInfoResponse>("/api/hosts/batch-collect-info", body)
}
