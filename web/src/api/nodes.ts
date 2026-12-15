// 文件名: nodes.ts
// 描述: 节点与升级包接口封装，以及平台管理员创建节点升级任务
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"
import type { Task } from "./tasks"

/** NodeInfo 控制节点元信息，与后端 inventory.Node JSON 对应 */
export interface NodeInfo {
  id: string
  site_id: string
  name: string
  status: string
  version: string
  last_seen_at?: string | null
}

/** NodeCreated 新建节点响应；注册令牌仅返回一次 */
export interface NodeCreated {
  node_id: string
  registration_token: string
}

/** NodePackage 升级包元信息，与后端 nodepkg.Package JSON 对应 */
export interface NodePackage {
  id: string
  version: string
  arch: string
  sha256: string
  size_bytes: number
  uploaded_by: string
  created_at: string
}

/** 列出控制节点，传入 siteId 时只返回该站点下的节点 */
export function listNodes(siteId?: string): Promise<NodeInfo[]> {
  const path = siteId ? `/api/nodes?site_id=${siteId}` : "/api/nodes"
  return api.get<NodeInfo[]>(path)
}

/** 在站点下新建控制节点并签发一次性注册令牌 */
export function createNode(siteId: string, name: string): Promise<NodeCreated> {
  return api.post<NodeCreated>("/api/nodes", { site_id: siteId, name })
}

/** 列出节点升级包，仅平台管理员可调用 */
export function listNodePackages(): Promise<NodePackage[]> {
  return api.get<NodePackage[]>("/api/node-packages")
}

/** 创建节点升级任务，仅平台管理员可调用 */
export function createNodeUpgrade(packageId: string, nodeIds: string[]): Promise<Task> {
  return api.post<Task>("/api/tasks", {
    kind: "node_upgrade",
    package_id: packageId,
    node_ids: nodeIds,
  })
}
