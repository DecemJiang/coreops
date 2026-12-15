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

/** 列出全部控制节点 */
export function listNodes(): Promise<NodeInfo[]> {
  return api.get<NodeInfo[]>("/api/nodes")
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
