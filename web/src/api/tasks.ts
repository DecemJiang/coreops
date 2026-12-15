// 文件名: tasks.ts
// 描述: 批量任务接口类型定义与封装（列表、创建、详情、输出、重试、回滚）
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** 任务执行策略，与后端 task.Strategy JSON 对应 */
export interface TaskStrategy {
  batch_size: number
  concurrency: number
  on_failure: "continue" | "stop"
  timeout_seconds: number
}

/** 文件分发项，与后端 tunnel.FileSpec JSON 对应 */
export interface TaskFileSpec {
  path: string
  data_b64: string
  sha256: string
}

/** 任务目标选择，host_ids/domain_id/tag/node_id 四选一 */
export interface TaskTarget {
  host_ids: string[]
  domain_id: string
  tag: string
  node_id: string
}

/** 创建任务请求体 */
export interface TaskCreateRequest {
  kind: "command" | "deploy"
  target: TaskTarget
  command: string
  script_b64: string
  files: TaskFileSpec[]
  backup: boolean
  account_alias: string
  strategy: TaskStrategy
}

/** 逐台目标结果，与后端 targetView JSON 对应（不含输出内容） */
export interface TaskTargetResult {
  task_id: string
  target_id: string
  node_id: string
  target_type: string
  account_alias: string
  status: string
  exit_code?: number
  output_truncated: boolean
  duration_ms: number
  error_message: string
  started_at?: string
  finished_at?: string
}

/** 任务视图，与后端 taskView JSON 对应 */
export interface Task {
  id: string
  kind: string
  status: string
  created_by: string
  parent_task_id?: string
  strategy: TaskStrategy
  created_at: string
  started_at?: string
  finished_at?: string
  targets?: TaskTargetResult[]
}

/** 任务详情，targets 为逐台结果明细 */
export interface TaskDetail extends Task {
  targets: TaskTargetResult[]
}

/** 单台目标输出，与后端 outputView JSON 对应 */
export interface TaskOutput {
  stdout: string
  stderr: string
  truncated: boolean
}

/** 分页列出当前用户可见的任务；后端返回裸数组 */
export async function listTasks(limit = 50, offset = 0): Promise<Task[]> {
  return api.get<Task[]>(`/api/tasks?limit=${limit}&offset=${offset}`)
}

/** 创建批量任务，返回 201 任务视图 */
export function createTask(req: TaskCreateRequest): Promise<Task> {
  return api.post<Task>("/api/tasks", req)
}

/** 查询任务详情与逐台目标（不含输出） */
export function getTask(id: string): Promise<TaskDetail> {
  return api.get<TaskDetail>(`/api/tasks/${encodeURIComponent(id)}`)
}

/** 按需查询单台目标输出 */
export function getTaskOutput(taskId: string, hostId: string): Promise<TaskOutput> {
  return api.get<TaskOutput>(
    `/api/tasks/${encodeURIComponent(taskId)}/targets/${encodeURIComponent(hostId)}/output`,
  )
}

/** 重试失败目标，返回 201 新任务视图 */
export function retryTask(id: string): Promise<Task> {
  return api.post<Task>(`/api/tasks/${encodeURIComponent(id)}/retry`)
}

/** 回滚文件分发任务，返回 201 新任务视图 */
export function rollbackTask(id: string): Promise<Task> {
  return api.post<Task>(`/api/tasks/${encodeURIComponent(id)}/rollback`)
}
