// 文件名: admin.ts
// 描述: 系统管理接口封装：用户、用户组、角色与授权管理
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** UserInfo 用户管理视图，与后端 admin.User JSON 对应 */
export interface UserInfo {
  id: string
  username: string
  display_name: string
  source: string
  is_platform_admin: boolean
  is_active: boolean
  created_at: string
}

/** GroupMember 用户组成员摘要 */
export interface GroupMember {
  id: string
  username: string
  display_name: string
}

/** GroupInfo 用户组管理视图，与后端 admin.Group JSON 对应 */
export interface GroupInfo {
  id: string
  name: string
  description: string
  members: GroupMember[]
}

/** RoleInfo 角色管理视图，与后端 admin.Role JSON 对应 */
export interface RoleInfo {
  id: string
  name: string
  description: string
  actions: string[]
  created_at: string
  updated_at: string
}

/** AdminGrant 管理接口返回的原始授权记录 */
export interface AdminGrant {
  id: string
  subject_type: string
  subject_id: string
  subject_name: string
  actions: string[]
  role_id: string | null
  role_name: string
  scope_type: string
  scope_ids: string[]
  scope_tags: Record<string, string>
  account_alias: string
  effect: string
  created_at: string
}

/** GrantInput 创建授权请求体 */
export interface GrantInput {
  subject_type: string
  subject_id: string
  actions: string[]
  role_id: string | null
  scope_type: string
  scope_ids: string[]
  scope_tags: Record<string, string>
  account_alias: string
  effect: string
}

/** 列出全部用户 */
export function listUsers(): Promise<UserInfo[]> {
  return api.get<UserInfo[]>("/api/users")
}

/** 创建本地用户 */
export function createUser(input: {
  username: string
  display_name: string
  password: string
  is_platform_admin?: boolean
}): Promise<UserInfo> {
  return api.post<UserInfo>("/api/users", input)
}

/** 更新用户显示名、平台管理员与启用状态 */
export function updateUser(
  id: string,
  input: { display_name: string; is_platform_admin: boolean; is_active: boolean },
): Promise<UserInfo> {
  return api.put<UserInfo>(`/api/users/${id}`, input)
}

/** 重置本地用户密码并踢出会话，请求体密码不落日志 */
export function resetUserPassword(id: string, password: string): Promise<void> {
  return api.put<void>(`/api/users/${id}/password`, { password })
}

/** 列出全部用户组及成员 */
export function listGroups(): Promise<GroupInfo[]> {
  return api.get<GroupInfo[]>("/api/groups")
}

/** 创建用户组 */
export function createGroup(input: {
  name: string
  description: string
  member_ids: string[]
}): Promise<GroupInfo> {
  return api.post<GroupInfo>("/api/groups", input)
}

/** 更新用户组并整体替换成员 */
export function updateGroup(
  id: string,
  input: { name: string; description: string; member_ids: string[] },
): Promise<GroupInfo> {
  return api.put<GroupInfo>(`/api/groups/${id}`, input)
}

/** 删除用户组及其组授权 */
export function deleteGroup(id: string): Promise<void> {
  return api.del<void>(`/api/groups/${id}`)
}

/** 列出全部角色 */
export function listRoles(): Promise<RoleInfo[]> {
  return api.get<RoleInfo[]>("/api/roles")
}

/** 创建角色 */
export function createRole(input: {
  name: string
  description: string
  actions: string[]
}): Promise<RoleInfo> {
  return api.post<RoleInfo>("/api/roles", input)
}

/** 更新角色 */
export function updateRole(
  id: string,
  input: { name: string; description: string; actions: string[] },
): Promise<RoleInfo> {
  return api.put<RoleInfo>(`/api/roles/${id}`, input)
}

/** 删除未被授权引用的角色 */
export function deleteRole(id: string): Promise<void> {
  return api.del<void>(`/api/roles/${id}`)
}

/** 列出全部原始授权，支持按主体类型与主体 ID 过滤 */
export function listAllGrants(filter?: {
  subject_type?: string
  subject_id?: string
}): Promise<AdminGrant[]> {
  const params = new URLSearchParams()
  if (filter?.subject_type) params.set("subject_type", filter.subject_type)
  if (filter?.subject_id) params.set("subject_id", filter.subject_id)
  const query = params.toString()
  return api.get<AdminGrant[]>(query ? `/api/grants/all?${query}` : "/api/grants/all")
}

/** 创建授权（平台管理员可创建用户组授权与引用角色） */
export function createGrant(input: GrantInput): Promise<void> {
  return api.post<void>("/api/grants", input)
}

/** 撤销授权 */
export function deleteGrant(id: string): Promise<void> {
  return api.del<void>(`/api/grants/${id}`)
}
