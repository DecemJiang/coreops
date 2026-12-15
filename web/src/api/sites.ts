// 文件名: sites.ts
// 描述: 站点接口封装与当前用户 inventory:manage 权限探测
// 作者: 江超欢
// 创建日期: 2026-12-15
import { api } from "./client"

/** Site 站点元信息，与后端 inventory.Site JSON 对应 */
export interface Site {
  id: string
  name: string
  description: string
}

/** 列出全部站点 */
export function listSites(): Promise<Site[]> {
  return api.get<Site[]>("/api/sites")
}

/** 创建站点 */
export function createSite(input: { name: string; description: string }): Promise<Site> {
  return api.post<Site>("/api/sites", input)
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
 * 判断当前用户是否持有 inventory:manage 动作授权
 * 平台管理员放行；其余用户读取本人授权，存在 allow 的 inventory:manage 即显示操作按钮
 * 资源范围与 deny 优先级仍由后端 rbac.Decide 最终判定；探测失败按无权限处理
 */
export async function canManageInventory(): Promise<boolean> {
  try {
    const me = await api.get<MeResponse>("/api/me")
    if (me.is_platform_admin) {
      return true
    }
    const grants = await api.get<GrantView[]>("/api/grants")
    return grants.some((g) => g.effect === "allow" && g.actions.includes("inventory:manage"))
  } catch {
    return false
  }
}
