// 文件名: client.ts
// 描述: 统一的 HTTP 请求封装，携带会话 Cookie 并在未登录时跳转登录页
// 作者: 江超欢
// 创建日期: 2026-12-11

// loginPath 登录接口自身返回 401 表示凭据错误，由登录页展示提示，不能触发全局跳转
const loginPath = "/api/login"

// request 发起请求并解析 JSON；401 视为会话失效，统一跳转登录页
async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const init: RequestInit = { method, credentials: "include" }
  if (body !== undefined) {
    init.headers = { "Content-Type": "application/json" }
    init.body = JSON.stringify(body)
  }

  const res = await fetch(path, init)
  if (res.status === 401) {
    if (path !== loginPath) {
      window.location.href = "/login"
    }
    throw new Error("Unauthorized")
  }
  if (!res.ok) {
    throw new Error(`请求失败: ${res.status}`)
  }
  // 204 无正文（如登出），直接返回空值
  if (res.status === 204) {
    return undefined as T
  }
  return (await res.json()) as T
}

// api 对外暴露的 GET/POST 封装
export const api = {
  get<T>(path: string): Promise<T> {
    return request<T>("GET", path)
  },
  post<T>(path: string, body?: unknown): Promise<T> {
    return request<T>("POST", path, body)
  },
}
