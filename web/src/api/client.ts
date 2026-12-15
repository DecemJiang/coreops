// 文件名: client.ts
// 描述: 统一的 HTTP 请求封装，携带会话 Cookie 并在未登录时跳转登录页
// 作者: 江超欢
// 创建日期: 2026-12-11

// loginPath 登录接口自身返回 401 表示凭据错误，由登录页展示提示，不能触发全局跳转
const loginPath = "/api/login"

/**
 * ApiError 携带 HTTP 状态码与后端错误信息的请求错误
 * 页面据此区分 403/404（无权限或资源不存在）与其它失败，并可展示后端返回的原因
 */
export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly detail = "",
  ) {
    super(detail ? `请求失败: ${status} ${detail}` : `请求失败: ${status}`)
    this.name = "ApiError"
  }
}

// readErrorDetail 读取失败响应正文：支持 JSON message/error 与后端纯文本
async function readErrorDetail(res: Response): Promise<string> {
  const text = (await res.text()).trim()
  if (!text) return ""
  try {
    const data = JSON.parse(text) as { message?: unknown; error?: unknown }
    if (typeof data.message === "string" && data.message.trim()) return data.message.trim()
    if (typeof data.error === "string" && data.error.trim()) return data.error.trim()
  } catch {
    // 非 JSON 正文（如 http.Error 返回的纯文本）直接使用原文
  }
  return text
}

// send 发起请求并统一处理 401；返回原始响应供各方法按需解析
async function send(method: string, path: string, body?: unknown): Promise<Response> {
  const init: RequestInit = { method, credentials: "include" }
  if (body !== undefined) {
    // FormData 不设 Content-Type，由浏览器补 multipart/form-data 与 boundary
    if (body instanceof FormData) {
      init.body = body
    } else {
      init.headers = { "Content-Type": "application/json" }
      init.body = JSON.stringify(body)
    }
  }

  const res = await fetch(path, init)
  if (res.status === 401) {
    if (path !== loginPath) {
      window.location.href = "/login"
    }
    throw new Error("Unauthorized")
  }
  return res
}

// request 发起请求并解析 JSON；401 视为会话失效，统一跳转登录页
async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await send(method, path, body)
  if (!res.ok) {
    throw new ApiError(res.status, await readErrorDetail(res))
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
  postForm<T>(path: string, form: FormData): Promise<T> {
    return request<T>("POST", path, form)
  },
  put<T>(path: string, body?: unknown): Promise<T> {
    return request<T>("PUT", path, body)
  },
  del<T>(path: string): Promise<T> {
    return request<T>("DELETE", path)
  },
  // head 探测资源可读性，只返回状态码，不解析正文
  async head(path: string): Promise<number> {
    const res = await send("HEAD", path)
    if (!res.ok) {
      throw new ApiError(res.status)
    }
    return res.status
  },
  // download 以 GET 拉取二进制附件正文，失败同样抛出带状态码的 ApiError
  async download(path: string): Promise<Blob> {
    const res = await send("GET", path)
    if (!res.ok) {
      throw new ApiError(res.status, await readErrorDetail(res))
    }
    return res.blob()
  },
}
