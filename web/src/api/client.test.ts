// 文件名: client.test.ts
// 描述: API 客户端单元测试，校验 401 跳转与凭据携带
// 作者: 江超欢
// 创建日期: 2026-12-11
import { afterEach, describe, expect, it, vi } from "vitest"

import { ApiError, api } from "./client"

// stubLocation 用可断言对象替换 window.location，避免 jsdom 触发真实导航
function stubLocation() {
  const location = { href: "", assign: vi.fn() }
  vi.stubGlobal("location", location)
  return location
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("api client", () => {
  it("401 时抛出 Unauthorized 并跳转 /login", async () => {
    const location = stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 401 })))

    await expect(api.get("/api/me")).rejects.toThrow("Unauthorized")
    expect(location.href).toBe("/login")
  })

  it("登录接口 401 不跳转，交由登录页展示错误", async () => {
    const location = stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 401 })))

    await expect(api.post("/api/login", { username: "admin", password: "bad" })).rejects.toThrow("Unauthorized")
    expect(location.href).toBe("")
  })

  it("请求携带 credentials include", async () => {
    stubLocation()
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ username: "admin" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    )
    vi.stubGlobal("fetch", fetchMock)

    await expect(api.get<{ username: string }>("/api/me")).resolves.toEqual({ username: "admin" })
    expect(fetchMock).toHaveBeenCalledWith("/api/me", expect.objectContaining({ credentials: "include" }))
  })

  it("非 2xx 抛出带状态码的 ApiError", async () => {
    stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 403 })))

    const err = await api.get("/api/hosts").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(403)
    expect((err as ApiError).detail).toBe("")
  })

  it("保留后端纯文本错误正文", async () => {
    stubLocation()
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response("角色仍被授权引用", { status: 409 })),
    )

    const err = await api.del("/api/roles/r-1").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(409)
    expect((err as ApiError).detail).toBe("角色仍被授权引用")
  })

  it("解析 JSON 错误正文中的 message", async () => {
    stubLocation()
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ message: "用户名已存在" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    )

    const err = await api.post("/api/users", {}).catch((e: unknown) => e)
    expect((err as ApiError).detail).toBe("用户名已存在")
  })

  it("DELETE 携带 credentials include 且 204 返回 undefined", async () => {
    stubLocation()
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal("fetch", fetchMock)

    await expect(api.del<void>("/api/monitor/sources/s-1")).resolves.toBeUndefined()
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/monitor/sources/s-1",
      expect.objectContaining({ method: "DELETE", credentials: "include" }),
    )
  })

  it("HEAD 携带 credentials include 并返回状态码", async () => {
    stubLocation()
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal("fetch", fetchMock)

    await expect(api.head("/api/sessions/abc/recording")).resolves.toBe(204)
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/sessions/abc/recording",
      expect.objectContaining({ method: "HEAD", credentials: "include" }),
    )
  })

  it("HEAD 401 时跳转 /login", async () => {
    const location = stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 401 })))

    await expect(api.head("/api/sessions/abc/recording")).rejects.toThrow("Unauthorized")
    expect(location.href).toBe("/login")
  })

  it("HEAD 非 2xx 抛出带状态码的 ApiError", async () => {
    stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 404 })))

    const err = await api.head("/api/sessions/abc/recording").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(404)
  })

  it("download 成功返回 Blob 且携带 credentials include", async () => {
    stubLocation()
    const fetchMock = vi.fn().mockResolvedValue(new Response(new Blob(["x"]), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)

    const blob = await api.download("/api/audit/export?format=jsonl")
    expect(blob).toBeInstanceOf(Blob)
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/audit/export?format=jsonl",
      expect.objectContaining({ method: "GET", credentials: "include" }),
    )
  })

  it("download 非 2xx 抛出带状态码的 ApiError", async () => {
    stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 403 })))

    const err = await api.download("/api/audit/export?format=csv").catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(403)
  })

  it("download 401 时跳转 /login", async () => {
    const location = stubLocation()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 401 })))

    await expect(api.download("/api/audit/export?format=csv")).rejects.toThrow("Unauthorized")
    expect(location.href).toBe("/login")
  })
})
