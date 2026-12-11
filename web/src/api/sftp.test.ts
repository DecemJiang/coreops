// 文件名: sftp.test.ts
// 描述: SFTP 接口封装单元测试，覆盖路径编码、multipart 上传与下载地址拼接
// 作者: 江超欢
// 创建日期: 2026-12-11
import { afterEach, describe, expect, it, vi } from "vitest"

import { downloadURL, listDir, uploadFile } from "./sftp"

afterEach(() => {
  vi.unstubAllGlobals()
})

// jsonResponse 构造带 JSON 正文的响应
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

describe("sftp api", () => {
  it("builds list url with encoded path", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ entries: [] }))
    vi.stubGlobal("fetch", fetchMock)

    await listDir("h-1", "root", "/var/log a")

    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/hosts/h-1/sftp/list?account=root&path=%2Fvar%2Flog%20a",
    )
  })

  it("encodes non-ascii account and path", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ entries: [] }))
    vi.stubGlobal("fetch", fetchMock)

    await listDir("h-1", "运维", "/数据 文件")

    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/hosts/h-1/sftp/list?account=%E8%BF%90%E7%BB%B4&path=%2F%E6%95%B0%E6%8D%AE%20%E6%96%87%E4%BB%B6",
    )
  })

  it("posts upload as multipart with directory in path", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ path: "/tmp dir/a.txt" }, 201))
    vi.stubGlobal("fetch", fetchMock)

    const file = new File(["hello"], "报告.txt", { type: "text/plain" })
    const dest = await uploadFile("h-1", "root", "/tmp dir", file)

    expect(dest).toBe("/tmp dir/a.txt")
    const [path, init] = fetchMock.mock.calls[0]
    expect(path).toBe("/api/hosts/h-1/sftp/upload?account=root&path=%2Ftmp%20dir")
    expect(init.method).toBe("POST")
    expect(init.body).toBeInstanceOf(FormData)
    // Content-Type 不手动设置，交给浏览器补 multipart/form-data; boundary
    expect(init.headers ?? {}).not.toHaveProperty("Content-Type")
    const body = init.body as FormData
    const sent = body.get("file") as File
    expect(sent.name).toBe("报告.txt")
    expect(sent.size).toBe(5)
  })

  it("builds download url with encoded path", () => {
    expect(downloadURL("h-1", "root", "/var/a b.txt")).toBe(
      "/api/hosts/h-1/sftp/download?account=root&path=%2Fvar%2Fa%20b.txt",
    )
  })
})
