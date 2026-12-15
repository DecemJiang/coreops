// 文件名: audit.test.ts
// 描述: 审计查询/导出/验链 API 封装单元测试
// 作者: 江超欢
// 创建日期: 2026-12-15
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("./client", () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    download: vi.fn(),
  },
}))

import { api } from "./client"

import { buildAuditQuery, exportAudit, listAuditLogs, verifyAuditChain } from "./audit"

beforeEach(() => {
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.download).mockReset()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe("audit api", () => {
  it("buildAuditQuery 按固定字段顺序拼接并编码特殊字符", () => {
    const query = buildAuditQuery({
      offset: 20,
      limit: 20,
      target_id: "t/1",
      target_type: "host",
      host_id: "h-1",
      actor: "alice 张&=",
      action: "terminal.command_blocked",
      to: "2026-12-02T00:00:00.000Z",
      from: "2026-12-01T00:00:00.000Z",
    })

    expect(query).toBe(
      "from=2026-12-01T00%3A00%3A00.000Z" +
        "&to=2026-12-02T00%3A00%3A00.000Z" +
        "&action=terminal.command_blocked" +
        "&actor=alice%20%E5%BC%A0%26%3D" +
        "&host_id=h-1" +
        "&target_type=host" +
        "&target_id=t%2F1" +
        "&limit=20" +
        "&offset=20",
    )
  })

  it("buildAuditQuery 省略空值并保留 offset 0", () => {
    expect(buildAuditQuery({})).toBe("")
    expect(
      buildAuditQuery({ action: "", actor: "  ", host_id: undefined, limit: 20, offset: 0 }),
    ).toBe("limit=20&offset=0")
  })

  it("listAuditLogs 调用 /api/audit/logs 并携带查询串", async () => {
    const page = { items: [], total: 0 }
    vi.mocked(api.get).mockResolvedValue(page)

    await expect(
      listAuditLogs({ action: "audit.export", actor: "alice", limit: 20, offset: 0 }),
    ).resolves.toEqual(page)
    expect(api.get).toHaveBeenCalledWith(
      "/api/audit/logs?action=audit.export&actor=alice&limit=20&offset=0",
    )
  })

  it("exportAudit 调用 /api/audit/export 并携带格式与过滤条件", async () => {
    const blob = new Blob(["csv"])
    vi.mocked(api.download).mockResolvedValue(blob)

    await expect(exportAudit("csv", { action: "audit.export", host_id: "h-1" })).resolves.toBe(blob)
    expect(api.download).toHaveBeenCalledWith(
      "/api/audit/export?format=csv&action=audit.export&host_id=h-1",
    )

    await exportAudit("jsonl", {})
    expect(api.download).toHaveBeenLastCalledWith("/api/audit/export?format=jsonl")
  })

  it("verifyAuditChain 调用 POST /api/audit/verify", async () => {
    vi.mocked(api.post).mockResolvedValue({ ok: true })

    await expect(verifyAuditChain()).resolves.toEqual({ ok: true })
    expect(api.post).toHaveBeenCalledWith("/api/audit/verify")
  })
})
