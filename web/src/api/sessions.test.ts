// 文件名: sessions.test.ts
// 描述: 会话录像接口封装单元测试，覆盖会话列表映射、时长格式化与回放鉴权探测
// 作者: 江超欢
// 创建日期: 2026-12-11
import { afterEach, describe, expect, it, vi } from "vitest"

import { formatDuration, listSessions, probeRecording, recordingURL, toSessionRow } from "./sessions"

afterEach(() => {
  vi.unstubAllGlobals()
})

// jsonResponse 构造带 JSON 正文的响应
function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}

// 测试用会话记录，与后端 sessionView JSON 对应
const session = {
  id: "11111111-1111-1111-1111-111111111111",
  user_id: "22222222-2222-2222-2222-222222222222",
  host_id: "33333333-3333-3333-3333-333333333333",
  node_id: "44444444-4444-4444-4444-444444444444",
  account_alias: "root",
  cols: 120,
  rows: 40,
  started_at: "2026-12-11T08:00:00Z",
  ended_at: "2026-12-11T08:03:12Z",
  status: "closed",
  object_key: "recordings/2026/12/11111111.cast",
  size_bytes: 2048,
  duration_ms: 192000,
}

describe("sessions api", () => {
  it("maps session rows to table model", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse([session])))

    const [row] = (await listSessions()).map(toSessionRow)

    expect(row.duration).toBe("00:03:12")
    expect(row.started_at).toBe("2026-12-11T08:00:00Z")
    expect(row.user_id).toBe(session.user_id)
    expect(row.host_id).toBe(session.host_id)
    expect(row.account).toBe("root")
    expect(row.status).toBe("closed")
    expect(row.hasRecording).toBe(true)
  })

  it("marks sessions without a recording", () => {
    const row = toSessionRow({ ...session, object_key: null, duration_ms: null })

    expect(row.hasRecording).toBe(false)
    expect(row.duration).toBe("-")
  })

  it("formats durations as HH:MM:SS", () => {
    expect(formatDuration(192)).toBe("00:03:12")
    expect(formatDuration(0)).toBe("00:00:00")
    expect(formatDuration(3661)).toBe("01:01:01")
    expect(formatDuration(null)).toBe("-")
  })

  it("builds the recording url", () => {
    expect(recordingURL("abc")).toBe("/api/sessions/abc/recording")
  })

  it("reports forbidden access as ApiError 403", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("forbidden", { status: 403 })))

    await expect(probeRecording("abc")).rejects.toMatchObject({ name: "ApiError", status: 403 })
  })

  it("reports a missing recording as ApiError 404", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("not found", { status: 404 })))

    await expect(probeRecording("abc")).rejects.toMatchObject({ name: "ApiError", status: 404 })
  })

  it("resolves when the recording is readable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 200 })))

    await expect(probeRecording("abc")).resolves.toBeUndefined()
  })
})
