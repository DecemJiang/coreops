// 文件名: sessions.ts
// 描述: 会话录像接口封装：会话列表、表格模型映射、时长格式化与回放鉴权探测
// 作者: 江超欢
// 创建日期: 2026-12-11
import { ApiError, api } from "./client"

/** Session 终端会话元信息，与后端 sessionView JSON 对应 */
export interface Session {
  id: string
  user_id: string
  host_id: string
  node_id: string
  account_alias: string
  cols: number
  rows: number
  started_at: string
  ended_at: string | null
  status: string
  object_key: string | null
  size_bytes: number | null
  duration_ms: number | null
}

/** SessionRow 表格展示用的会话模型，已把字段转成可读文案 */
export interface SessionRow {
  id: string
  started_at: string
  user_id: string
  host_id: string
  account: string
  duration: string
  status: string
  hasRecording: boolean
}

/**
 * 把秒数格式化为 HH:MM:SS；空值显示 "-"
 * 时长超过 99 小时时小时位自然变宽，不截断
 */
export function formatDuration(totalSeconds: number | null): string {
  if (totalSeconds === null || Number.isNaN(totalSeconds)) {
    return "-"
  }
  const seconds = Math.max(0, Math.floor(totalSeconds))
  const hh = Math.floor(seconds / 3600)
  const mm = Math.floor((seconds % 3600) / 60)
  const ss = seconds % 60
  return [hh, mm, ss].map((n) => String(n).padStart(2, "0")).join(":")
}

/** 把后端会话记录映射成表格行 */
export function toSessionRow(session: Session): SessionRow {
  return {
    id: session.id,
    started_at: session.started_at,
    user_id: session.user_id,
    host_id: session.host_id,
    account: session.account_alias,
    duration: formatDuration(session.duration_ms === null ? null : session.duration_ms / 1000),
    status: session.status,
    hasRecording: session.object_key !== null,
  }
}

/** 列出会话；后端返回裸数组，保持原样交给映射函数 */
export async function listSessions(): Promise<Session[]> {
  return api.get<Session[]>("/api/sessions")
}

/** 录像回放地址，供 asciinema-player 直接加载 */
export function recordingURL(id: string): string {
  return `/api/sessions/${encodeURIComponent(id)}/recording`
}

/**
 * 用 HEAD 探测录像可读性，提前把 403/404 转成友好提示，避免播放器白屏
 * 只探状态不下载正文，播放器随后自行 GET
 */
export async function probeRecording(id: string): Promise<void> {
  const res = await fetch(recordingURL(id), { method: "HEAD", credentials: "include" })
  if (res.status === 401) {
    window.location.href = "/login"
    throw new Error("Unauthorized")
  }
  if (!res.ok) {
    throw new ApiError(res.status)
  }
}
