// 文件名: sftp.ts
// 描述: SFTP 文件浏览接口封装：列目录、下载地址与 multipart 上传
// 作者: 江超欢
// 创建日期: 2026-12-11
import { api } from "./client"

/** SFTPEntry 目录项，与后端 tunnel.SFTPEntry JSON 对应 */
export interface SFTPEntry {
  name: string
  size: number
  is_dir: boolean
  mod_time: string
}

// sftpURL 拼接 SFTP 接口地址，账户与绝对路径都做 URL 编码
function sftpURL(hostId: string, action: string, account: string, path: string): string {
  return `/api/hosts/${encodeURIComponent(hostId)}/sftp/${action}?account=${encodeURIComponent(account)}&path=${encodeURIComponent(path)}`
}

/** 列出目录内容；后端返回 {entries:[...]} */
export async function listDir(hostId: string, account: string, path: string): Promise<SFTPEntry[]> {
  const data = await api.get<{ entries: SFTPEntry[] }>(sftpURL(hostId, "list", account, path))
  return data.entries ?? []
}

/** 生成下载地址，交由浏览器 <a> 导航流式下载（会话 Cookie 自动携带） */
export function downloadURL(hostId: string, account: string, path: string): string {
  return sftpURL(hostId, "download", account, path)
}

/**
 * 上传文件到指定目录
 * path 传目标目录，文件名由 multipart filename 携带；返回服务端最终路径
 */
export async function uploadFile(hostId: string, account: string, dir: string, file: File): Promise<string> {
  const form = new FormData()
  form.append("file", file, file.name)
  const data = await api.postForm<{ path: string }>(sftpURL(hostId, "upload", account, dir), form)
  return data.path
}
