// 文件名: hosts.test.ts
// 描述: 主机 API 封装单元测试，覆盖列表解析与凭据加密写入
// 作者: 江超欢
// 创建日期: 2026-12-11
import { afterEach, describe, expect, it, vi } from "vitest"

// 加密算法本身由 credential.test.ts 覆盖，这里只校验接线：明文不进入请求体
vi.mock("../crypto/credential", () => ({
  encryptCredential: vi.fn(async () => "Q0lQSEVSVEVYVA=="),
}))

import { encryptCredential } from "../crypto/credential"

import {
  addHostAccount,
  archiveHost,
  batchCollectHostInfo,
  batchCreateHosts,
  collectHostInfo,
  createHost,
  encryptForNode,
  listHosts,
  scanHosts,
  updateHost,
} from "./hosts"

afterEach(() => {
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

// jsonResponse 构造带 JSON 正文的响应
function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}

// 测试用主机记录
const host = {
  id: "11111111-1111-1111-1111-111111111111",
  name: "web-01",
  address: "10.0.0.1",
  port: 22,
  os: "linux",
  domain_id: "22222222-2222-2222-2222-222222222222",
  tags: { env: "prod" },
  node_id: "33333333-3333-3333-3333-333333333333",
  created_at: "2026-12-11T00:00:00Z",
  updated_at: "2026-12-11T00:00:00Z",
}

describe("hosts api", () => {
  it("parses host list response", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ hosts: [host] }))
    vi.stubGlobal("fetch", fetchMock)

    const result = await listHosts({ q: "web", tag: "env=prod" })

    expect(result).toEqual([host])
    expect(result[0].port).toBe(22)
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/hosts?q=web&tag=env%3Dprod",
      expect.objectContaining({ credentials: "include" }),
    )
  })

  it("accepts a bare array from the server", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse([host])))

    await expect(listHosts()).resolves.toEqual([host])
  })

  it("creates, updates and archives host", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(host))
      .mockResolvedValueOnce(jsonResponse(host))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
    vi.stubGlobal("fetch", fetchMock)
    const input = {
      node_id: host.node_id,
      name: host.name,
      address: host.address,
      port: host.port,
      os: host.os,
      domain_id: host.domain_id,
      tags: host.tags,
    }

    await createHost(input)
    await updateHost(host.id, input)
    await archiveHost(host.id)

    expect(fetchMock.mock.calls[0][0]).toBe("/api/hosts")
    expect(fetchMock.mock.calls[0][1].method).toBe("POST")
    expect(fetchMock.mock.calls[1][0]).toBe(`/api/hosts/${host.id}`)
    expect(fetchMock.mock.calls[1][1].method).toBe("PUT")
    expect(fetchMock.mock.calls[2][0]).toBe(`/api/hosts/${host.id}`)
    expect(fetchMock.mock.calls[2][1].method).toBe("DELETE")
  })

  it("encrypts password before put", async () => {
    const pem = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ pem }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
    vi.stubGlobal("fetch", fetchMock)

    await addHostAccount(host.id, "root", "root", "password", "s3cret")

    // 先取节点公钥，再写密文
    expect(fetchMock.mock.calls[0][0]).toBe(`/api/hosts/${host.id}/node-public-key`)
    const [path, init] = fetchMock.mock.calls[1]
    expect(path).toBe(`/api/hosts/${host.id}/accounts/root`)
    expect(init.method).toBe("PUT")

    const body = JSON.parse(String(init.body))
    expect(body).toEqual({
      username: "root",
      auth_type: "password",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
    })
    expect(JSON.stringify(body)).not.toContain("s3cret")
    expect(encryptCredential).toHaveBeenCalledWith(pem, "s3cret")
  })

  it("encrypts for node after fetching its public key", async () => {
    const pem = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ pem }))
    vi.stubGlobal("fetch", fetchMock)

    const cipher = await encryptForNode("n-1", "s3cret")

    expect(cipher).toBe("Q0lQSEVSVEVYVA==")
    expect(fetchMock.mock.calls[0][0]).toBe("/api/nodes/n-1/public-key")
    expect(fetchMock.mock.calls[0][1].method).toBe("GET")
    expect(encryptCredential).toHaveBeenCalledWith(pem, "s3cret")
  })

  it("scans hosts with only scan fields in body", async () => {
    const response = {
      results: [{ address: "10.0.0.1", ok: true, ssh_host_key: "ssh-ed25519 AAAA" }],
    }
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(response))
    vi.stubGlobal("fetch", fetchMock)

    const result = await scanHosts({
      node_id: "n-1",
      range: "10.0.0.0/24",
      port: 22,
      username: "root",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
    })

    expect(result).toEqual(response)
    expect(fetchMock.mock.calls[0][0]).toBe("/api/hosts/scan")
    expect(fetchMock.mock.calls[0][1].method).toBe("POST")
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({
      node_id: "n-1",
      range: "10.0.0.0/24",
      port: 22,
      username: "root",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
    })
  })

  it("batch creates hosts with hosts and ciphertext untouched", async () => {
    const input = {
      node_id: "n-1",
      port: 22,
      username: "root",
      auth_type: "password",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
      hosts: [{ address: "10.0.0.1", ssh_host_key: "ssh-ed25519 AAAA" }],
    }
    const response = { created: [host], errors: [{ address: "10.0.0.2", error: "unreachable" }] }
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(response))
    vi.stubGlobal("fetch", fetchMock)

    const result = await batchCreateHosts(input)

    expect(result).toEqual(response)
    expect(fetchMock.mock.calls[0][0]).toBe("/api/hosts/batch")
    expect(fetchMock.mock.calls[0][1].method).toBe("POST")
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual(input)
  })

  it("collects host info without body and encodes account", async () => {
    const response = { hostname: "web-01", os: "linux", cpu_cores: 4, mem_mb: 8192, disk_gb: 100 }
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(response))
    vi.stubGlobal("fetch", fetchMock)

    const result = await collectHostInfo("h-1", "root ops")

    expect(result).toEqual(response)
    expect(fetchMock.mock.calls[0][0]).toBe("/api/hosts/h-1/collect-info?account=root%20ops")
    expect(fetchMock.mock.calls[0][1].method).toBe("POST")
    expect(fetchMock.mock.calls[0][1].body).toBeUndefined()
  })

  it("batch collects host info with trimmed account", async () => {
    const response = {
      updated: 1,
      failed: 1,
      results: [
        { host_id: "h-1", status: "updated", fields: ["os", "cpu_cores"] },
        { host_id: "h-2", status: "failed", error: "unreachable" },
      ],
    }
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(response))
    vi.stubGlobal("fetch", fetchMock)

    const result = await batchCollectHostInfo(["h-1", "h-2"], " root ")

    expect(result).toEqual(response)
    expect(fetchMock.mock.calls[0][0]).toBe("/api/hosts/batch-collect-info")
    expect(fetchMock.mock.calls[0][1].method).toBe("POST")
    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({
      host_ids: ["h-1", "h-2"],
      account: "root",
    })
  })

  it("batch collects host info without account key when omitted or blank", async () => {
    const response = { updated: 1, failed: 0, results: [{ host_id: "h-1", status: "updated" }] }
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(response))
      .mockResolvedValueOnce(jsonResponse(response))
    vi.stubGlobal("fetch", fetchMock)

    await batchCollectHostInfo(["h-1"])
    await batchCollectHostInfo(["h-1"], "   ")

    expect(JSON.parse(String(fetchMock.mock.calls[0][1].body))).toEqual({ host_ids: ["h-1"] })
    expect(JSON.parse(String(fetchMock.mock.calls[1][1].body))).toEqual({ host_ids: ["h-1"] })
  })
})
