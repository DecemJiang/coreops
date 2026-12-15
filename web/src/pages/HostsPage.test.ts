// 文件名: HostsPage.test.ts
// 描述: 主机列表页测试，覆盖资产筛选参数、归档标注与恢复操作
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const pushMock = vi.fn()

vi.mock("vue-router", () => ({
  useRoute: () => ({ params: {}, query: {} }),
  useRouter: () => ({ push: pushMock }),
}))

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>()
  return {
    ...actual,
    api: {
      ...actual.api,
      get: vi.fn(),
      post: vi.fn(),
    },
  }
})

import { api } from "../api/client"

import HostsPage from "./HostsPage.vue"

// 测试用主机，带资产字段
const host = {
  id: "h-1",
  node_id: "node-1",
  name: "web-01",
  address: "10.0.0.1",
  port: 22,
  os: "linux",
  tags: {},
  ssh_host_key: "",
  idc: "A1",
  rack: "R1",
  purpose: "web",
  owner: "张三",
  env: "prod",
  asset_no: "AST-1",
  cpu_cores: 4,
  mem_mb: 8192,
  disk_gb: 100,
  created_at: "2026-12-11T00:00:00Z",
  updated_at: "2026-12-11T00:00:00Z",
}

// stubResizeObserver jsdom 缺失 ResizeObserver，Element Plus 表格依赖
function stubResizeObserver() {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
}

beforeEach(() => {
  stubResizeObserver()
  pushMock.mockReset()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("HostsPage", () => {
  it("sends idc/owner/env filters to GET /api/hosts", async () => {
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path.startsWith("/api/hosts")) return Promise.resolve([host])
      return Promise.resolve([])
    })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find(".filter-idc input").setValue("A1")
    await wrapper.find(".filter-owner input").setValue("张三")
    await wrapper.find(".filter-env input").setValue("prod")
    await wrapper.find("button.search-button").trigger("click")
    await flushPromises()

    const calls = vi.mocked(api.get).mock.calls.map((c) => String(c[0])).filter((p) => p.startsWith("/api/hosts?"))
    expect(calls.length).toBeGreaterThanOrEqual(2)
    const call = calls[calls.length - 1]
    const params = new URLSearchParams(call!.split("?")[1])
    expect(params.get("idc")).toBe("A1")
    expect(params.get("owner")).toBe("张三")
    expect(params.get("env")).toBe("prod")
    expect(params.get("limit")).toBe("20")
  })

  it("marks archived hosts and only offers restore", async () => {
    const archived = { ...host, archived_at: "2026-12-14T00:00:00Z" }
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path.startsWith("/api/hosts")) return Promise.resolve([archived])
      return Promise.resolve([])
    })
    vi.mocked(api.post).mockResolvedValue(undefined)
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(wrapper.text()).toContain("已归档")
    const restore = wrapper.find("button.restore-host")
    expect(restore.exists()).toBe(true)
    await wrapper.find(".el-table__row").trigger("click")
    expect(pushMock).not.toHaveBeenCalled()

    await restore.trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith("/api/hosts/h-1/restore")
  })
})
