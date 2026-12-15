// 文件名: SitesPage.test.ts
// 描述: 站点管理页交互测试，覆盖站点/节点展示、新建站点、新建节点令牌一次性展示与权限按钮
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>()
  return {
    ...actual,
    api: {
      ...actual.api,
      get: vi.fn(),
      post: vi.fn(),
      put: vi.fn(),
      del: vi.fn(),
    },
  }
})

import { api, ApiError } from "../api/client"

import SitesPage from "./SitesPage.vue"

// 两个站点，用于列表与节点选择
const sites = [
  { id: "s-1", name: "机房 A", description: "华东机房" },
  { id: "s-2", name: "机房 B", description: "华南机房" },
]

// 站点 s-1 下的两个节点：一个在线，一个从未上报心跳
const nodes = [
  {
    id: "n-1",
    site_id: "s-1",
    name: "node-a",
    status: "online",
    version: "v1.2.3",
    last_seen_at: "2026-12-15T09:00:00Z",
  },
  {
    id: "n-2",
    site_id: "s-1",
    name: "node-b",
    status: "pending",
    version: "",
    last_seen_at: null,
  },
]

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

// mountPage 统一挂载站点管理页
function mountPage() {
  return mount(SitesPage, { global: { plugins: [ElementPlus] } })
}

// mockGet 按路径分发站点、节点与权限探测请求
function mockGet(options: {
  siteList?: unknown[]
  admin?: boolean
  grants?: unknown
  grantError?: boolean
  nodeList?: unknown[]
} = {}) {
  const { siteList = sites, admin = true, grants = [], grantError = false, nodeList = nodes } = options
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path === "/api/sites") return Promise.resolve(siteList)
    if (path === "/api/me") return Promise.resolve({ is_platform_admin: admin })
    if (path === "/api/grants") {
      if (grantError) return Promise.reject(new Error("grants unavailable"))
      return Promise.resolve(grants)
    }
    if (path.startsWith("/api/nodes?site_id=")) return Promise.resolve(nodeList)
    return Promise.resolve([])
  })
}

beforeEach(() => {
  stubResizeObserver()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.put).mockReset()
  vi.mocked(api.del).mockReset()
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("SitesPage", () => {
  it("renders sites and loads nodes for selected site", async () => {
    mockGet()
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain("机房 A")
    expect(wrapper.text()).toContain("华东机房")
    expect(wrapper.text()).toContain("机房 B")

    await wrapper.find(".view-nodes").trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/nodes?site_id=s-1")
    expect(wrapper.text()).toContain("node-a")
    expect(wrapper.text()).toContain("online")
    expect(wrapper.text()).toContain("v1.2.3")
    expect(wrapper.text()).toContain("node-b")
  })

  it("creates site with trimmed name and reloads list", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({ id: "s-new", name: "新站点", description: "描述" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-site").trigger("click")
    await flushPromises()
    await wrapper.find(".site-name input").setValue("  新站点  ")
    await wrapper.find(".site-desc input").setValue("描述")
    await wrapper.find(".submit-site").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/sites", { name: "新站点", description: "描述" })
    const siteCalls = vi.mocked(api.get).mock.calls.filter(([path]) => path === "/api/sites")
    expect(siteCalls.length).toBeGreaterThanOrEqual(2)
  })

  it("creates node, shows token once and clears it on close", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({ node_id: "n-new", registration_token: "secret-token-123" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".view-nodes").trigger("click")
    await flushPromises()
    await wrapper.find(".add-node").trigger("click")
    await flushPromises()
    await wrapper.find(".node-name input").setValue("新节点")
    await wrapper.find(".submit-node").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/nodes", { site_id: "s-1", name: "新节点" })
    expect(wrapper.text()).toContain("secret-token-123")
    expect(wrapper.text()).toContain("n-new")

    const callsBeforeClose = vi.mocked(api.get).mock.calls.length
    await wrapper.find(".close-token").trigger("click")
    await flushPromises()
    expect(wrapper.html()).not.toContain("secret-token-123")
    expect(wrapper.find(".token-value").exists()).toBe(false)
    expect(vi.mocked(api.get).mock.calls.slice(callsBeforeClose).some(([path]) => path === "/api/nodes?site_id=s-1")).toBe(true)
  })

  it("refreshes the node site even when no site was selected first", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({ node_id: "n-new", registration_token: "secret-token-456" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-node").trigger("click")
    await flushPromises()
    await wrapper.find(".node-name input").setValue("新节点")
    await wrapper.find(".submit-node").trigger("click")
    await flushPromises()

    const callsBeforeClose = vi.mocked(api.get).mock.calls.length
    await wrapper.find(".close-token").trigger("click")
    await flushPromises()
    expect(
      vi.mocked(api.get).mock.calls.slice(callsBeforeClose).some(([path]) => path === "/api/nodes?site_id=s-1"),
    ).toBe(true)
    expect(wrapper.text()).toContain("node-a")
  })

  it("hides write actions for non-admin without inventory:manage", async () => {
    mockGet({ admin: false, grants: [{ actions: ["cmdb:read"], effect: "allow" }] })
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.find(".add-site").exists()).toBe(false)
    expect(wrapper.find(".add-node").exists()).toBe(false)
    expect(wrapper.find(".view-nodes").exists()).toBe(true)
    expect(wrapper.text()).toContain("机房 A")
  })

  it("hides write actions when permission lookup fails", async () => {
    mockGet({ admin: false, grantError: true })
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.find(".add-site").exists()).toBe(false)
    expect(wrapper.find(".add-node").exists()).toBe(false)
    expect(wrapper.text()).toContain("机房 A")
  })

  it("shows error and no token when creating node fails with conflict", async () => {
    mockGet()
    vi.mocked(api.post).mockRejectedValue(new ApiError(409))
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-node").trigger("click")
    await flushPromises()
    await wrapper.find(".node-name input").setValue("node-a")
    await wrapper.find(".submit-node").trigger("click")
    await flushPromises()

    expect(wrapper.text()).toContain("创建节点失败")
    expect(wrapper.find(".token-value").exists()).toBe(false)
  })
})
