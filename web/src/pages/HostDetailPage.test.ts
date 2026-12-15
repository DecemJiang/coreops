// 文件名: HostDetailPage.test.ts
// 描述: 主机详情页交互测试，覆盖资产表单差异提交、历史 old → new 展示与无 cmdb:manage 时编辑禁用
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("vue-router", () => ({
  useRoute: () => ({ params: { id: "h-1" }, query: {} }),
  useRouter: () => ({ push: vi.fn() }),
}))

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>()
  return {
    ...actual,
    api: {
      ...actual.api,
      get: vi.fn(),
      post: vi.fn(),
      put: vi.fn(),
    },
  }
})

import { ApiError, api } from "../api/client"

import HostDetailPage from "./HostDetailPage.vue"

// 测试用主机详情，覆盖固定资产字段、密钥指纹与归档字段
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

// 测试用资产响应，含一条 idc 变更历史
const assets = {
  host_id: "h-1",
  idc: "A1",
  rack: "R1",
  purpose: "web",
  owner: "张三",
  env: "prod",
  asset_no: "AST-1",
  cpu_cores: 4,
  mem_mb: 8192,
  disk_gb: 100,
  custom: { cost: 100 },
  history: [
    {
      actor_id: "u-1",
      changed_at: "2026-12-15T10:00:00Z",
      changes: { idc: { old: "A0", new: "A1" } },
    },
  ],
}

// fields 自定义字段定义，按定义动态渲染
const fields = [{ id: "f-1", key: "cost", label: "成本", kind: "number" }]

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

// mockApi 按路径分发详情页所需的 GET 请求
function mockApi(isAdmin: boolean, grants: unknown[] = []) {
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path === "/api/me") return Promise.resolve({ id: "u-1", username: "u", display_name: "U", is_platform_admin: isAdmin })
    if (path === "/api/grants") return Promise.resolve(grants)
    if (path === "/api/hosts/h-1") return Promise.resolve(host)
    if (path === "/api/hosts/h-1/accounts") return Promise.resolve([])
    if (path === "/api/hosts/h-1/assets") return Promise.resolve(assets)
    if (path === "/api/hosts/h-1/node-public-key") return Promise.reject(new ApiError(403))
    if (path === "/api/cmdb/fields") return Promise.resolve(fields)
    if (path === "/api/nodes" || path === "/api/domains") return Promise.resolve([])
    return Promise.reject(new Error(`unexpected ${path}`))
  })
}

beforeEach(() => {
  stubResizeObserver()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.put).mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("HostDetailPage", () => {
  it("submits only changed fixed and custom asset fields", async () => {
    mockApi(true)
    vi.mocked(api.put).mockResolvedValue(assets)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    await wrapper.find(".field-idc input").setValue("A2")
    await wrapper.find(".custom-cost input").setValue("200")
    await wrapper.find("button.save-assets").trigger("click")
    await flushPromises()

    expect(api.put).toHaveBeenCalledWith("/api/hosts/h-1/assets", {
      idc: "A2",
      custom: { cost: 200 },
    })
  })

  it("renders asset history as old → new", async () => {
    mockApi(true)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(wrapper.text()).toContain("A0 → A1")
  })

  it("disables asset editing without cmdb:manage", async () => {
    mockApi(false, [{ actions: ["cmdb:read"], effect: "allow" }])
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const edit = wrapper.find("button.asset-edit")
    expect(edit.exists()).toBe(true)
    expect(edit.attributes("disabled")).toBeDefined()
  })

  it("enables asset editing with cmdb:manage grant", async () => {
    mockApi(false, [{ actions: ["cmdb:manage"], effect: "allow" }])
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const edit = wrapper.find("button.asset-edit")
    expect(edit.attributes("disabled")).toBeUndefined()
  })
})
