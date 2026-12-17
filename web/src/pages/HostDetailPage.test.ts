// 文件名: HostDetailPage.test.ts
// 描述: 主机详情页交互测试，覆盖资产表单差异提交、历史 old → new 展示与无 cmdb:manage 时编辑禁用
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus, { ElMessage } from "element-plus"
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

// 测试用监控响应：单个 ok 源，含 4 个指标（1 个空值）与 1 条带外链告警
const monitorWithSource = {
  sources: [
    {
      source_id: "s-1",
      source_name: "主力 Zabbix",
      zabbix_hostid: "10001",
      zabbix_host_name: "web-01",
      status: "ok",
      last_success_at: "2026-12-15T10:00:00Z",
      metrics: [
        { key: "cpu", label: "CPU", value: "42", units: "%", clock: "2026-12-15T10:00:00Z" },
        { key: "memory", label: "内存", value: "8", units: "GB", clock: "2026-12-15T10:00:00Z" },
        { key: "disk", label: "磁盘", value: "60", units: "%", clock: "2026-12-15T10:00:00Z" },
        { key: "uptime", label: "运行时间", value: "", units: "", clock: undefined },
      ],
      problems: [
        {
          eventid: "e-1",
          triggerid: "t-1",
          name: "CPU 使用率过高",
          severity: 4,
          status: "problem",
          started_at: "2026-12-15T09:00:00Z",
          resolved_at: null,
          acknowledged: false,
          link: "http://zabbix.example/tr_events.php?eventid=e-1",
        },
      ],
    },
  ],
}

// 测试用降级监控响应：源 degraded 但仍携带旧快照指标与告警
const monitorDegraded = {
  sources: [
    {
      source_id: "s-1",
      source_name: "主力 Zabbix",
      zabbix_hostid: "10001",
      zabbix_host_name: "web-01",
      status: "degraded",
      last_success_at: "2026-12-15T09:00:00Z",
      metrics: [{ key: "cpu", label: "CPU", value: "77", units: "%", clock: "2026-12-15T09:00:00Z" }],
      problems: [
        {
          eventid: "e-2",
          triggerid: "t-2",
          name: "磁盘空间不足",
          severity: 3,
          status: "problem",
          started_at: "2026-12-15T08:00:00Z",
          resolved_at: null,
          acknowledged: false,
          link: "",
        },
      ],
    },
  ],
}

// mockApi 按路径分发详情页所需的 GET 请求；monitor 参数可传入监控响应或需要 reject 的错误，accounts 参数可传入账户列表
function mockApi(isAdmin: boolean, grants: unknown[] = [], monitor: unknown = { sources: [] }, accounts: unknown[] = []) {
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path === "/api/me") return Promise.resolve({ id: "u-1", username: "u", display_name: "U", is_platform_admin: isAdmin })
    if (path === "/api/grants") return Promise.resolve(grants)
    if (path === "/api/hosts/h-1") return Promise.resolve(host)
    if (path === "/api/hosts/h-1/accounts") return Promise.resolve(accounts)
    if (path === "/api/hosts/h-1/assets") return Promise.resolve(assets)
    if (path === "/api/hosts/h-1/node-public-key") return Promise.reject(new ApiError(403))
    if (path === "/api/hosts/h-1/monitor") {
      return monitor instanceof Error ? Promise.reject(monitor) : Promise.resolve(monitor)
    }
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
  vi.restoreAllMocks()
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

  it("shows monitor metrics and problems", async () => {
    mockApi(true, [], monitorWithSource)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain("主力 Zabbix")
    expect(text).toContain("42")
    expect(text).toContain("运行时间")
    expect(text).toContain("—")
    expect(text).toContain("CPU 使用率过高")
    const link = wrapper.find('a[href="http://zabbix.example/tr_events.php?eventid=e-1"]')
    expect(link.exists()).toBe(true)
    expect(link.attributes("target")).toBe("_blank")
    expect(link.attributes("rel")).toBe("noopener")
  })

  it("renders multiple zabbix hosts under the same source", async () => {
    const duplicated = {
      sources: [
        monitorWithSource.sources[0],
        {
          ...monitorWithSource.sources[0],
          zabbix_hostid: "10002",
          zabbix_host_name: "web-01-second",
          metrics: [{ key: "cpu", label: "CPU", value: "7", units: "%", clock: "2026-12-15T10:00:00Z" }],
          problems: [],
        },
      ],
    }
    mockApi(true, [], duplicated)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const sections = wrapper.findAll(".monitor-source")
    expect(sections).toHaveLength(2)
    expect(wrapper.text()).toContain("42")
    expect(wrapper.text()).toContain("7")
  })

  it("shows degraded monitor without breaking host page", async () => {
    mockApi(true, [], monitorDegraded)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain("监控暂不可用")
    expect(text).toContain("部分监控源暂不可用，展示最近一次成功数据")
    expect(text).toContain("77")
    expect(text).toContain("磁盘空间不足")
    expect(text).toContain("web-01")
  })

  it("monitor 403 shows permission message and other sections still load", async () => {
    mockApi(true, [], new ApiError(403))
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain("无权限查看监控")
    expect(text).toContain("web-01")
    expect(text).toContain("A0 → A1")
  })

  it("monitor generic error shows failure message without breaking host page", async () => {
    mockApi(true, [], new Error("boom"))
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(wrapper.text()).toContain("加载监控信息失败")
    expect(wrapper.text()).toContain("web-01")
  })

  it("no mapped source shows empty text", async () => {
    mockApi(true, [], { sources: [] })
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(wrapper.text()).toContain("暂无映射的监控源")
  })

  // 测试用账户：单账户 root
  const singleAccount = [{ host_id: "h-1", alias: "root", username: "root", auth_type: "password", updated_at: "" }]
  // 测试用账户：双账户 root 与 ops
  const twoAccounts = [
    singleAccount[0],
    { host_id: "h-1", alias: "ops", username: "ops", auth_type: "password", updated_at: "" },
  ]

  it("collects host info and fills asset form without auto-save", async () => {
    mockApi(true, [], { sources: [] }, singleAccount)
    vi.mocked(api.post).mockResolvedValue({
      hostname: "web-01",
      os: "Ubuntu 24.04",
      cpu_cores: 8,
      mem_mb: 16384,
      disk_gb: 200,
    })
    vi.mocked(api.put).mockResolvedValue(assets)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    await wrapper.find("button.collect-info").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/hosts/h-1/collect-info?account=root")
    expect((wrapper.find(".field-cpu_cores input").element as HTMLInputElement).value).toBe("8")
    expect((wrapper.find(".field-mem_mb input").element as HTMLInputElement).value).toBe("16384")
    expect((wrapper.find(".field-disk_gb input").element as HTMLInputElement).value).toBe("200")
    const hint = wrapper.find(".collect-hint").text()
    expect(hint).toContain("web-01")
    expect(hint).toContain("Ubuntu 24.04")
    expect(api.put).not.toHaveBeenCalled()

    await wrapper.find("button.save-assets").trigger("click")
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith("/api/hosts/h-1/assets", {
      cpu_cores: 8,
      mem_mb: 16384,
      disk_gb: 200,
    })
  })

  it("disables collect button when host has no accounts", async () => {
    mockApi(true)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    expect(wrapper.find("button.collect-info").attributes("disabled")).toBeDefined()
  })

  it("prompts account selection for multiple accounts", async () => {
    mockApi(true, [], { sources: [] }, twoAccounts)
    vi.mocked(api.post).mockResolvedValue({ hostname: "web-01", os: "Ubuntu 24.04", cpu_cores: 4, mem_mb: 8192, disk_gb: 100 })
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    await wrapper.find("button.collect-info").trigger("click")
    await flushPromises()
    expect(wrapper.find("button.confirm-collect").exists()).toBe(true)

    const select = wrapper
      .findAllComponents({ name: "ElSelect" })
      .find((c) => c.classes().includes("collect-account"))
    if (!select) throw new Error("未找到账户选择下拉")
    select.vm.$emit("update:modelValue", "ops")
    await flushPromises()
    await wrapper.find("button.confirm-collect").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/hosts/h-1/collect-info?account=ops")
  })

  it("handles missing fingerprint 409", async () => {
    mockApi(true, [], { sources: [] }, singleAccount)
    vi.mocked(api.post).mockRejectedValue(new ApiError(409))
    const errorSpy = vi.spyOn(ElMessage, "error").mockImplementation((() => undefined) as never)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    await wrapper.find("button.collect-info").trigger("click")
    await flushPromises()

    expect(errorSpy).toHaveBeenCalled()
    expect(String(errorSpy.mock.calls[0]?.[0])).toContain("尚未固定 SSH 指纹")
  })

  it("shows safe backend detail for collect 502 and falls back when empty", async () => {
    mockApi(true, [], { sources: [] }, singleAccount)
    const errorSpy = vi.spyOn(ElMessage, "error").mockImplementation((() => undefined) as never)
    const wrapper = mount(HostDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.asset-edit").trigger("click")
    await flushPromises()
    vi.mocked(api.post).mockRejectedValueOnce(new ApiError(502, "主机密钥指纹不匹配"))
    await wrapper.find("button.collect-info").trigger("click")
    await flushPromises()
    expect(errorSpy).toHaveBeenLastCalledWith("主机密钥指纹不匹配")

    errorSpy.mockClear()
    vi.mocked(api.post).mockRejectedValueOnce(new ApiError(502))
    await wrapper.find("button.collect-info").trigger("click")
    await flushPromises()
    expect(errorSpy).toHaveBeenLastCalledWith("获取主机信息失败")
  })
})
