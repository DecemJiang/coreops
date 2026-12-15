// 文件名: MonitorSourcesPage.test.ts
// 描述: 监控源管理与主机映射页交互测试，覆盖列表渲染、Token 不回显、源 CRUD/同步与映射操作
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus, { ElMessageBox } from "element-plus"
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

import { api } from "../api/client"

import MonitorSourcesPage from "./MonitorSourcesPage.vue"

// 两个监控源，故意携带额外 token 字段验证页面不会渲染任何 Token 内容
const sources = [
  {
    id: "s-1",
    name: "机房 A Zabbix",
    api_url: "http://zabbix-a/api_jsonrpc.php",
    web_url: "http://zabbix-a",
    sync_interval_seconds: 60,
    metric_keys: {},
    token_set: true,
    token: "plain-secret-token-a",
    status: "ok",
    last_attempt_at: "2026-12-15T09:00:00Z",
    last_success_at: "2026-12-15T09:00:00Z",
    last_error: "",
    host_count: 10,
    mapped_count: 8,
  },
  {
    id: "s-2",
    name: "机房 B Zabbix",
    api_url: "http://zabbix-b/api_jsonrpc.php",
    web_url: "",
    sync_interval_seconds: 120,
    metric_keys: { cpu: "system.cpu.load[percpu,avg1]" },
    token_set: true,
    token: "plain-secret-token-b",
    status: "degraded",
    last_attempt_at: "2026-12-15T09:05:00Z",
    last_success_at: null,
    last_error: "连接超时，Token=***",
    host_count: 5,
    mapped_count: 2,
  },
]

// 监控源下两台 Zabbix 主机：一台手工映射，一台自动但未映射
const hostPage = {
  items: [
    {
      source_id: "s-1",
      zabbix_hostid: "1001",
      name: "web-01-zabbix",
      technical_name: "web-01",
      ip: "10.0.0.1",
      monitored: true,
      mapping: "manual",
      host_id: "h-1",
      host_name: "web-01",
      host_address: "10.0.0.1",
      last_seen_at: "2026-12-15T09:00:00Z",
    },
    {
      source_id: "s-1",
      zabbix_hostid: "1002",
      name: "db-01-zabbix",
      technical_name: "db-01",
      ip: "10.0.0.2",
      monitored: true,
      mapping: "auto",
      host_id: null,
      host_name: "",
      host_address: "",
      last_seen_at: "2026-12-15T09:00:00Z",
    },
  ],
  total: 2,
}

// 候选 CoreOps 主机
const candidateHosts = [
  { id: "h-1", name: "web-01", address: "10.0.0.1" },
  { id: "h-2", name: "db-01", address: "10.0.0.2" },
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

// mountPage 统一挂载监控源管理页
function mountPage() {
  return mount(MonitorSourcesPage, { global: { plugins: [ElementPlus] } })
}

// mockGet 按路径分发源列表、主机列表与主机搜索请求
function mockGet(sourceList: unknown[] = sources, hostData: unknown = hostPage) {
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path === "/api/monitor/sources") return Promise.resolve(sourceList)
    if (path.includes("/hosts?") && path.includes("/api/monitor/sources/")) return Promise.resolve(hostData)
    if (path.startsWith("/api/hosts")) return Promise.resolve(candidateHosts)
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

describe("MonitorSourcesPage", () => {
  it("renders sources and token never shown", async () => {
    mockGet()
    const wrapper = mountPage()
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain("机房 A Zabbix")
    expect(text).toContain("http://zabbix-a/api_jsonrpc.php")
    expect(text).toContain("正常")
    expect(text).toContain("监控暂不可用")
    expect(text).toContain("连接超时，Token=***")
    expect(text).toContain("10/8")
    // 任何 Token 明文都不得出现在页面 DOM
    expect(wrapper.html()).not.toContain("plain-secret-token-a")
    expect(wrapper.html()).not.toContain("plain-secret-token-b")

    // 打开编辑对话框：Token 输入框为 password 且为空，仅显示“已设置”占位
    await wrapper.find(".edit-source").trigger("click")
    await flushPromises()
    const tokenInput = wrapper.find(".source-token input")
    expect(tokenInput.attributes("type")).toBe("password")
    expect((tokenInput.element as HTMLInputElement).value).toBe("")
    expect(tokenInput.attributes("placeholder")).toContain("已设置，留空保持")
    expect(wrapper.html()).not.toContain("plain-secret-token-a")
  })

  it("creates source with token", async () => {
    mockGet([])
    vi.mocked(api.post).mockResolvedValue({ ...sources[0], id: "s-new" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-source").trigger("click")
    await flushPromises()
    await wrapper.find(".source-name input").setValue("新监控源")
    await wrapper.find(".source-api-url input").setValue("http://zabbix-new/api_jsonrpc.php")
    await wrapper.find(".source-web-url input").setValue("http://zabbix-new")
    await wrapper.find(".source-token input").setValue("secret-token")
    await wrapper.find(".source-interval input").setValue("90")
    await wrapper.find(".metric-cpu input").setValue("cpu.custom")
    await wrapper.find(".metric-uptime input").setValue("uptime.custom")
    await wrapper.find(".submit-source").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/monitor/sources", {
      name: "新监控源",
      api_url: "http://zabbix-new/api_jsonrpc.php",
      web_url: "http://zabbix-new",
      token: "secret-token",
      sync_interval_seconds: 90,
      metric_keys: { cpu: "cpu.custom", uptime: "uptime.custom" },
    })
  })

  it("edits source with blank token keeps existing", async () => {
    mockGet()
    vi.mocked(api.put).mockResolvedValue(sources[0])
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".edit-source").trigger("click")
    await flushPromises()
    await wrapper.find(".source-interval input").setValue("180")
    // 不填 token，留空提交
    await wrapper.find(".submit-source").trigger("click")
    await flushPromises()

    expect(api.put).toHaveBeenCalledWith(
      "/api/monitor/sources/s-1",
      expect.objectContaining({
        name: "机房 A Zabbix",
        api_url: "http://zabbix-a/api_jsonrpc.php",
        token: "",
        sync_interval_seconds: 180,
      }),
    )
  })

  it("sync and delete call API", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({ status: "queued" })
    vi.mocked(api.del).mockResolvedValue(undefined)
    vi.spyOn(ElMessageBox, "confirm").mockResolvedValue("confirm" as never)
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".sync-source").trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith("/api/monitor/sources/s-1/sync")

    await wrapper.find(".delete-source").trigger("click")
    await flushPromises()
    expect(ElMessageBox.confirm).toHaveBeenCalled()
    expect(api.del).toHaveBeenCalledWith("/api/monitor/sources/s-1")
  })

  it("shows hosts and updates mapping", async () => {
    mockGet()
    vi.mocked(api.put).mockResolvedValue(hostPage.items[0])
    const wrapper = mountPage()
    await flushPromises()

    // 选择源加载主机列表
    await wrapper.find(".manage-hosts").trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/monitor/sources/s-1/hosts?mapping=all&limit=50&offset=0")
    expect(wrapper.text()).toContain("web-01-zabbix")
    expect(wrapper.text()).toContain("db-01-zabbix")
    expect(wrapper.text()).toContain("web-01")

    // 切换筛选与关键字并查询
    const mappingSelect = wrapper.findComponent({ name: "ElSelect" })
    await mappingSelect.vm.$emit("update:modelValue", "unmapped")
    await wrapper.find(".host-keyword input").setValue("db")
    await wrapper.find(".host-query").trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenLastCalledWith("/api/monitor/sources/s-1/hosts?mapping=unmapped&q=db&limit=50&offset=0")

    // 解绑（manual 行）
    await wrapper.find(".unbind-mapping").trigger("click")
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith("/api/monitor/sources/s-1/hosts/1001/mapping", { host_id: null })

    // 恢复自动（manual 行）
    await wrapper.find(".restore-auto").trigger("click")
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith("/api/monitor/sources/s-1/hosts/1001/mapping", { mode: "auto" })

    // 绑定：选择未映射行打开对话框，搜索候选并确认
    const bindButtons = wrapper.findAll(".bind-host")
    await bindButtons[bindButtons.length - 1]!.trigger("click")
    await flushPromises()
    await wrapper.find(".host-search-input input").setValue("db")
    await wrapper.find(".host-search-button").trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/hosts?q=db&limit=20")
    await wrapper.find(".host-candidate").trigger("click")
    await wrapper.find(".confirm-bind").trigger("click")
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith("/api/monitor/sources/s-1/hosts/1002/mapping", { host_id: "h-1" })
  })
})
