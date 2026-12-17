// 文件名: HostsPage.test.ts
// 描述: 主机列表页测试，覆盖资产筛选参数、新增/编辑/归档/恢复与权限入口
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus, { ElMessageBox } from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

const pushMock = vi.fn()

vi.mock("vue-router", () => ({
  useRoute: () => ({ params: {}, query: {} }),
  useRouter: () => ({ push: pushMock }),
}))

vi.mock("../crypto/credential", () => ({
  encryptCredential: vi.fn(async () => "Q0lQSEVSVEVYVA=="),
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
      del: vi.fn(),
    },
  }
})

import { ApiError, api } from "../api/client"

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

// mockGet 按路径分发主机、节点、业务域与权限探测请求
function mockGet(options: { hostList?: unknown[]; admin?: boolean; grants?: unknown[] } = {}) {
  const { hostList = [host], admin = true, grants = [] } = options
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path.startsWith("/api/hosts")) return Promise.resolve(hostList)
    if (path === "/api/nodes")
      return Promise.resolve([
        { id: "node-1", name: "node-a" },
        { id: "node-2", name: "node-b" },
      ])
    if (path === "/api/nodes/node-1/public-key") return Promise.resolve({ pem: "PEM" })
    if (path === "/api/domains") return Promise.resolve([{ id: "dom-1", name: "生产域" }])
    if (path === "/api/me") return Promise.resolve({ is_platform_admin: admin })
    if (path === "/api/grants") return Promise.resolve(grants)
    return Promise.resolve([])
  })
}

beforeEach(() => {
  stubResizeObserver()
  pushMock.mockReset()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.put).mockReset()
  vi.mocked(api.del).mockReset()
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("HostsPage", () => {
  it("sends idc/owner/env filters to GET /api/hosts", async () => {
    mockGet()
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

  it("creates a host from dialog with parsed tags", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue(host)
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.add-host").trigger("click")
    await flushPromises()
    const selects = wrapper.findAllComponents({ name: "ElSelect" })
    selects[0]!.vm.$emit("update:modelValue", "node-1")
    selects[1]!.vm.$emit("update:modelValue", "dom-1")
    await wrapper.find(".host-name input").setValue("web-02")
    await wrapper.find(".host-address input").setValue("10.0.0.2")
    await wrapper.find(".host-port input").setValue("2222")
    await wrapper.find(".host-os input").setValue("ubuntu")
    await wrapper.find(".host-tags textarea").setValue("env=prod\n role = web ")
    await flushPromises()

    await wrapper.find(".submit-host").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/hosts", {
      node_id: "node-1",
      name: "web-02",
      address: "10.0.0.2",
      port: 2222,
      os: "ubuntu",
      domain_id: "dom-1",
      tags: { env: "prod", role: "web" },
    })
  })

  it("edits a host with prefilled form and sends PUT", async () => {
    mockGet()
    vi.mocked(api.put).mockResolvedValue(host)
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.edit-host").trigger("click")
    await flushPromises()
    expect((wrapper.find(".host-name input").element as HTMLInputElement).value).toBe("web-01")
    await wrapper.find(".host-address input").setValue("10.0.0.9")
    await wrapper.find(".host-tags textarea").setValue("env=prod")
    await wrapper.find(".submit-host").trigger("click")
    await flushPromises()

    expect(api.put).toHaveBeenCalledWith("/api/hosts/h-1", {
      node_id: "node-1",
      name: "web-01",
      address: "10.0.0.9",
      port: 22,
      os: "linux",
      domain_id: null,
      tags: { env: "prod" },
    })
  })

  it("archives a host after confirmation", async () => {
    mockGet()
    vi.spyOn(ElMessageBox, "confirm").mockResolvedValue("confirm" as never)
    vi.mocked(api.del).mockResolvedValue(undefined)
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.archive-host").trigger("click")
    await flushPromises()

    expect(ElMessageBox.confirm).toHaveBeenCalled()
    expect(api.del).toHaveBeenCalledWith("/api/hosts/h-1")
  })

  it("hides management buttons without inventory:manage", async () => {
    mockGet({ admin: false })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(wrapper.find("button.add-host").exists()).toBe(false)
    expect(wrapper.find("button.scan-hosts").exists()).toBe(false)
    expect(wrapper.find("button.edit-host").exists()).toBe(false)
    expect(wrapper.find("button.archive-host").exists()).toBe(false)
    expect(wrapper.find("button.batch-collect").exists()).toBe(false)
  })

  it("shows batch collect for cmdb:manage without inventory:manage", async () => {
    mockGet({ admin: false, grants: [{ actions: ["cmdb:manage"], effect: "allow" }] })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const batchBtn = wrapper.find("button.batch-collect")
    expect(batchBtn.exists()).toBe(true)
    expect((batchBtn.element as HTMLButtonElement).disabled).toBe(true)
    expect(wrapper.find("button.add-host").exists()).toBe(false)
    expect(wrapper.find("button.scan-hosts").exists()).toBe(false)
  })

  it("selects hosts and batch collects into assets", async () => {
    const host2 = { ...host, id: "h-2", name: "web-02", address: "10.0.0.2" }
    mockGet({ hostList: [host, host2] })
    vi.mocked(api.post).mockResolvedValue({
      updated: 2,
      failed: 0,
      results: [
        { host_id: "h-1", status: "updated", fields: ["cpu_cores"] },
        { host_id: "h-2", status: "updated", fields: ["mem_mb"] },
      ],
    })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    const listCallsBefore = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts"))
      .length

    const hostsTable = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("hosts-table"))!
    hostsTable.vm.$emit("selection-change", [host, host2])
    await flushPromises()
    const batchBtn = wrapper.find("button.batch-collect")
    expect((batchBtn.element as HTMLButtonElement).disabled).toBe(false)

    await batchBtn.trigger("click")
    await flushPromises()
    expect(wrapper.text()).toContain("已选择 2 台主机")
    await wrapper.find(".batch-collect-account input").setValue(" root ")
    await wrapper.find(".confirm-batch-collect").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/hosts/batch-collect-info", {
      host_ids: ["h-1", "h-2"],
      account: "root",
    })
    const dialog = wrapper
      .findAllComponents({ name: "ElDialog" })
      .find((c) => c.props("title") === "批量获取主机信息")!
    expect(dialog.props("modelValue")).toBe(false)
    const listCallsAfter = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts")).length
    expect(listCallsAfter).toBeGreaterThan(listCallsBefore)
  })

  it("omits empty batch collect account", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({
      updated: 1,
      failed: 0,
      results: [{ host_id: "h-1", status: "updated", fields: ["cpu_cores"] }],
    })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const hostsTable = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("hosts-table"))!
    hostsTable.vm.$emit("selection-change", [host])
    await flushPromises()
    await wrapper.find("button.batch-collect").trigger("click")
    await flushPromises()
    await wrapper.find(".batch-collect-account input").setValue("")
    await wrapper.find(".confirm-batch-collect").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/hosts/batch-collect-info", { host_ids: ["h-1"] })
  })

  it("shows partial batch collect failures and keeps dialog open", async () => {
    const host2 = { ...host, id: "h-2", name: "web-02", address: "10.0.0.2" }
    mockGet({ hostList: [host, host2] })
    vi.mocked(api.post).mockResolvedValue({
      updated: 1,
      failed: 1,
      results: [
        { host_id: "h-1", status: "updated" },
        { host_id: "h-2", status: "failed", error: "无权限" },
      ],
    })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    const listCallsBefore = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts"))
      .length

    const hostsTable = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("hosts-table"))!
    hostsTable.vm.$emit("selection-change", [host, host2])
    await flushPromises()
    await wrapper.find("button.batch-collect").trigger("click")
    await flushPromises()
    await wrapper.find(".confirm-batch-collect").trigger("click")
    await flushPromises()

    const errors = wrapper.find(".batch-collect-errors")
    expect(errors.text()).toContain("web-02")
    expect(errors.text()).toContain("10.0.0.2")
    expect(errors.text()).toContain("无权限")
    const dialog = wrapper
      .findAllComponents({ name: "ElDialog" })
      .find((c) => c.props("title") === "批量获取主机信息")!
    expect(dialog.props("modelValue")).toBe(true)
    const listCallsAfter = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts")).length
    expect(listCallsAfter).toBeGreaterThan(listCallsBefore)
  })

  it("disables selection for archived hosts", async () => {
    const archived = { ...host, id: "h-2", archived_at: "2026-12-14T00:00:00Z" }
    mockGet({ hostList: [host, archived] })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const hostsTable = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("hosts-table"))!
    const selectionColumn = hostsTable
      .findAllComponents({ name: "ElTableColumn" })
      .find((c) => c.props("type") === "selection")!
    const selectable = selectionColumn.props("selectable") as (row: unknown) => boolean
    expect(selectable(archived)).toBe(false)
    expect(selectable(host)).toBe(true)
  })

  it("scans IP range and creates selected hosts", async () => {
    mockGet()
    const okItem = { address: "192.168.1.1", ok: true, ssh_host_key: "SHA256:AAA" }
    vi.mocked(api.post)
      .mockResolvedValueOnce({
        results: [okItem, { address: "192.168.1.2", ok: false, error: "认证失败" }],
      })
      .mockResolvedValueOnce({ created: [host], errors: [] })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    const listCallsBefore = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts"))
      .length

    await wrapper.find("button.scan-hosts").trigger("click")
    await flushPromises()
    const scanNode = wrapper
      .findAllComponents({ name: "ElSelect" })
      .find((c) => c.classes().includes("scan-node"))!
    scanNode.vm.$emit("update:modelValue", "node-1")
    await wrapper.find(".scan-range input").setValue("192.168.1.1-100")
    await wrapper.find(".scan-port input").setValue("22")
    await wrapper.find(".scan-username input").setValue("root")
    await wrapper.find(".scan-password input").setValue("pw-secret")
    await wrapper.find(".submit-scan").trigger("click")
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/nodes/node-1/public-key")
    expect(api.post).toHaveBeenNthCalledWith(1, "/api/hosts/scan", {
      node_id: "node-1",
      range: "192.168.1.1-100",
      port: 22,
      username: "root",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
    })
    expect(JSON.stringify(vi.mocked(api.post).mock.calls[0])).not.toContain("pw-secret")
    expect(wrapper.text()).toContain("1 个地址扫描失败")
    expect(wrapper.find(".scan-results").text()).not.toContain("192.168.1.2")

    const scanResults = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("scan-results"))!
    scanResults.vm.$emit("selection-change", [okItem])
    await flushPromises()
    await wrapper.find(".create-scanned").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenNthCalledWith(2, "/api/hosts/batch", {
      node_id: "node-1",
      port: 22,
      username: "root",
      auth_type: "password",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
      hosts: [{ address: "192.168.1.1", ssh_host_key: "SHA256:AAA" }],
    })
    const scanDialog = wrapper
      .findAllComponents({ name: "ElDialog" })
      .find((c) => c.props("title") === "IP 范围扫描")!
    expect(scanDialog.props("modelValue")).toBe(false)
    const listCallsAfter = vi
      .mocked(api.get)
      .mock.calls.filter((c) => String(c[0]).startsWith("/api/hosts")).length
    expect(listCallsAfter).toBeGreaterThan(listCallsBefore)
  })

  it("creates scanned hosts with scan snapshot even after form edits", async () => {
    mockGet()
    const okItem = { address: "192.168.1.1", ok: true, ssh_host_key: "SHA256:AAA" }
    vi.mocked(api.post)
      .mockResolvedValueOnce({ results: [okItem] })
      .mockResolvedValueOnce({ created: [host], errors: [] })
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.scan-hosts").trigger("click")
    await flushPromises()
    const scanNode = wrapper
      .findAllComponents({ name: "ElSelect" })
      .find((c) => c.classes().includes("scan-node"))!
    scanNode.vm.$emit("update:modelValue", "node-1")
    await wrapper.find(".scan-range input").setValue("192.168.1.1")
    await wrapper.find(".scan-port input").setValue("22")
    await wrapper.find(".scan-username input").setValue("root")
    await wrapper.find(".scan-password input").setValue("pw-secret")
    await wrapper.find(".submit-scan").trigger("click")
    await flushPromises()

    // 扫描后修改节点/端口/用户名，再点击创建
    scanNode.vm.$emit("update:modelValue", "node-2")
    await wrapper.find(".scan-port input").setValue("2200")
    await wrapper.find(".scan-username input").setValue("other")
    await flushPromises()
    const scanResults = wrapper
      .findAllComponents({ name: "ElTable" })
      .find((c) => c.classes().includes("scan-results"))!
    scanResults.vm.$emit("selection-change", [okItem])
    await flushPromises()
    await wrapper.find(".create-scanned").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenNthCalledWith(2, "/api/hosts/batch", {
      node_id: "node-1",
      port: 22,
      username: "root",
      auth_type: "password",
      ciphertext_b64: "Q0lQSEVSVEVYVA==",
      hosts: [{ address: "192.168.1.1", ssh_host_key: "SHA256:AAA" }],
    })
  })

  it("shows permission error when scan forbidden", async () => {
    mockGet()
    vi.mocked(api.post).mockRejectedValueOnce(new ApiError(403))
    const wrapper = mount(HostsPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.scan-hosts").trigger("click")
    await flushPromises()
    const scanNode = wrapper
      .findAllComponents({ name: "ElSelect" })
      .find((c) => c.classes().includes("scan-node"))!
    scanNode.vm.$emit("update:modelValue", "node-1")
    await wrapper.find(".scan-range input").setValue("192.168.1.1-100")
    await wrapper.find(".scan-username input").setValue("root")
    await wrapper.find(".scan-password input").setValue("pw-secret")
    await wrapper.find(".submit-scan").trigger("click")
    await flushPromises()

    expect(wrapper.find(".scan-error").text()).toContain("无权限扫描主机")
  })

  it("marks archived hosts and only offers restore", async () => {
    const archived = { ...host, archived_at: "2026-12-14T00:00:00Z" }
    mockGet({ hostList: [archived] })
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
