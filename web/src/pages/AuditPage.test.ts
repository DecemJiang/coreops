// 文件名: AuditPage.test.ts
// 描述: 审计日志页交互测试，覆盖列表渲染、筛选查询、分页、导出、验链与 403 无权限
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus, { ElMessage } from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>()
  return {
    ...actual,
    api: {
      ...actual.api,
      get: vi.fn(),
      post: vi.fn(),
      download: vi.fn(),
    },
  }
})

import { api, ApiError } from "../api/client"
import type { AuditLogItem, AuditLogPage } from "../api/audit"

import AuditPage from "./AuditPage.vue"

// 审计列表样本：两条不同动作的日志
const logs: AuditLogItem[] = [
  {
    id: 2,
    ts: "2026-12-15T09:10:00Z",
    actor_id: "u-1",
    actor_username: "admin",
    action: "audit.export",
    target_type: "audit",
    target_id: "all",
    detail: { format: "csv", up_to_id: 1 },
    prev_hash: "a".repeat(64),
    hash: "b".repeat(64),
  },
  {
    id: 1,
    ts: "2026-12-15T09:00:00Z",
    actor_id: "u-2",
    actor_username: "",
    action: "host.create",
    target_type: "host",
    target_id: "h-1",
    detail: { name: "web-1" },
    prev_hash: "c".repeat(64),
    hash: "d".repeat(64),
  },
]

// 主机远程搜索候选
const hosts = [
  { id: "h-1", name: "web-1", address: "10.0.0.1" },
  { id: "h-2", name: "db-1", address: "10.0.0.2" },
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

// routeGet 按路径返回审计列表或主机候选
function routeGet(url: string) {
  if (url.startsWith("/api/audit/logs")) {
    return Promise.resolve({ items: logs, total: 45 } satisfies AuditLogPage)
  }
  if (url.startsWith("/api/hosts")) {
    return Promise.resolve(hosts)
  }
  return Promise.reject(new Error(`unexpected url ${url}`))
}

// mountPage 统一挂载审计日志页
function mountPage() {
  return mount(AuditPage, { global: { plugins: [ElementPlus] } })
}

// queryOf 提取 URL 查询参数便于断言
function queryOf(url: string): URLSearchParams {
  return new URLSearchParams(url.split("?")[1] ?? "")
}

beforeEach(() => {
  stubResizeObserver()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.download).mockReset()
  vi.mocked(api.get).mockImplementation(routeGet as never)
  Object.defineProperty(URL, "createObjectURL", {
    value: vi.fn(() => "blob:mock"),
    writable: true,
    configurable: true,
  })
  Object.defineProperty(URL, "revokeObjectURL", {
    value: vi.fn(),
    writable: true,
    configurable: true,
  })
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("AuditPage", () => {
  it("渲染审计列表与分页总数", async () => {
    const wrapper = mountPage()
    await flushPromises()

    const firstLogCall = vi.mocked(api.get).mock.calls.find(([url]) =>
      String(url).startsWith("/api/audit/logs"),
    )
    expect(firstLogCall).toBeTruthy()
    const params = queryOf(String(firstLogCall?.[0]))
    expect(params.get("limit")).toBe("20")
    expect(params.get("offset")).toBe("0")

    const text = wrapper.text()
    expect(text).toContain("admin")
    expect(text).toContain("audit.export")
    expect(text).toContain("audit:all")
    expect(text).toContain('"format":"csv"')
    expect(text).toContain("host.create")
    expect(text).toContain("host:h-1")
    // actor_username 为空时回退 actor_id
    expect(text).toContain("u-2")
    expect(text).toContain("共 45 条")
  })

  it("点击查询携带时间范围/动作/用户/主机与分页参数", async () => {
    const wrapper = mountPage()
    await flushPromises()
    vi.mocked(api.get).mockClear()

    await wrapper.find(".filter-action input").setValue("terminal.command_blocked")
    await wrapper.find(".filter-actor input").setValue("alice")
    const hostSelect = wrapper.findComponent({ name: "ElSelect" })
    await hostSelect.vm.$emit("update:modelValue", "h-1")
    const datePicker = wrapper.findComponent({ name: "ElDatePicker" })
    await datePicker.vm.$emit("update:modelValue", [
      new Date("2026-12-01T00:00:00Z"),
      new Date("2026-12-02T00:00:00Z"),
    ])
    await wrapper.find(".query-button").trigger("click")
    await flushPromises()

    const logCall = vi
      .mocked(api.get)
      .mock.calls.find(([url]) => String(url).startsWith("/api/audit/logs"))
    expect(logCall).toBeTruthy()
    const params = queryOf(String(logCall?.[0]))
    expect(params.get("from")).toBe("2026-12-01T00:00:00.000Z")
    expect(params.get("to")).toBe("2026-12-02T00:00:00.000Z")
    expect(params.get("action")).toBe("terminal.command_blocked")
    expect(params.get("actor")).toBe("alice")
    expect(params.get("host_id")).toBe("h-1")
    expect(params.get("limit")).toBe("20")
    expect(params.get("offset")).toBe("0")
  })

  it("点击导出 JSONL/CSV 携带当前筛选并触发下载", async () => {
    const blob = new Blob(["{}"])
    vi.mocked(api.download).mockResolvedValue(blob)
    const clicked: HTMLAnchorElement[] = []
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this)
    })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".filter-action input").setValue("audit.export")
    await wrapper.find(".export-jsonl").trigger("click")
    await flushPromises()

    expect(vi.mocked(api.download).mock.calls[0]?.[0]).toBe(
      "/api/audit/export?format=jsonl&action=audit.export",
    )
    expect(URL.createObjectURL).toHaveBeenCalledWith(blob)
    expect(clicked[0]?.download).toBe("audit.jsonl")
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:mock")

    await wrapper.find(".export-csv").trigger("click")
    await flushPromises()
    expect(vi.mocked(api.download).mock.calls[1]?.[0]).toBe(
      "/api/audit/export?format=csv&action=audit.export",
    )
    expect(clicked[1]?.download).toBe("audit.csv")
  })

  it("点击验链成功时提示审计链校验通过", async () => {
    const successSpy = vi
      .spyOn(ElMessage, "success")
      .mockImplementation((() => undefined) as never)
    vi.mocked(api.post).mockResolvedValue({ ok: true })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".verify-chain").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/audit/verify")
    expect(successSpy).toHaveBeenCalledWith("审计链校验通过")
  })

  it("点击验链失败时展示后端消息", async () => {
    const errorSpy = vi
      .spyOn(ElMessage, "error")
      .mockImplementation((() => undefined) as never)
    vi.mocked(api.post).mockResolvedValue({ ok: false, message: "第 5 条记录哈希不一致" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".verify-chain").trigger("click")
    await flushPromises()

    expect(errorSpy).toHaveBeenCalledWith("第 5 条记录哈希不一致")
  })

  it("403 时显示无权限提示且不崩溃、表格为空", async () => {
    vi.mocked(api.get).mockImplementation(((url: string) => {
      if (url.startsWith("/api/audit/logs")) {
        return Promise.reject(new ApiError(403))
      }
      return Promise.resolve([])
    }) as never)
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain("无权限")
    expect(wrapper.text()).not.toContain("audit.export")
    expect(wrapper.find(".el-table__row").exists()).toBe(false)
  })
})
