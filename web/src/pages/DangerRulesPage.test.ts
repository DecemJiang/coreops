// 文件名: DangerRulesPage.test.ts
// 描述: 危险命令规则管理页交互测试，覆盖列表渲染、新增/编辑/删除与保存失败提示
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

import { api, ApiError } from "../api/client"

import DangerRulesPage from "./DangerRulesPage.vue"

// 规则列表样本：一条阻断启用、一条需确认停用
const rules = [
  {
    id: "r-1",
    name: "禁止 rm -rf",
    pattern: "rm\\s+-rf\\s+/",
    action: "block" as const,
    enabled: true,
    description: "防止误删根目录",
    created_at: "2026-12-15T09:00:00Z",
    updated_at: "2026-12-15T09:00:00Z",
  },
  {
    id: "r-2",
    name: "重启确认",
    pattern: "^reboot$",
    action: "confirm" as const,
    enabled: false,
    description: "重启需二次确认",
    created_at: "2026-12-15T09:10:00Z",
    updated_at: "2026-12-15T09:10:00Z",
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

// mountPage 统一挂载危险命令规则页
function mountPage() {
  return mount(DangerRulesPage, { global: { plugins: [ElementPlus] } })
}

beforeEach(() => {
  stubResizeObserver()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.put).mockReset()
  vi.mocked(api.del).mockReset()
  vi.mocked(api.get).mockResolvedValue(rules)
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("DangerRulesPage", () => {
  it("renders rule list with actions and enabled state", async () => {
    const wrapper = mountPage()
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/danger-rules")
    const text = wrapper.text()
    expect(text).toContain("禁止 rm -rf")
    expect(text).toContain("rm\\s+-rf\\s+/")
    expect(text).toContain("阻断")
    expect(text).toContain("需确认")
    expect(text).toContain("启用")
    expect(text).toContain("停用")
    expect(text).toContain("防止误删根目录")
  })

  it("creates rule with full payload", async () => {
    vi.mocked(api.post).mockResolvedValue({ ...rules[0], id: "r-new" })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-rule").trigger("click")
    await flushPromises()
    await wrapper.find(".rule-name input").setValue("关机确认")
    await wrapper.find(".rule-pattern input").setValue("^shutdown")
    const actionSelect = wrapper.findComponent({ name: "ElSelect" })
    await actionSelect.vm.$emit("update:modelValue", "confirm")
    await wrapper.find(".rule-description input").setValue("关机需确认")
    await wrapper.find(".submit-rule").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/danger-rules", {
      name: "关机确认",
      pattern: "^shutdown",
      action: "confirm",
      enabled: true,
      description: "关机需确认",
    })
  })

  it("edits rule with enabled flag", async () => {
    vi.mocked(api.put).mockResolvedValue({ ...rules[0], enabled: false })
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".edit-rule").trigger("click")
    await flushPromises()
    await wrapper.find(".rule-name input").setValue("禁止 rm -rf 根")
    const enabledSwitch = wrapper.findComponent({ name: "ElSwitch" })
    await enabledSwitch.vm.$emit("update:modelValue", false)
    await wrapper.find(".submit-rule").trigger("click")
    await flushPromises()

    expect(api.put).toHaveBeenCalledWith("/api/danger-rules/r-1", {
      name: "禁止 rm -rf 根",
      pattern: "rm\\s+-rf\\s+/",
      action: "block",
      enabled: false,
      description: "防止误删根目录",
    })
  })

  it("deletes rule after confirm and reloads list", async () => {
    vi.mocked(api.del).mockResolvedValue(undefined)
    vi.spyOn(ElMessageBox, "confirm").mockResolvedValue("confirm" as never)
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".delete-rule").trigger("click")
    await flushPromises()

    expect(ElMessageBox.confirm).toHaveBeenCalled()
    expect(api.del).toHaveBeenCalledWith("/api/danger-rules/r-1")
    expect(api.get).toHaveBeenCalledTimes(2)
  })

  it("shows 400 save error without crashing", async () => {
    vi.mocked(api.post).mockRejectedValue(new ApiError(400))
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-rule").trigger("click")
    await flushPromises()
    await wrapper.find(".rule-name input").setValue("非法正则")
    await wrapper.find(".rule-pattern input").setValue("([")
    await wrapper.find(".submit-rule").trigger("click")
    await flushPromises()

    expect(wrapper.text()).toContain("保存失败，请检查正则与名称")
  })
})
