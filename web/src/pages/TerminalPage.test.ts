// 文件名: TerminalPage.test.ts
// 描述: 终端页危险命令二次确认弹窗、阻断提示与非致命提示交互测试
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount, type VueWrapper } from "@vue/test-utils"
import ElementPlus, { ElMessage } from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// 测试事件与提示的最小结构，避免依赖真实 socket 模块
interface DangerEventLike {
  requestId?: string
  action: "block" | "confirm"
  ruleId: string
  ruleName: string
  description: string
}

interface TerminalNoticeLike {
  code: string
  message: string
}

const state = vi.hoisted(() => {
  // 记录页面创建的假终端与 socket 回调，便于测试直接触发服务端事件
  const terminal = {
    cols: 80,
    rows: 24,
    options: { disableStdin: false },
    loadAddon: (_addon: unknown) => {},
    open: (_el: HTMLElement) => {},
    focus: () => {},
    write: (_data: string) => {},
    dispose: () => {},
    onData: (_cb: (data: string) => void) => {},
    onResize: (_cb: (size: { cols: number; rows: number }) => void) => {},
  }
  return {
    terminal,
    danger: null as ((event: { requestId?: string; action: "block" | "confirm"; ruleId: string; ruleName: string; description: string }) => void) | null,
    dangerExpired: null as ((requestId: string) => void) | null,
    notice: null as ((notice: { code: string; message: string }) => void) | null,
    error: null as ((code: string) => void) | null,
    confirmDanger: vi.fn(),
  }
})

vi.mock("vue-router", () => ({
  useRoute: () => ({ params: { id: "h-1" }, query: { account: "root" } }),
  useRouter: () => ({ back: vi.fn() }),
}))

vi.mock("@xterm/xterm", () => ({
  Terminal: class {
    cols = 80
    rows = 24
    options = { disableStdin: false }

    constructor() {
      state.terminal = this as never
    }

    loadAddon(): void {}
    open(): void {}
    focus(): void {}
    write(): void {}
    dispose(): void {}
    onData(): void {}
    onResize(): void {}
  },
}))

vi.mock("@xterm/addon-fit", () => ({
  FitAddon: class {
    fit(): void {}
  },
}))

vi.mock("../terminal/socket", () => ({
  TerminalSocket: class {
    onData(_cb: (data: string) => void): void {}
    onError(cb: (code: string) => void): void {
      state.error = cb
    }
    onDanger(cb: (event: DangerEventLike) => void): void {
      state.danger = cb as never
    }
    onDangerExpired(cb: (requestId: string) => void): void {
      state.dangerExpired = cb
    }
    onNotice(cb: (notice: TerminalNoticeLike) => void): void {
      state.notice = cb
    }
    send(): void {}
    resize(): void {}
    close(): void {}
    confirmDanger(requestId: string, approve: boolean): void {
      state.confirmDanger(requestId, approve)
    }
  },
}))

import TerminalPage from "./TerminalPage.vue"

// mountPage 挂载终端页并返回 wrapper；Element Plus 弹窗内容内联渲染便于断言
function mountPage(): VueWrapper {
  return mount(TerminalPage, {
    global: {
      plugins: [ElementPlus],
      stubs: { teleport: true },
    },
  })
}

// openConfirm 触发一条 confirm 危险命令事件并等待界面更新
async function openConfirm(requestId = "r1"): Promise<void> {
  state.danger?.({
    requestId,
    action: "confirm",
    ruleId: "id1",
    ruleName: "重启",
    description: "确认重启主机",
  })
  await flushPromises()
}

describe("TerminalPage", () => {
  let wrapper: VueWrapper | null = null

  beforeEach(() => {
    state.terminal = {
      cols: 80,
      rows: 24,
      options: { disableStdin: false },
      loadAddon: () => {},
      open: () => {},
      focus: () => {},
      write: () => {},
      dispose: () => {},
      onData: () => {},
      onResize: () => {},
    } as never
    state.danger = null
    state.dangerExpired = null
    state.notice = null
    state.error = null
    state.confirmDanger.mockClear()

    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe(): void {}
        unobserve(): void {}
        disconnect(): void {}
      },
    )
    vi.stubGlobal("requestAnimationFrame", vi.fn(() => 1))
    vi.stubGlobal("cancelAnimationFrame", vi.fn())
  })

  afterEach(() => {
    wrapper?.unmount()
    wrapper = null
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("opens confirm dialog, approves danger command and restores stdin", async () => {
    wrapper = mountPage()
    await flushPromises()

    await openConfirm()

    expect(wrapper.text()).toContain("危险命令确认")
    expect(wrapper.text()).toContain("重启")
    expect(wrapper.text()).toContain("确认重启主机")
    expect(state.terminal.options.disableStdin).toBe(true)

    await wrapper.find("button.danger-approve").trigger("click")
    await flushPromises()

    expect(state.confirmDanger).toHaveBeenCalledWith("r1", true)
    expect(state.terminal.options.disableStdin).toBe(false)
    expect(wrapper.text()).not.toContain("确认重启主机")
  })

  it("cancels danger command from dialog", async () => {
    wrapper = mountPage()
    await flushPromises()

    await openConfirm("r2")

    await wrapper.find("button.danger-cancel").trigger("click")
    await flushPromises()

    expect(state.confirmDanger).toHaveBeenCalledWith("r2", false)
    expect(state.terminal.options.disableStdin).toBe(false)
    expect(wrapper.text()).not.toContain("确认重启主机")
  })

  it("closes dialog when matching danger request expires", async () => {
    wrapper = mountPage()
    await flushPromises()

    await openConfirm("r1")

    state.dangerExpired?.("other")
    await flushPromises()
    expect(wrapper.text()).toContain("确认重启主机")

    state.dangerExpired?.("r1")
    await flushPromises()
    expect(wrapper.text()).not.toContain("确认重启主机")
    expect(state.terminal.options.disableStdin).toBe(false)
  })

  it("shows warning message for blocked command without opening dialog", async () => {
    const warningSpy = vi.spyOn(ElMessage, "warning").mockImplementation((() => undefined) as never)
    wrapper = mountPage()
    await flushPromises()

    state.danger?.({
      action: "block",
      ruleId: "id2",
      ruleName: "删除根目录",
      description: "禁止删除根目录",
    })
    await flushPromises()

    expect(warningSpy).toHaveBeenCalledWith(expect.stringContaining("删除根目录"))
    expect(wrapper.text()).not.toContain("危险命令确认")
    expect(state.terminal.options.disableStdin).toBe(false)
  })

  it("shows error message for notice and keeps terminal usable", async () => {
    const errorSpy = vi.spyOn(ElMessage, "error").mockImplementation((() => undefined) as never)
    wrapper = mountPage()
    await flushPromises()

    state.notice?.({ code: "danger_rule_unavailable", message: "危险命令规则暂不可用，输入未执行" })
    await flushPromises()

    expect(errorSpy).toHaveBeenCalledWith("危险命令规则暂不可用，输入未执行")
    expect(state.terminal.options.disableStdin).toBe(false)
    expect(wrapper.text()).not.toContain("危险命令规则暂不可用")
  })

  it("does not re-enable stdin after terminal error", async () => {
    wrapper = mountPage()
    await flushPromises()

    await openConfirm("r1")
    state.error?.("connection_closed")
    await flushPromises()

    await wrapper.find("button.danger-cancel").trigger("click")
    await flushPromises()

    expect(state.confirmDanger).toHaveBeenCalledWith("r1", false)
    expect(state.terminal.options.disableStdin).toBe(true)
  })
})
