// 文件名: TaskDetailPage.test.ts
// 描述: 任务详情页交互测试，覆盖逐台状态、按需输出、重试与回滚可见性
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// pushMock 记录路由跳转参数
const pushMock = vi.fn()
// routeState.params 保存最近一次 useRoute 返回的响应式参数，供测试模拟路由 id 变化
const routeState = vi.hoisted(() => ({ params: { id: "task-1" } }))

vi.mock("vue-router", async () => {
  const { reactive } = await import("vue")
  return {
    useRoute: () => {
      const params = reactive({ id: "task-1" })
      routeState.params = params
      return { params, query: {} }
    },
    useRouter: () => ({ push: pushMock }),
  }
})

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

import TaskDetailPage from "./TaskDetailPage.vue"

// baseTask 构造任务详情响应，覆盖成功与失败两台目标
function baseTask(overrides: Record<string, unknown> = {}) {
  return {
    id: "task-1",
    kind: "command",
    status: "failed",
    created_by: "u-11111111",
    strategy: { batch_size: 10, concurrency: 10, on_failure: "continue", timeout_seconds: 300 },
    created_at: "2026-12-15T10:00:00Z",
    targets: [
      {
        task_id: "task-1",
        target_id: "host-1",
        node_id: "node-1",
        target_type: "host",
        account_alias: "root",
        status: "succeeded",
        exit_code: 0,
        output_truncated: false,
        duration_ms: 120,
        error_message: "",
      },
      {
        task_id: "task-1",
        target_id: "host-2",
        node_id: "node-1",
        target_type: "host",
        account_alias: "root",
        status: "failed",
        exit_code: 1,
        output_truncated: false,
        duration_ms: 200,
        error_message: "exit 1",
      },
    ],
    ...overrides,
  }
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

describe("TaskDetailPage", () => {
  it("renders one succeeded and one failed target row, failed row has retry", async () => {
    vi.mocked(api.get).mockResolvedValue(baseTask())
    const wrapper = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/tasks/task-1")
    const rows = wrapper.findAll(".el-table__body .el-table__row")
    expect(rows).toHaveLength(2)
    expect(wrapper.text()).toContain("succeeded")
    expect(wrapper.text()).toContain("failed")
    expect(rows[0].text()).not.toContain("重试")
    expect(rows[1].text()).toContain("重试")
  })

  it("shows rollback only for terminal deploy tasks", async () => {
    vi.mocked(api.get).mockResolvedValue(baseTask({ kind: "deploy", status: "succeeded" }))
    const deploy = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    expect(deploy.find("button.rollback").exists()).toBe(true)

    vi.mocked(api.get).mockResolvedValue(baseTask({ kind: "command", status: "succeeded" }))
    const command = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    expect(command.find("button.rollback").exists()).toBe(false)

    vi.mocked(api.get).mockResolvedValue(baseTask({ kind: "deploy", status: "running" }))
    const running = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    expect(running.find("button.rollback").exists()).toBe(false)
  })

  it("loads target output on demand when expanded", async () => {
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path === "/api/tasks/task-1") return Promise.resolve(baseTask())
      if (path === "/api/tasks/task-1/targets/host-1/output") {
        return Promise.resolve({ stdout: "hello stdout", stderr: "", truncated: false })
      }
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const wrapper = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    // 详情加载不应预取任何目标输出
    expect(api.get).toHaveBeenCalledTimes(1)
    const icons = wrapper.findAll(".el-table__expand-icon")
    expect(icons.length).toBeGreaterThan(0)
    await icons[0].trigger("click")
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/tasks/task-1/targets/host-1/output")
    expect(wrapper.text()).toContain("hello stdout")
  })

  it("retries task and navigates to the new task", async () => {
    vi.mocked(api.get).mockResolvedValue(baseTask())
    vi.mocked(api.post).mockResolvedValue(baseTask({ id: "task-2", parent_task_id: "task-1" }))
    const wrapper = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const retryButtons = wrapper.findAll("button.retry")
    expect(retryButtons.length).toBeGreaterThan(0)
    await retryButtons[0].trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/tasks/task-1/retry")
    expect(pushMock).toHaveBeenCalledWith("/tasks/task-2")
  })

  it("reloads task detail when route id changes", async () => {
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path === "/api/tasks/task-1") return Promise.resolve(baseTask())
      if (path === "/api/tasks/task-2") {
        return Promise.resolve(baseTask({ id: "task-2", status: "succeeded" }))
      }
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const wrapper = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/tasks/task-1")

    // 模拟同一路由记录复用组件时 params.id 变化
    routeState.params.id = "task-2"
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/tasks/task-2")
    expect(wrapper.text()).toContain("succeeded")
  })

  it("rolls back deploy task and navigates to the rollback task", async () => {
    vi.mocked(api.get).mockResolvedValue(baseTask({ kind: "deploy", status: "succeeded" }))
    vi.mocked(api.post).mockResolvedValue(baseTask({ id: "task-3", kind: "rollback", parent_task_id: "task-1" }))
    const wrapper = mount(TaskDetailPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find("button.rollback").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/tasks/task-1/rollback")
    expect(pushMock).toHaveBeenCalledWith("/tasks/task-3")
  })
})
