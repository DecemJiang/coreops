// 文件名: TasksPage.test.ts
// 描述: 批量任务列表与新建任务页交互测试，覆盖列表渲染与提交载荷类型
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// pushMock 记录路由跳转参数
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

import TaskNewPage from "./TaskNewPage.vue"
import TasksPage from "./TasksPage.vue"

// 两条任务记录，覆盖不同状态与类型
const tasks = [
  {
    id: "t-1",
    kind: "command",
    status: "succeeded",
    created_by: "u-11111111",
    strategy: { batch_size: 10, concurrency: 10, on_failure: "continue", timeout_seconds: 300 },
    created_at: "2026-12-15T10:00:00Z",
    targets: [],
  },
  {
    id: "t-2",
    kind: "deploy",
    status: "running",
    created_by: "u-22222222",
    strategy: { batch_size: 5, concurrency: 2, on_failure: "stop", timeout_seconds: 60 },
    created_at: "2026-12-15T11:00:00Z",
    targets: [],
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

beforeEach(() => {
  stubResizeObserver()
  pushMock.mockReset()
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("TasksPage", () => {
  it("renders task rows from GET /api/tasks", async () => {
    vi.mocked(api.get).mockResolvedValue(tasks)
    const wrapper = mount(TasksPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/tasks?limit=50&offset=0")
    const rows = wrapper.findAll(".el-table__row")
    expect(rows).toHaveLength(2)
    expect(wrapper.text()).toContain("command")
    expect(wrapper.text()).toContain("deploy")
    expect(wrapper.text()).toContain("succeeded")
    expect(wrapper.text()).toContain("u-111111")
  })

  it("requests next page with limit/offset", async () => {
    const page1 = Array.from({ length: 50 }, (_, i) => ({ ...tasks[0], id: `t-${i}` }))
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path === "/api/me") return Promise.resolve({ is_platform_admin: false })
      if (path === "/api/tasks?limit=50&offset=0") return Promise.resolve(page1)
      if (path === "/api/tasks?limit=50&offset=50") return Promise.resolve([{ ...tasks[0], id: "t-50" }])
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const wrapper = mount(TasksPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const next = wrapper.find("button.next-page")
    expect(next.exists()).toBe(true)
    expect(next.attributes("disabled")).toBeUndefined()
    await next.trigger("click")
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/tasks?limit=50&offset=50")
    expect(wrapper.text()).toContain("第 2 页")
  })

  it("submits node_upgrade payload with package_id and node_ids", async () => {
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path === "/api/me") return Promise.resolve({ is_platform_admin: true })
      if (path.startsWith("/api/tasks")) return Promise.resolve(tasks)
      if (path === "/api/node-packages")
        return Promise.resolve([
          {
            id: "p-1",
            version: "2.0.0",
            arch: "linux-amd64",
            sha256: "abc",
            size_bytes: 10,
            uploaded_by: "u-1",
            created_at: "2026-12-15T10:00:00Z",
          },
        ])
      if (path === "/api/nodes")
        return Promise.resolve([
          { id: "n-1", name: "node-a", status: "online", version: "1.0.0" },
          { id: "n-2", name: "node-b", status: "disabled", version: "1.0.0" },
        ])
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    vi.mocked(api.post).mockResolvedValue({ ...tasks[0], id: "t-up" })

    const wrapper = mount(TasksPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    await wrapper.find(".upgrade-open").trigger("click")
    await flushPromises()

    const selects = wrapper.findAllComponents({ name: "ElSelect" })
    expect(selects.length).toBe(2)
    await selects[0].vm.$emit("update:modelValue", "p-1")
    await selects[1].vm.$emit("update:modelValue", ["n-1"])
    await flushPromises()

    await wrapper.find(".upgrade-submit").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/tasks", {
      kind: "node_upgrade",
      package_id: "p-1",
      node_ids: ["n-1"],
    })
    expect(pushMock).toHaveBeenCalledWith("/tasks/t-up")
  })
})

describe("TaskNewPage", () => {
  it("submits numeric strategy.batch_size and files array", async () => {
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path.startsWith("/api/hosts")) return Promise.resolve([])
      if (path === "/api/domains") return Promise.resolve([])
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    vi.mocked(api.post).mockResolvedValue({ ...tasks[0], id: "t-new" })

    const wrapper = mount(TaskNewPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    // 切换到标签目标并填写 k=v，避免依赖主机多选交互
    const targetGroup = wrapper.findAllComponents({ name: "ElRadioGroup" })[0]
    await targetGroup.vm.$emit("update:modelValue", "tag")
    await flushPromises()
    await wrapper.find("input[placeholder='k=v']").setValue("env=prod")
    const textarea = wrapper.find("textarea")
    await textarea.setValue("echo hello")
    await wrapper.find("button.submit").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledTimes(1)
    const [path, payload] = vi.mocked(api.post).mock.calls[0]
    expect(path).toBe("/api/tasks")
    const body = payload as {
      kind: string
      command: string
      files: unknown[]
      strategy: { batch_size: number; concurrency: number; timeout_seconds: number; on_failure: string }
    }
    expect(body.kind).toBe("command")
    expect(body.command).toBe("echo hello")
    expect(Array.isArray(body.files)).toBe(true)
    expect(typeof body.strategy.batch_size).toBe("number")
    expect(typeof body.strategy.concurrency).toBe("number")
    expect(typeof body.strategy.timeout_seconds).toBe("number")
    expect(body.strategy.on_failure).toBe("continue")
    expect(pushMock).toHaveBeenCalledWith("/tasks")
  })

  it("searches hosts and loads more hosts beyond the first 100", async () => {
    const hostOf = (id: string) => ({
      id,
      node_id: "n-1",
      name: id,
      address: "10.0.0.1",
      port: 22,
      os: "linux",
      tags: {},
      ssh_host_key: "",
      idc: "",
      rack: "",
      purpose: "",
      owner: "",
      env: "",
      asset_no: "",
      cpu_cores: null,
      mem_mb: null,
      disk_gb: null,
      created_at: "2026-12-15T10:00:00Z",
      updated_at: "2026-12-15T10:00:00Z",
    })
    const firstPage = Array.from({ length: 100 }, (_, i) => hostOf(`host-${i}`))
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path === "/api/domains") return Promise.resolve([])
      if (path.startsWith("/api/hosts")) {
        const params = new URLSearchParams(path.split("?")[1] ?? "")
        if (params.get("q") === "web") return Promise.resolve([hostOf("host-web")])
        if (params.get("offset")) return Promise.resolve([hostOf("host-100")])
        return Promise.resolve(firstPage)
      }
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const wrapper = mount(TaskNewPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/hosts?limit=100")
    const more = wrapper.find("button.host-load-more")
    expect(more.exists()).toBe(true)
    await more.trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/hosts?limit=100&offset=100")

    await wrapper.find(".host-search input").setValue("web")
    await wrapper.find("button.host-search-button").trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/hosts?q=web&limit=100")
  })
})
