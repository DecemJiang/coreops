// 文件名: MonitorPage.test.ts
// 描述: 全局告警列表页交互测试，覆盖渲染、筛选分页查询参数与失败处理
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus, { ElMessage } from "element-plus"
import { defineComponent, h } from "vue"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

// routeQuery 保存当前测试的路由查询参数，供页面初始化筛选用
const routeQuery = vi.hoisted(() => ({} as Record<string, string>))

vi.mock("vue-router", () => ({
  useRoute: () => ({ query: routeQuery }),
}))

// RouterLinkStub 模拟 router-link 渲染为真实 <a>，便于断言主机链接
const RouterLinkStub = defineComponent({
  props: { to: { type: [String, Object], required: true } },
  setup(props, { slots }) {
    return () => h("a", { href: typeof props.to === "string" ? props.to : "#" }, slots.default?.())
  },
})

// mountPage 统一挂载页面并注册 router-link 桩
function mountPage() {
  return mount(MonitorPage, {
    global: { plugins: [ElementPlus], components: { RouterLink: RouterLinkStub } },
  })
}

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>()
  return {
    ...actual,
    api: {
      ...actual.api,
      get: vi.fn(),
    },
  }
})

import { api } from "../api/client"

import MonitorPage from "./MonitorPage.vue"

// 一页告警数据，覆盖已映射主机、未映射主机、外链与降级源
const pageData = {
  items: [
    {
      source_id: "s-1",
      source_name: "机房 A Zabbix",
      eventid: "e-1",
      triggerid: "tr-1",
      name: "CPU 使用率过高",
      severity: 4,
      status: "problem",
      started_at: "2026-12-15T10:00:00Z",
      resolved_at: null,
      acknowledged: false,
      link: "http://zabbix/tr_events.php?triggerid=tr-1&eventid=e-1",
      hosts: [
        {
          host_id: "h-1",
          host_name: "web-01",
          domain_id: "d-1",
          zabbix_hostid: "10001",
          zabbix_host_name: "web-01-zabbix",
        },
        {
          host_id: null,
          host_name: "",
          domain_id: null,
          zabbix_hostid: "10002",
          zabbix_host_name: "db-01-zabbix",
        },
      ],
    },
  ],
  total: 1,
  degraded_sources: [{ id: "s-2", name: "机房 B Zabbix", last_success_at: "2026-12-15T09:00:00Z" }],
}

// emptyPage 无数据空页响应
const emptyPage = { items: [], total: 0, degraded_sources: [] }

// 筛选下拉选项数据
const sourceOptions = [{ id: "s-1", name: "机房 A Zabbix" }]
const domainOptions = [{ id: "d-1", name: "核心业务" }]
const hostOptions = [{ id: "h-1", name: "web-01", address: "10.0.0.1" }]

// mockGet 按路径分发告警列表与筛选下拉所需的 GET 请求
function mockGet(problemResponse: unknown = pageData) {
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (path.startsWith("/api/monitor/problems")) return Promise.resolve(problemResponse)
    if (path === "/api/monitor/sources/options") return Promise.resolve(sourceOptions)
    if (path === "/api/domains") return Promise.resolve(domainOptions)
    if (path.startsWith("/api/hosts")) return Promise.resolve(hostOptions)
    return Promise.reject(new Error(`unexpected ${path}`))
  })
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
  vi.mocked(api.get).mockReset()
  for (const key of Object.keys(routeQuery)) {
    delete routeQuery[key]
  }
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe("MonitorPage", () => {
  it("renders problems and links", async () => {
    mockGet(pageData)
    const wrapper = mountPage()
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith("/api/monitor/problems?limit=50&offset=0")
    const text = wrapper.text()
    expect(text).toContain("CPU 使用率过高")
    expect(text).toContain("机房 A Zabbix")
    expect(text).toContain("4")

    const hostLink = wrapper.find('a[href="/hosts/h-1"]')
    expect(hostLink.exists()).toBe(true)
    expect(hostLink.text()).toBe("web-01")
    // 未映射主机只显示 Zabbix 名，不生成 CoreOps 主机链接
    expect(wrapper.text()).toContain("db-01-zabbix")
    const hostLinks = wrapper.findAll('a[href^="/hosts/"]')
    expect(hostLinks).toHaveLength(1)

    const external = wrapper.find('a[href="http://zabbix/tr_events.php?triggerid=tr-1&eventid=e-1"]')
    expect(external.exists()).toBe(true)
    expect(external.attributes("target")).toBe("_blank")
    expect(external.attributes("rel")).toBe("noopener")

    expect(text).toContain("部分监控源暂不可用")
    expect(text).toContain("机房 B Zabbix")
  })

  it("filters and pagination send query params", async () => {
    mockGet({ ...pageData, total: 120 })
    const wrapper = mountPage()
    await flushPromises()

    // 点下一页：offset 变为 50
    const next = wrapper.find("button.next-page")
    expect(next.attributes("disabled")).toBeUndefined()
    await next.trigger("click")
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith("/api/monitor/problems?limit=50&offset=50")

    // 修改状态、等级、来源、业务域、主机、关键词并点击查询，offset 重置为 0
    const selects = wrapper.findAllComponents({ name: "ElSelect" })
    expect(selects.length).toBe(5)
    await selects[0].vm.$emit("update:modelValue", "resolved")
    await selects[1].vm.$emit("update:modelValue", 4)
    await selects[2].vm.$emit("update:modelValue", "s-1")
    await selects[3].vm.$emit("update:modelValue", "d-1")
    await selects[4].vm.$emit("update:modelValue", "h-1")
    await wrapper.find(".filter-keyword input").setValue("db")
    await flushPromises()
    await wrapper.find("button.query-button").trigger("click")
    await flushPromises()

    expect(api.get).toHaveBeenLastCalledWith(
      "/api/monitor/problems?status=resolved&severity=4&source_id=s-1&domain_id=d-1&host_id=h-1&q=db&limit=50&offset=0",
    )
    expect(wrapper.text()).toContain("共 120 条")
  })

  it("initializes filters from route query", async () => {
    Object.assign(routeQuery, {
      status: "resolved",
      severity: "3",
      source_id: "s-1",
      domain_id: "d-1",
      host_id: "h-1",
      q: "cpu",
    })
    mockGet(pageData)
    mountPage()
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith(
      "/api/monitor/problems?status=resolved&severity=3&source_id=s-1&domain_id=d-1&host_id=h-1&q=cpu&limit=50&offset=0",
    )
  })

  it("handles error without crash", async () => {
    const errorSpy = vi.spyOn(ElMessage, "error").mockImplementation(() => ({ close: vi.fn() }) as never)
    vi.mocked(api.get).mockImplementation((path: string) => {
      if (path.startsWith("/api/monitor/problems")) return Promise.reject(new Error("network down"))
      if (path === "/api/monitor/sources/options") return Promise.resolve(sourceOptions)
      if (path === "/api/domains") return Promise.resolve(domainOptions)
      if (path.startsWith("/api/hosts")) return Promise.resolve(hostOptions)
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    let wrapper: ReturnType<typeof mount> | undefined
    expect(() => {
      wrapper = mountPage()
    }).not.toThrow()
    await flushPromises()

    expect(errorSpy).toHaveBeenCalled()
    expect(wrapper?.findAll(".el-table__row")).toHaveLength(0)
  })

  it("renders empty state and disables paging", async () => {
    mockGet(emptyPage)
    const wrapper = mountPage()
    await flushPromises()

    expect(wrapper.text()).toContain("暂无告警")
    expect(wrapper.find("button.prev-page").attributes("disabled")).toBeDefined()
    expect(wrapper.find("button.next-page").attributes("disabled")).toBeDefined()
  })
})
