// 文件名: AppLayout.test.ts
// 描述: 主框架导航测试，覆盖平台管理员显示“系统管理”入口、普通用户隐藏
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("vue-router", () => ({
  useRouter: () => ({ push: vi.fn() }),
  useRoute: () => ({ path: "/hosts" }),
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

import { api } from "../api/client"

import AppLayout from "./AppLayout.vue"

// RouterLinkStub 渲染真实 a[href]，便于断言导航入口
const RouterLinkStub = {
  props: ["to"],
  template: `<a :href="to"><slot /></a>`,
}

beforeEach(() => {
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe("AppLayout", () => {
  it("renders CMDB menu with host management submenu", async () => {
    vi.mocked(api.get).mockResolvedValue({
      id: "u-3",
      username: "bob",
      display_name: "Bob",
      is_platform_admin: false,
    })
    const wrapper = mount(AppLayout, {
      global: {
        plugins: [ElementPlus],
        stubs: {
          "router-link": RouterLinkStub,
          "router-view": true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find(".nav-cmdb summary").text()).toBe("CMDB")
    expect(wrapper.find('.nav-cmdb a[href="/hosts"]').text()).toBe("主机管理")
  })

  it("renders admin link for platform admin", async () => {
    vi.mocked(api.get).mockResolvedValue({
      id: "u-1",
      username: "admin",
      display_name: "管理员",
      is_platform_admin: true,
    })
    const wrapper = mount(AppLayout, {
      global: {
        plugins: [ElementPlus],
        stubs: {
          "router-link": RouterLinkStub,
          "router-view": true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('a[href="/admin"]').exists()).toBe(true)
  })

  it("hides admin link for non-admin user", async () => {
    vi.mocked(api.get).mockResolvedValue({
      id: "u-2",
      username: "alice",
      display_name: "Alice",
      is_platform_admin: false,
    })
    const wrapper = mount(AppLayout, {
      global: {
        plugins: [ElementPlus],
        stubs: {
          "router-link": RouterLinkStub,
          "router-view": true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('a[href="/admin"]').exists()).toBe(false)
  })
})
