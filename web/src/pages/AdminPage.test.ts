// 文件名: AdminPage.test.ts
// 描述: 系统管理页测试，覆盖四类数据加载、用户/组/角色/授权创建、撤销授权与无权限提示
// 作者: 江超欢
// 创建日期: 2026-12-15
import { flushPromises, mount, type VueWrapper } from "@vue/test-utils"
import ElementPlus, { ElMessage, ElMessageBox } from "element-plus"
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

import AdminPage from "./AdminPage.vue"

// 测试用户：含当前管理员与普通用户
const users = [
  {
    id: "u-1",
    username: "admin",
    display_name: "管理员",
    source: "local",
    is_platform_admin: true,
    is_active: true,
    created_at: "2026-12-15T00:00:00Z",
  },
  {
    id: "u-2",
    username: "alice",
    display_name: "Alice",
    source: "local",
    is_platform_admin: false,
    is_active: true,
    created_at: "2026-12-15T00:00:00Z",
  },
]

// 测试用户组：运维组包含 alice
const groups = [
  {
    id: "g-1",
    name: "运维组",
    description: "日常运维",
    members: [{ id: "u-2", username: "alice", display_name: "Alice" }],
  },
]

// 测试角色：只读角色
const roles = [
  {
    id: "r-1",
    name: "只读",
    description: "查看权限",
    actions: ["cmdb:read", "monitor:view"],
    created_at: "2026-12-15T00:00:00Z",
    updated_at: "2026-12-15T00:00:00Z",
  },
]

// 测试授权：运维组的全局只读授权
const grants = [
  {
    id: "gr-1",
    subject_type: "group",
    subject_id: "g-1",
    subject_name: "运维组",
    actions: ["cmdb:read"],
    role_id: null,
    role_name: "",
    scope_type: "global",
    scope_ids: [],
    scope_tags: {},
    account_alias: "",
    effect: "allow",
    created_at: "2026-12-15T00:00:00Z",
  },
]

// 测试业务域与主机选项，用于授权范围多选
const domains = [{ id: "dom-1", name: "生产域" }]
const hosts = [
  {
    id: "h-1",
    node_id: "n-1",
    name: "web-1",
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
    created_at: "2026-12-15T00:00:00Z",
    updated_at: "2026-12-15T00:00:00Z",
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

// mountPage 统一挂载系统管理页
function mountPage() {
  return mount(AdminPage, { global: { plugins: [ElementPlus] } })
}

// mockGet 按路径分发管理接口数据，可按 failurePath 模拟单个初始化请求失败
function mockGet(options: { failurePath?: string } = {}) {
  vi.mocked(api.get).mockImplementation((path: string) => {
    if (options.failurePath && path === options.failurePath) {
      return Promise.reject(new ApiError(403))
    }
    if (path === "/api/me") {
      return Promise.resolve({
        id: "u-1",
        username: "admin",
        display_name: "管理员",
        is_platform_admin: true,
      })
    }
    if (path === "/api/users") return Promise.resolve(users)
    if (path === "/api/groups") return Promise.resolve(groups)
    if (path === "/api/roles") return Promise.resolve(roles)
    if (path === "/api/domains") return Promise.resolve(domains)
    if (path === "/api/hosts?limit=500") return Promise.resolve(hosts)
    if (path === "/api/grants/all" || path.startsWith("/api/grants/all?")) {
      return Promise.resolve(grants)
    }
    return Promise.resolve([])
  })
}

// selectByClass 通过自定义类名定位当前页面上的 ElSelect 组件
function selectByClass(wrapper: VueWrapper, className: string) {
  const comp = wrapper
    .findAllComponents({ name: "ElSelect" })
    .find((c) => c.classes().includes(className))
  if (!comp) throw new Error(`未找到下拉组件 ${className}`)
  return comp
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

describe("AdminPage", () => {
  it("loads users groups roles grants and switches tabs", async () => {
    mockGet()
    const wrapper = mountPage()
    await flushPromises()

    const paths = vi.mocked(api.get).mock.calls.map(([path]) => String(path))
    expect(paths).toContain("/api/users")
    expect(paths).toContain("/api/groups")
    expect(paths).toContain("/api/roles")
    expect(paths).toContain("/api/grants/all")

    const tabs = wrapper.findAll(".el-tabs__item")
    expect(tabs.map((t) => t.text())).toEqual(["用户", "用户组", "角色", "授权"])

    expect(wrapper.text()).toContain("admin")
    await tabs[1]!.trigger("click")
    await flushPromises()
    expect(wrapper.find(".el-tabs__item.is-active").text()).toBe("用户组")
    expect(wrapper.text()).toContain("运维组")

    await tabs[2]!.trigger("click")
    await flushPromises()
    expect(wrapper.find(".el-tabs__item.is-active").text()).toBe("角色")
    expect(wrapper.text()).toContain("只读")

    await tabs[3]!.trigger("click")
    await flushPromises()
    expect(wrapper.find(".el-tabs__item.is-active").text()).toBe("授权")
    expect(wrapper.text()).toContain("gr-1")
  })

  it("creates user and reloads list", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue(users[1])
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".add-user").trigger("click")
    await flushPromises()
    await wrapper.find(".user-username input").setValue("  bob  ")
    await wrapper.find(".user-display-name input").setValue(" Bob ")
    await wrapper.find(".user-password input").setValue("Password123")
    await wrapper.find(".submit-user").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/users", {
      username: "bob",
      display_name: "Bob",
      password: "Password123",
      is_platform_admin: false,
    })
    const userCalls = vi.mocked(api.get).mock.calls.filter(([path]) => path === "/api/users")
    expect(userCalls.length).toBeGreaterThanOrEqual(2)
  })

  it("creates group and role", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({})
    const wrapper = mountPage()
    await flushPromises()

    // 用户组页签创建
    await wrapper.findAll(".el-tabs__item")[1]!.trigger("click")
    await wrapper.find(".add-group").trigger("click")
    await flushPromises()
    await wrapper.find(".group-name input").setValue("网络组")
    await wrapper.find(".submit-group").trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith("/api/groups", {
      name: "网络组",
      description: "",
      member_ids: [],
    })

    // 角色页签创建并勾选动作
    await wrapper.findAll(".el-tabs__item")[2]!.trigger("click")
    await wrapper.find(".add-role").trigger("click")
    await flushPromises()
    await wrapper.find(".role-name input").setValue("终端角色")
    await wrapper.find(".role-action-host-terminal input").setValue(true)
    await wrapper.find(".submit-role").trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith("/api/roles", {
      name: "终端角色",
      description: "",
      actions: ["host:terminal"],
    })
  })

  it("resets password and clears plaintext from form", async () => {
    mockGet()
    vi.mocked(api.put).mockResolvedValue(undefined)
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".reset-password").trigger("click")
    await flushPromises()
    await wrapper.find(".reset-password-input input").setValue("NewPassword123")
    await wrapper.find(".submit-reset-password").trigger("click")
    await flushPromises()

    expect(api.put).toHaveBeenCalledWith("/api/users/u-1/password", {
      password: "NewPassword123",
    })
    const input = wrapper.find(".reset-password-input input").element as HTMLInputElement
    expect(input.value).toBe("")
    expect(wrapper.html()).not.toContain("NewPassword123")
  })

  it("creates group grant and revokes after confirm", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({})
    vi.mocked(api.del).mockResolvedValue(undefined)
    vi.spyOn(ElMessageBox, "confirm").mockResolvedValue("confirm" as never)
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.findAll(".el-tabs__item")[3]!.trigger("click")
    await wrapper.find(".add-grant").trigger("click")
    await flushPromises()

    selectByClass(wrapper, "grant-subject-type").vm.$emit("update:modelValue", "group")
    await flushPromises()
    selectByClass(wrapper, "grant-subject").vm.$emit("update:modelValue", "g-1")
    selectByClass(wrapper, "grant-role").vm.$emit("update:modelValue", "r-1")
    selectByClass(wrapper, "grant-scope-type").vm.$emit("update:modelValue", "global")
    await flushPromises()
    await wrapper.find(".submit-grant").trigger("click")
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith("/api/grants", {
      subject_type: "group",
      subject_id: "g-1",
      actions: [],
      role_id: "r-1",
      scope_type: "global",
      scope_ids: [],
      scope_tags: {},
      account_alias: "",
      effect: "allow",
    })

    const grantCalls = vi.mocked(api.get).mock.calls.filter(([path]) => path === "/api/grants/all")
    expect(grantCalls.length).toBeGreaterThanOrEqual(2)

    await wrapper.find(".revoke-grant").trigger("click")
    await flushPromises()
    expect(ElMessageBox.confirm).toHaveBeenCalled()
    expect(api.del).toHaveBeenCalledWith("/api/grants/gr-1")
  })

  it("shows backend 400 message in form error", async () => {
    mockGet()
    vi.mocked(api.put).mockRejectedValue(new ApiError(400, "密码长度须为 8-72 字节"))
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.find(".reset-password").trigger("click")
    await flushPromises()
    await wrapper.find(".reset-password-input input").setValue("short")
    await wrapper.find(".submit-reset-password").trigger("click")
    await flushPromises()

    expect(wrapper.text()).toContain("密码长度须为 8-72 字节")
    expect(wrapper.text()).toContain("重置密码失败")
  })

  it("shows backend 409 message when deleting referenced role", async () => {
    mockGet()
    vi.mocked(api.del).mockRejectedValue(new ApiError(409, "角色仍被授权引用"))
    const errorSpy = vi.spyOn(ElMessage, "error").mockImplementation((() => undefined) as never)
    vi.spyOn(ElMessageBox, "confirm").mockResolvedValue("confirm" as never)
    const wrapper = mountPage()
    await flushPromises()

    await wrapper.findAll(".el-tabs__item")[2]!.trigger("click")
    await wrapper.find(".delete-role").trigger("click")
    await flushPromises()

    expect(api.del).toHaveBeenCalledWith("/api/roles/r-1")
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining("角色仍被授权引用"))
  })

  it("loads host and domain options for grant scope selection", async () => {
    mockGet()
    vi.mocked(api.post).mockResolvedValue({})
    const wrapper = mountPage()
    await flushPromises()

    const paths = vi.mocked(api.get).mock.calls.map(([path]) => String(path))
    expect(paths).toContain("/api/domains")
    expect(paths).toContain("/api/hosts?limit=500")

    await wrapper.findAll(".el-tabs__item")[3]!.trigger("click")
    await wrapper.find(".add-grant").trigger("click")
    await flushPromises()

    selectByClass(wrapper, "grant-subject-type").vm.$emit("update:modelValue", "user")
    await flushPromises()
    selectByClass(wrapper, "grant-subject").vm.$emit("update:modelValue", "u-2")
    selectByClass(wrapper, "grant-role").vm.$emit("update:modelValue", "r-1")

    // 业务域范围：选项来自 /api/domains，提交业务域 ID
    selectByClass(wrapper, "grant-scope-type").vm.$emit("update:modelValue", "domain")
    await flushPromises()
    const domainSelect = selectByClass(wrapper, "grant-scope-ids")
    const domainLabels = domainSelect
      .findAllComponents({ name: "ElOption" })
      .map((c) => c.props("label"))
    expect(domainLabels).toContain("生产域")
    domainSelect.vm.$emit("update:modelValue", ["dom-1"])
    await flushPromises()
    await wrapper.find(".submit-grant").trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenLastCalledWith(
      "/api/grants",
      expect.objectContaining({
        subject_type: "user",
        subject_id: "u-2",
        scope_type: "domain",
        scope_ids: ["dom-1"],
      }),
    )

    // 主机范围：选项来自主机列表，展示主机名与地址，提交主机 ID
    await wrapper.find(".add-grant").trigger("click")
    await flushPromises()
    selectByClass(wrapper, "grant-subject-type").vm.$emit("update:modelValue", "group")
    await flushPromises()
    selectByClass(wrapper, "grant-subject").vm.$emit("update:modelValue", "g-1")
    selectByClass(wrapper, "grant-role").vm.$emit("update:modelValue", "r-1")
    selectByClass(wrapper, "grant-scope-type").vm.$emit("update:modelValue", "host")
    await flushPromises()
    const hostSelect = selectByClass(wrapper, "grant-scope-ids")
    const hostLabels = hostSelect.findAllComponents({ name: "ElOption" }).map((c) => c.props("label"))
    expect(hostLabels).toContain("web-1（10.0.0.1）")
    hostSelect.vm.$emit("update:modelValue", ["h-1"])
    await flushPromises()
    await wrapper.find(".submit-grant").trigger("click")
    await flushPromises()
    expect(api.post).toHaveBeenLastCalledWith(
      "/api/grants",
      expect.objectContaining({
        subject_type: "group",
        subject_id: "g-1",
        scope_type: "host",
        scope_ids: ["h-1"],
      }),
    )
  })

  it.each(["/api/users", "/api/groups", "/api/roles", "/api/grants/all"])(
    "shows permission error without crashing when %s returns 403",
    async (path) => {
      mockGet({ failurePath: path })
      const wrapper = mountPage()
      await flushPromises()

      expect(wrapper.find(".admin-error").exists()).toBe(true)
      expect(wrapper.text()).toContain("无权限")
    },
  )
})
