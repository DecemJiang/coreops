// 文件名: FilesPage.test.ts
// 描述: 文件浏览页交互测试，覆盖目录双击只进入一级、文件双击无动作
// 作者: 江超欢
// 创建日期: 2026-12-11
import { flushPromises, mount } from "@vue/test-utils"
import ElementPlus from "element-plus"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("vue-router", () => ({
  useRoute: () => ({ params: { id: "h-1" }, query: { account: "root" } }),
  useRouter: () => ({ push: vi.fn() }),
}))

vi.mock("../api/sftp", () => ({
  listDir: vi.fn(),
  downloadURL: () => "/download",
  uploadFile: vi.fn(),
}))

import { listDir } from "../api/sftp"

import FilesPage from "./FilesPage.vue"

// 测试目录：一个子目录与一个普通文件
const entries = [
  { name: "data", size: 0, is_dir: true, mod_time: "2026-12-11T00:00:00Z" },
  { name: "a.txt", size: 12, is_dir: false, mod_time: "2026-12-11T00:00:00Z" },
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
  vi.mocked(listDir).mockReset().mockResolvedValue(entries)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("FilesPage", () => {
  it("enters a directory exactly one level per double-click", async () => {
    const wrapper = mount(FilesPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const row = wrapper.findAll(".el-table__row")[0]
    // 双击会先产生两次 click，再产生 dblclick；目录名不应额外绑定 click
    await row.find(".name").trigger("click")
    await row.find(".name").trigger("click")
    await row.trigger("dblclick")
    await flushPromises()

    expect(listDir).toHaveBeenCalledTimes(2)
    expect(listDir).toHaveBeenLastCalledWith("h-1", "root", "/data")
    expect(wrapper.text()).toContain("data")
  })

  it("does nothing when double-clicking a file", async () => {
    const wrapper = mount(FilesPage, { global: { plugins: [ElementPlus] } })
    await flushPromises()

    const fileRow = wrapper.findAll(".el-table__row")[1]
    await fileRow.trigger("dblclick")
    await flushPromises()

    expect(listDir).toHaveBeenCalledTimes(1)
    expect(listDir).toHaveBeenLastCalledWith("h-1", "root", "/")
  })
})
