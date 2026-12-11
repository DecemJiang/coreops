// 文件名: vite.config.ts
// 描述: 前端构建与测试配置
// 作者: 江超欢
// 创建日期: 2026-12-11
import vue from "@vitejs/plugin-vue"
import { defineConfig } from "vitest/config"

export default defineConfig({
  plugins: [vue()],
  // 开发时把 API 请求（含终端 WebSocket）转发到中心服务，避免跨域
  server: {
    proxy: {
      "/api": { target: "http://localhost:8080", ws: true },
    },
  },
  test: {
    environment: "jsdom",
  },
})
