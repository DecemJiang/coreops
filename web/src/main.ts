// 文件名: main.ts
// 描述: 前端入口，装配路由与 Element Plus
// 作者: 江超欢
// 创建日期: 2026-12-11
import ElementPlus from "element-plus"
import "element-plus/dist/index.css"
import { createApp } from "vue"

import App from "./App.vue"
import router from "./router"

createApp(App).use(router).use(ElementPlus).mount("#app")
