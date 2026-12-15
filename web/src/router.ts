// 文件名: router.ts
// 描述: 前端路由表，登录页独立，其余页面套用主框架
// 作者: 江超欢
// 创建日期: 2026-12-11
import { createRouter, createWebHistory } from "vue-router"

import AppLayout from "./layouts/AppLayout.vue"
import AdminPage from "./pages/AdminPage.vue"
import AuditPage from "./pages/AuditPage.vue"
import DangerRulesPage from "./pages/DangerRulesPage.vue"
import FilesPage from "./pages/FilesPage.vue"
import HostDetailPage from "./pages/HostDetailPage.vue"
import HostsPage from "./pages/HostsPage.vue"
import LoginPage from "./pages/LoginPage.vue"
import MonitorPage from "./pages/MonitorPage.vue"
import MonitorSourcesPage from "./pages/MonitorSourcesPage.vue"
import ReplayPage from "./pages/ReplayPage.vue"
import SessionsPage from "./pages/SessionsPage.vue"
import SitesPage from "./pages/SitesPage.vue"
import TaskDetailPage from "./pages/TaskDetailPage.vue"
import TaskNewPage from "./pages/TaskNewPage.vue"
import TasksPage from "./pages/TasksPage.vue"
import TerminalPage from "./pages/TerminalPage.vue"

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", component: LoginPage },
    {
      path: "/",
      component: AppLayout,
      children: [
        { path: "", redirect: "/hosts" },
        { path: "hosts", component: HostsPage },
        { path: "hosts/:id", component: HostDetailPage },
        { path: "hosts/:id/terminal", component: TerminalPage },
        { path: "hosts/:id/files", component: FilesPage },
        { path: "sessions", component: SessionsPage },
        { path: "sessions/:id/replay", component: ReplayPage },
        { path: "tasks", component: TasksPage },
        { path: "tasks/new", component: TaskNewPage },
        { path: "tasks/:id", component: TaskDetailPage },
        { path: "monitor", component: MonitorPage },
        { path: "monitor/sources", component: MonitorSourcesPage },
        { path: "settings/danger-rules", component: DangerRulesPage },
        { path: "audit", component: AuditPage },
        { path: "sites", component: SitesPage },
        { path: "admin", component: AdminPage },
      ],
    },
  ],
})

export default router
