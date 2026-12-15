<!-- 文件名: AppLayout.vue 描述: 主框架，顶部展示当前用户并提供登出 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { api } from "../api/client"

// meResponse 与后端 /api/me 返回结构对应
interface MeResponse {
  username: string
  display_name: string
  is_platform_admin?: boolean
}

const router = useRouter()
const me = ref<MeResponse | null>(null)

onMounted(async () => {
  try {
    me.value = await api.get<MeResponse>("/api/me")
  } catch {
    // 401 已由客户端跳转登录页；其余错误忽略，避免未处理的 Promise 拒绝
  }
})

// logout 清除会话后回到登录页
async function logout() {
  await api.post("/api/logout")
  await router.push("/login")
}
</script>

<template>
  <el-container class="layout">
    <el-header class="header">
      <span class="title">CoreOps</span>
      <nav class="nav">
        <router-link to="/hosts">主机</router-link>
        <router-link to="/sites">站点管理</router-link>
        <router-link to="/sessions">会话录像</router-link>
        <router-link to="/tasks">批量任务</router-link>
        <router-link to="/monitor">监控告警</router-link>
        <router-link to="/monitor/sources">监控源</router-link>
        <router-link to="/settings/danger-rules">危险命令规则</router-link>
        <router-link to="/audit">审计日志</router-link>
        <router-link v-if="me?.is_platform_admin" to="/admin">系统管理</router-link>
      </nav>
      <div class="user">
        <span v-if="me">{{ me.display_name || me.username }}</span>
        <el-button link type="primary" @click="logout">登出</el-button>
      </div>
    </el-header>
    <el-main>
      <router-view />
    </el-main>
  </el-container>
</template>

<style scoped>
.layout {
  min-height: 100vh;
}
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--el-border-color-light);
}
.title {
  font-size: 18px;
  font-weight: 600;
}
.nav {
  display: flex;
  gap: 20px;
  flex: 1;
  margin-left: 32px;
}
.nav a {
  color: var(--el-text-color-regular);
  text-decoration: none;
}
.nav a.router-link-active {
  color: var(--el-color-primary);
  font-weight: 600;
}
.user {
  display: flex;
  align-items: center;
  gap: 12px;
}
</style>
