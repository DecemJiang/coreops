<!-- 文件名: ReplayPage.vue 描述: 会话录像回放页，用 asciinema-player 播放，403/404 显示提示 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { create, type Player } from "asciinema-player"
import "asciinema-player/dist/bundle/asciinema-player.css"
import { onBeforeUnmount, onMounted, ref } from "vue"
import { useRoute } from "vue-router"

import { ApiError } from "../api/client"
import { listSessions, probeRecording, recordingURL, toSessionRow, type SessionRow } from "../api/sessions"

// PageState 页面状态：先探测录像可读性，再决定挂载播放器还是显示提示
type PageState = "loading" | "ready" | "forbidden" | "missing" | "error"

const route = useRoute()
const sessionID = String(route.params.id)

const state = ref<PageState>("loading")
const session = ref<SessionRow | null>(null)
const container = ref<HTMLElement | null>(null)
let player: Player | null = null

// loadSession 从会话列表里找当前会话元数据；列表有 200 条上限，找不到不阻塞回放
async function loadSession() {
  try {
    const found = (await listSessions()).find((s) => s.id === sessionID)
    session.value = found ? toSessionRow(found) : null
  } catch {
    // 元数据缺失不影响录像本身
  }
}

// mount 探测权限后创建播放器；容器不存在时不挂载，避免空引用
function mount() {
  if (!container.value) {
    return
  }
  player = create(
    { url: recordingURL(sessionID), fetchOpts: { credentials: "include" } },
    container.value,
    { autoPlay: true, fit: "width", controls: true },
  )
}

// load 先按 HEAD 探测，把 403/404 转成提示而不是播放器白屏
async function load() {
  state.value = "loading"
  try {
    await probeRecording(sessionID)
    state.value = "ready"
    mount()
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      state.value = "forbidden"
    } else if (err instanceof ApiError && err.status === 404) {
      state.value = "missing"
    } else {
      state.value = "error"
    }
  }
}

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

onMounted(async () => {
  await Promise.all([loadSession(), load()])
})

onBeforeUnmount(() => {
  player?.dispose()
  player = null
})
</script>

<template>
  <div>
    <el-page-header content="会话回放" @back="$router.push('/sessions')" />

    <el-card v-if="session" class="card">
      <el-descriptions :column="3" border>
        <el-descriptions-item label="开始时间">{{ formatTime(session.started_at) }}</el-descriptions-item>
        <el-descriptions-item label="账户">{{ session.account }}</el-descriptions-item>
        <el-descriptions-item label="时长">{{ session.duration }}</el-descriptions-item>
        <el-descriptions-item label="状态">{{ session.status }}</el-descriptions-item>
        <el-descriptions-item label="用户">{{ session.user_id }}</el-descriptions-item>
        <el-descriptions-item label="主机">
          <router-link :to="`/hosts/${session.host_id}`">{{ session.host_id }}</router-link>
        </el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card class="card">
      <div v-if="state === 'loading'" v-loading="true" class="placeholder">正在加载录像…</div>
      <el-result
        v-else-if="state === 'forbidden'"
        icon="warning"
        title="无权查看该会话录像"
        sub-title="仅会话所有者或拥有 audit:view 权限的用户可回放。"
      />
      <el-result
        v-else-if="state === 'missing'"
        icon="info"
        title="录像不存在"
        sub-title="该会话可能尚未上传录像，或录像已被清理。"
      />
      <el-result v-else-if="state === 'error'" icon="error" title="加载录像失败" sub-title="请稍后重试。">
        <template #extra>
          <el-button type="primary" @click="load">重试</el-button>
        </template>
      </el-result>
      <div v-show="state === 'ready'" ref="container" class="player" />
    </el-card>
  </div>
</template>

<style scoped>
.card {
  margin-top: 16px;
}
.placeholder {
  min-height: 120px;
}
.player {
  width: 100%;
  min-height: 480px;
}
</style>
