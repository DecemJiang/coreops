<!-- 文件名: TerminalPage.vue 描述: 浏览器终端页，xterm 渲染并转发键盘输入与窗口尺寸 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { FitAddon } from "@xterm/addon-fit"
import { Terminal } from "@xterm/xterm"
import "@xterm/xterm/css/xterm.css"
import { ElMessage } from "element-plus"
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { useRoute, useRouter } from "vue-router"

import { TerminalSocket, type DangerEvent } from "../terminal/socket"

const route = useRoute()
const router = useRouter()
const hostId = String(route.params.id)
const account = String(route.query.account ?? "")

const container = ref<HTMLElement | null>(null)
const errorCode = ref("")
const dangerVisible = ref(false)
const danger = ref<DangerEvent | null>(null)

// errorMessages 错误码到用户可读提示的映射；未知错误码原样展示
const errorMessages: Record<string, string> = {
  node_offline: "控制节点离线，无法建立终端",
  connection_error: "终端连接失败",
  connection_closed: "终端连接已断开",
  terminal_exit: "终端已退出",
  missing_account: "缺少账户参数，无法打开终端",
}
const errorText = computed(() => (errorCode.value ? errorMessages[errorCode.value] ?? `终端出错：${errorCode.value}` : ""))

let socket: TerminalSocket | null = null
let terminal: Terminal | null = null
let fitAddon: FitAddon | null = null
let observer: ResizeObserver | null = null
// fitFrame 合并连续的尺寸变化，避免拖拽窗口时每像素都 fit 并发送 resize
let fitFrame = 0

// socketURL 按当前页面地址拼出同源 WebSocket 地址；会话 Cookie 由浏览器自动携带
function socketURL(cols: number, rows: number): string {
  const scheme = window.location.protocol === "https:" ? "wss" : "ws"
  const params = new URLSearchParams({ account, cols: String(cols), rows: String(rows) })
  return `${scheme}://${window.location.host}/api/hosts/${encodeURIComponent(hostId)}/terminal?${params}`
}

// showError 展示错误并禁用键盘输入，已建立的连接由 TerminalSocket 自行断开
function showError(code: string): void {
  errorCode.value = code
  if (terminal) {
    terminal.options.disableStdin = true
  }
}

// handleDanger 处理危险命令事件：block 提示警告，confirm 弹窗并禁用键盘输入
function handleDanger(event: DangerEvent): void {
  if (event.action === "block") {
    ElMessage.warning(`已阻断危险命令：${event.ruleName}`)
    return
  }
  if (!event.requestId) {
    return
  }
  danger.value = event
  dangerVisible.value = true
  if (terminal) {
    terminal.options.disableStdin = true
  }
}

// closeDanger 关闭确认弹窗并恢复终端输入，终端已出错时保持禁用
function closeDanger(): void {
  dangerVisible.value = false
  danger.value = null
  if (terminal && !errorCode.value) {
    terminal.options.disableStdin = false
  }
}

// respondDanger 发送确认结果并关闭弹窗
function respondDanger(approve: boolean): void {
  const requestId = danger.value?.requestId
  if (!requestId) {
    return
  }
  socket?.confirmDanger(requestId, approve)
  closeDanger()
}

onMounted(() => {
  const el = container.value
  if (!el) {
    return
  }
  if (!account) {
    errorCode.value = "missing_account"
    return
  }

  terminal = new Terminal({ cursorBlink: true, fontSize: 14 })
  fitAddon = new FitAddon()
  terminal.loadAddon(fitAddon)
  terminal.open(el)
  fitAddon.fit()

  socket = new TerminalSocket(socketURL(terminal.cols, terminal.rows))
  socket.onData((data) => terminal?.write(data))
  socket.onError(showError)
  socket.onDanger(handleDanger)
  socket.onDangerExpired((requestId) => {
    if (danger.value?.requestId === requestId) {
      closeDanger()
    }
  })
  socket.onNotice((notice) => ElMessage.error(notice.message))
  terminal.onData((data) => socket?.send(data))
  // 尺寸变化（窗口或容器）都同步给节点，fit 后会触发该回调
  terminal.onResize(({ cols, rows }) => socket?.resize(cols, rows))

  observer = new ResizeObserver(() => {
    cancelAnimationFrame(fitFrame)
    fitFrame = requestAnimationFrame(() => fitAddon?.fit())
  })
  observer.observe(el)
  terminal.focus()
})

onBeforeUnmount(() => {
  cancelAnimationFrame(fitFrame)
  observer?.disconnect()
  socket?.close()
  terminal?.dispose()
})
</script>

<template>
  <div class="terminal-page">
    <el-page-header content="终端" @back="router.back()" />
    <el-alert v-if="errorText" :title="errorText" type="error" :closable="false" show-icon class="alert" />
    <div ref="container" class="terminal" />
    <el-dialog
      v-model="dangerVisible"
      title="危险命令确认"
      width="420px"
      :show-close="false"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
    >
      <template v-if="danger">
        <p class="danger-rule">规则：{{ danger.ruleName }}</p>
        <p class="danger-desc">{{ danger.description }}</p>
      </template>
      <template #footer>
        <el-button class="danger-cancel" @click="respondDanger(false)">取消</el-button>
        <el-button type="danger" class="danger-approve" @click="respondDanger(true)">执行</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.terminal {
  height: calc(100vh - 200px);
  min-height: 320px;
  margin-top: 12px;
  padding: 4px;
  background: #000;
}
.alert {
  margin-top: 12px;
}
</style>
