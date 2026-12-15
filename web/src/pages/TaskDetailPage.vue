<!-- 文件名: TaskDetailPage.vue 描述: 任务详情页，展示进度汇总与逐台结果，按需加载输出并支持重试/回滚 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { computed, reactive, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"

import { ApiError } from "../api/client"
import {
  getTask,
  getTaskOutput,
  retryTask,
  rollbackTask,
  type TaskDetail,
  type TaskOutput,
  type TaskTargetResult,
} from "../api/tasks"

/** 单台目标的输出加载状态 */
interface OutputState {
  loading: boolean
  error: string
  data?: TaskOutput
}

const route = useRoute()
const router = useRouter()
// taskId 随路由参数响应式变化，同一路由记录复用组件时也能切到新任务
const taskId = computed(() => String(route.params.id))

const task = ref<TaskDetail | null>(null)
const loading = ref(false)
const errorText = ref("")
const actionError = ref("")
const actionLoading = ref(false)
// outputs 以 target_id 为键缓存按需加载的输出，避免详情页一次拉全量
const outputs = reactive<Record<string, OutputState>>({})

// isTerminal 任务是否已结束
const isTerminal = computed(() => {
  const status = task.value?.status
  return status !== undefined && status !== "pending" && status !== "running"
})

// canRetryTask 仅 command/deploy 的已结束任务可重试
const canRetryTask = computed(() => {
  const current = task.value
  if (!current || !isTerminal.value) return false
  return current.kind === "command" || current.kind === "deploy"
})

// retryDisabledReason 重试按钮不可用的原因，可用时返回空串
const retryDisabledReason = computed(() => {
  const current = task.value
  if (!current) return "任务未加载"
  if (!isTerminal.value) return "任务尚未结束，暂不能重试"
  if (current.kind !== "command" && current.kind !== "deploy") return "仅命令与文件分发任务支持重试"
  return ""
})

// canRollback 后端详情未返回备份清单字段，仅对已结束的 deploy 任务展示回滚入口，备份存在与过期由后端校验
const canRollback = computed(() => task.value?.kind === "deploy" && isTerminal.value)

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value?: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// shortID 目标列没有名称接口，展示短 ID 并用 title 保留全量
function shortID(id: string): string {
  return id.slice(0, 8)
}

// statusType 任务/目标状态到标签颜色
function statusType(status: string): "success" | "warning" | "danger" | "info" {
  switch (status) {
    case "succeeded":
      return "success"
    case "pending":
    case "running":
      return "warning"
    case "failed":
    case "interrupted":
    case "unauthorized":
      return "danger"
    default:
      return "info"
  }
}

// describeError 把后端状态码映射为用户可读提示
function describeError(err: unknown, badRequestText: string): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 400:
        return badRequestText
      case 403:
        return "无权限执行该操作"
      case 404:
        return "任务不存在或已无权查看"
    }
  }
  return "操作失败，请稍后重试"
}

// load 拉取任务详情；失败时展示错误提示
async function load() {
  loading.value = true
  errorText.value = ""
  try {
    task.value = await getTask(taskId.value)
  } catch {
    errorText.value = "加载任务详情失败"
  } finally {
    loading.value = false
  }
}

// onExpandChange 展开目标行时按需加载输出，已加载或加载中的目标不重复请求
async function onExpandChange(row: TaskTargetResult, expandedRows: TaskTargetResult[]) {
  const expanded = expandedRows.some((item) => item.target_id === row.target_id)
  if (!expanded) return
  const existing = outputs[row.target_id]
  if (existing && (existing.loading || existing.data)) return
  outputs[row.target_id] = { loading: true, error: "" }
  try {
    const data = await getTaskOutput(taskId.value, row.target_id)
    outputs[row.target_id] = { loading: false, error: "", data }
  } catch {
    outputs[row.target_id] = { loading: false, error: "加载目标输出失败" }
  }
}

// retry 生成重试子任务并跳转到新任务详情
async function retry() {
  actionError.value = ""
  actionLoading.value = true
  try {
    const created = await retryTask(taskId.value)
    ElMessage.success("已创建重试任务")
    await router.push(`/tasks/${created.id}`)
  } catch (err) {
    actionError.value = describeError(err, "当前任务没有可重试的失败目标或状态不允许重试")
  } finally {
    actionLoading.value = false
  }
}

// rollback 生成回滚子任务并跳转到新任务详情
async function rollback() {
  actionError.value = ""
  actionLoading.value = true
  try {
    const created = await rollbackTask(taskId.value)
    ElMessage.success("已创建回滚任务")
    await router.push(`/tasks/${created.id}`)
  } catch (err) {
    actionError.value = describeError(err, "没有可回滚的备份或备份已过期")
  } finally {
    actionLoading.value = false
  }
}

// 路由 id 变化时清空旧输出缓存并重新加载；immediate 覆盖首次进入
watch(
  () => route.params.id,
  () => {
    for (const key of Object.keys(outputs)) {
      delete outputs[key]
    }
    actionError.value = ""
    task.value = null
    void load()
  },
  { immediate: true },
)
</script>

<template>
  <div>
    <el-page-header content="任务详情" @back="router.push('/tasks')" />

    <el-card class="card">
      <el-alert v-if="errorText" :title="errorText" type="error" show-icon :closable="false" />
      <el-alert v-if="actionError" :title="actionError" type="error" show-icon :closable="false" class="alert" />

      <template v-if="task">
        <div class="header">
          <div class="summary">
            <span class="title" :title="task.id">{{ shortID(task.id) }}</span>
            <el-tag :type="statusType(task.status)" size="small">{{ task.status }}</el-tag>
            <span class="meta">类型：{{ task.kind }}</span>
            <span class="meta">创建人：<span :title="task.created_by">{{ shortID(task.created_by) }}</span></span>
            <span class="meta">创建时间：{{ formatTime(task.created_at) }}</span>
            <span class="meta">开始：{{ formatTime(task.started_at) }}</span>
            <span class="meta">结束：{{ formatTime(task.finished_at) }}</span>
            <span class="meta">
              策略：分批 {{ task.strategy.batch_size }} / 并发 {{ task.strategy.concurrency }} /
              {{ task.strategy.on_failure === "stop" ? "失败即停" : "失败继续" }} / 超时
              {{ task.strategy.timeout_seconds }}s
            </span>
          </div>
          <div class="actions">
            <el-button @click="load">刷新</el-button>
            <el-button
              v-if="canRollback"
              class="rollback"
              type="warning"
              :loading="actionLoading"
              @click="rollback"
            >
              回滚
            </el-button>
          </div>
        </div>

        <el-table
          v-loading="loading"
          :data="task.targets"
          row-key="target_id"
          empty-text="暂无目标"
          @expand-change="onExpandChange"
        >
          <el-table-column type="expand">
            <template #default="{ row }">
              <div class="output">
                <template v-if="outputs[row.target_id]">
                  <div v-if="outputs[row.target_id].loading">加载输出中…</div>
                  <el-alert
                    v-else-if="outputs[row.target_id].error"
                    :title="outputs[row.target_id].error"
                    type="error"
                    show-icon
                    :closable="false"
                  />
                  <template v-else-if="outputs[row.target_id].data">
                    <el-alert
                      v-if="outputs[row.target_id].data?.truncated"
                      title="输出已截断，仅展示前部内容"
                      type="warning"
                      show-icon
                      :closable="false"
                      class="alert"
                    />
                    <div class="stream-label">stdout</div>
                    <pre class="stream">{{ outputs[row.target_id].data?.stdout || "(空)" }}</pre>
                    <div class="stream-label">stderr</div>
                    <pre class="stream">{{ outputs[row.target_id].data?.stderr || "(空)" }}</pre>
                  </template>
                </template>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="目标" min-width="140">
            <template #default="{ row }">
              <span :title="row.target_id">{{ shortID(row.target_id) }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="account_alias" label="账户别名" width="130" />
          <el-table-column label="状态" width="120">
            <template #default="{ row }">
              <el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="退出码" width="90">
            <template #default="{ row }">{{ row.exit_code ?? "-" }}</template>
          </el-table-column>
          <el-table-column label="耗时" width="100">
            <template #default="{ row }">{{ row.duration_ms }} ms</template>
          </el-table-column>
          <el-table-column label="错误" min-width="160">
            <template #default="{ row }">{{ row.error_message || "-" }}</template>
          </el-table-column>
          <el-table-column label="操作" width="100">
            <template #default="{ row }">
              <el-button
                v-if="row.status === 'failed' || row.status === 'interrupted'"
                class="retry"
                link
                type="primary"
                :disabled="!canRetryTask"
                :loading="actionLoading"
                :title="retryDisabledReason || '重试失败目标'"
                @click="retry"
              >
                重试
              </el-button>
            </template>
          </el-table-column>
        </el-table>
      </template>
    </el-card>
  </div>
</template>

<style scoped>
.card {
  margin-top: 16px;
}
.alert {
  margin-bottom: 12px;
}
.header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}
.title {
  font-size: 16px;
  font-weight: 600;
}
.meta {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.actions {
  display: flex;
  gap: 8px;
  flex-shrink: 0;
}
.output {
  padding: 8px 16px;
}
.stream-label {
  margin: 6px 0 2px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.stream {
  margin: 0;
  padding: 8px;
  background: var(--el-fill-color-light);
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 280px;
  overflow: auto;
}
</style>
