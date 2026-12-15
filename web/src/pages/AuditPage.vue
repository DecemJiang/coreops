<!-- 文件名: AuditPage.vue 描述: 审计日志查询/导出/验链页，支持时间/动作/用户/主机筛选与分页 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, ref } from "vue"

import {
  exportAudit,
  listAuditLogs,
  verifyAuditChain,
  type AuditLogItem,
  type AuditQuery,
} from "../api/audit"
import { ApiError } from "../api/client"
import { listHosts } from "../api/hosts"

// 每页条数与后端默认上限无关，页面固定 20 条
const PAGE_SIZE = 20

// Named 主机下拉选项结构
interface Named {
  id: string
  name: string
}

const rows = ref<AuditLogItem[]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(false)
const forbidden = ref(false)

// 筛选状态：时间范围使用 Date[]，其余为原始输入
const timeRange = ref<[Date, Date] | null>(null)
const action = ref("")
const actor = ref("")
const hostId = ref("")
const hostOptions = ref<Named[]>([])
const hostLoading = ref(false)

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// actorLabel 操作人优先显示用户名，缺省回退 actor_id
function actorLabel(row: AuditLogItem): string {
  return row.actor_username || row.actor_id || "-"
}

// targetLabel 目标展示为 target_type:target_id
function targetLabel(row: AuditLogItem): string {
  return `${row.target_type}:${row.target_id}`
}

// detailText 把详情对象序列化为紧凑 JSON 文本
function detailText(row: AuditLogItem): string {
  try {
    return JSON.stringify(row.detail ?? {})
  } catch {
    return ""
  }
}

// searchHosts 按关键字远程搜索 CoreOps 主机候选，失败只影响下拉
async function searchHosts(keyword = "") {
  hostLoading.value = true
  try {
    const hosts = await listHosts({ q: keyword.trim() || undefined, limit: 50 })
    hostOptions.value = hosts.map((host) => ({ id: host.id, name: host.name }))
  } catch {
    // 主机候选加载失败不阻塞审计列表
  } finally {
    hostLoading.value = false
  }
}

// currentFilters 组装当前过滤条件（不含分页），供查询与导出共用
function currentFilters(): AuditQuery {
  const query: AuditQuery = {}
  if (timeRange.value && timeRange.value.length === 2) {
    const [start, end] = timeRange.value
    if (start && end) {
      query.from = new Date(start).toISOString()
      query.to = new Date(end).toISOString()
    }
  }
  if (action.value.trim()) query.action = action.value.trim()
  if (actor.value.trim()) query.actor = actor.value.trim()
  if (hostId.value) query.host_id = hostId.value
  return query
}

// load 按当前筛选与页码拉取审计列表
async function load() {
  loading.value = true
  forbidden.value = false
  try {
    const data = await listAuditLogs({
      ...currentFilters(),
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE,
    })
    rows.value = data.items ?? []
    total.value = data.total ?? 0
  } catch (err) {
    rows.value = []
    total.value = 0
    if (err instanceof ApiError && err.status === 403) {
      forbidden.value = true
    } else {
      ElMessage.error("加载审计日志失败")
    }
  } finally {
    loading.value = false
  }
}

// search 应用筛选并回到第一页
function search() {
  page.value = 1
  void load()
}

// reset 清空全部筛选条件并重新查询
function reset() {
  timeRange.value = null
  action.value = ""
  actor.value = ""
  hostId.value = ""
  page.value = 1
  void load()
}

// prevPage 切到上一页并加载
function prevPage() {
  if (page.value <= 1) return
  page.value--
  void load()
}

// nextPage 切到下一页并加载
function nextPage() {
  if (page.value * PAGE_SIZE >= total.value) return
  page.value++
  void load()
}

// triggerDownload 用临时 a 标签触发浏览器下载并释放对象 URL
function triggerDownload(blob: Blob, filename: string) {
  // shortcut: 导出整包进内存，超大审计区间需改流式下载时升级
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

// download 按当前筛选导出 JSONL/CSV
async function download(format: "jsonl" | "csv") {
  try {
    const blob = await exportAudit(format, currentFilters())
    triggerDownload(blob, `audit.${format}`)
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      forbidden.value = true
      ElMessage.error("无权限导出审计日志")
    } else {
      ElMessage.error("导出审计日志失败")
    }
  }
}

// verify 触发整链校验并按结果提示
async function verify() {
  try {
    const result = await verifyAuditChain()
    if (result.ok) {
      ElMessage.success("审计链校验通过")
    } else {
      ElMessage.error(result.message || "审计链校验失败")
    }
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      forbidden.value = true
      ElMessage.error("无权限校验审计链")
    } else {
      ElMessage.error("校验审计链失败")
    }
  }
}

onMounted(() => {
  void searchHosts()
  void load()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">审计日志</span>
        <div class="actions">
          <el-button class="export-jsonl" @click="download('jsonl')">导出 JSONL</el-button>
          <el-button class="export-csv" @click="download('csv')">导出 CSV</el-button>
          <el-button type="primary" class="verify-chain" @click="verify">验链</el-button>
        </div>
      </div>

      <el-alert
        v-if="forbidden"
        class="forbidden-alert"
        type="error"
        show-icon
        :closable="false"
        title="无权限查看审计日志，请联系管理员授予全局审计权限"
      />

      <div class="filters">
        <el-date-picker
          v-model="timeRange"
          type="datetimerange"
          range-separator="至"
          start-placeholder="开始时间"
          end-placeholder="结束时间"
          class="filter-time"
        />
        <el-input
          v-model="action"
          class="filter-action"
          placeholder="动作（如 audit.export）"
          clearable
          @keyup.enter="search"
        />
        <el-input
          v-model="actor"
          class="filter-actor"
          placeholder="用户名"
          clearable
          @keyup.enter="search"
        />
        <el-select
          v-model="hostId"
          placeholder="主机"
          clearable
          filterable
          remote
          :remote-method="searchHosts"
          :loading="hostLoading"
          class="filter-host"
        >
          <el-option v-for="item in hostOptions" :key="item.id" :label="item.name" :value="item.id" />
        </el-select>
        <el-button type="primary" class="query-button" @click="search">查询</el-button>
        <el-button class="reset-button" @click="reset">重置</el-button>
      </div>

      <el-table v-loading="loading" :data="rows" row-key="id" empty-text="暂无审计记录">
        <el-table-column label="时间" width="190">
          <template #default="{ row }">{{ formatTime(row.ts) }}</template>
        </el-table-column>
        <el-table-column label="操作人" width="140">
          <template #default="{ row }">{{ actorLabel(row) }}</template>
        </el-table-column>
        <el-table-column prop="action" label="动作" min-width="180" />
        <el-table-column label="目标" min-width="160">
          <template #default="{ row }">{{ targetLabel(row) }}</template>
        </el-table-column>
        <el-table-column label="详情" min-width="260" show-overflow-tooltip>
          <template #default="{ row }">{{ detailText(row) }}</template>
        </el-table-column>
      </el-table>

      <div class="pager">
        <el-button class="prev-page" size="small" :disabled="page <= 1" @click="prevPage">
          上一页
        </el-button>
        <span class="page-no">第 {{ page }} 页</span>
        <span class="page-total">共 {{ total }} 条</span>
        <el-button
          class="next-page"
          size="small"
          :disabled="page * PAGE_SIZE >= total"
          @click="nextPage"
        >
          下一页
        </el-button>
      </div>
    </el-card>
  </div>
</template>

<style scoped>
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.title {
  font-size: 16px;
  font-weight: 600;
}
.actions {
  display: flex;
  gap: 8px;
}
.forbidden-alert {
  margin-bottom: 12px;
}
.filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 12px;
}
.page-no,
.page-total {
  color: var(--el-text-color-secondary);
}
</style>
