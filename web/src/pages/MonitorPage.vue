<!-- 文件名: MonitorPage.vue 描述: 全局告警列表页，支持状态/等级/来源/业务域/主机/关键字筛选、分页、降级源提示与 Zabbix 跳转 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, ref } from "vue"
import { useRoute } from "vue-router"

import { api } from "../api/client"
import { listHosts } from "../api/hosts"
import {
  listMonitorProblems,
  listMonitorSourceOptions,
  type ProblemItem,
  type ProblemQuery,
} from "../api/monitor"

// 告警列表每页数量
const PAGE_SIZE = 50

// Named 业务域/来源/主机下拉选项的通用命名结构
interface Named {
  id: string
  name: string
}

// queryText 把路由查询参数归一化为字符串，数组取首项
function queryText(value: unknown): string {
  if (Array.isArray(value)) {
    return typeof value[0] === "string" ? value[0] : ""
  }
  return typeof value === "string" ? value : ""
}

const route = useRoute()

// 等级选项，对应 Zabbix severity 0–5
const severityOptions = [
  { value: 0, label: "未分类" },
  { value: 1, label: "信息" },
  { value: 2, label: "警告" },
  { value: 3, label: "一般严重" },
  { value: 4, label: "严重" },
  { value: 5, label: "灾难" },
]

const rows = ref<ProblemItem[]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(false)
const degraded = ref<{ id: string; name: string; last_success_at?: string | null }[]>([])
// 筛选状态支持从 URL 查询参数初始化，status 为空表示由后端按默认 status=problem 过滤
const status = ref(queryText(route.query.status))
const severityRaw = queryText(route.query.severity)
const severity = ref<number | undefined>(
  severityRaw !== "" && !Number.isNaN(Number(severityRaw)) ? Number(severityRaw) : undefined,
)
const sourceId = ref(queryText(route.query.source_id))
const domainId = ref(queryText(route.query.domain_id))
const hostId = ref(queryText(route.query.host_id))
const keyword = ref(queryText(route.query.q))
const sourceOptions = ref<Named[]>([])
const domainOptions = ref<Named[]>([])
const hostOptions = ref<Named[]>([])
const hostLoading = ref(false)

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// severityLabel 告警等级文案
function severityLabel(value: number): string {
  return severityOptions.find((item) => item.value === value)?.label ?? String(value)
}

// severityType 告警等级到标签颜色
function severityType(value: number): "info" | "warning" | "danger" {
  if (value >= 4) return "danger"
  if (value >= 2) return "warning"
  return "info"
}

// loadOptions 加载来源/业务域下拉与初始主机候选，失败不阻塞告警列表
async function loadOptions() {
  const [sources, domains] = await Promise.allSettled([
    listMonitorSourceOptions(),
    api.get<Named[]>("/api/domains"),
  ])
  if (sources.status === "fulfilled" && Array.isArray(sources.value)) {
    sourceOptions.value = sources.value
  }
  if (domains.status === "fulfilled" && Array.isArray(domains.value)) {
    domainOptions.value = domains.value
  }
  await searchHosts()
}

// searchHosts 按关键字远程搜索 CoreOps 主机候选
async function searchHosts(keywordText = "") {
  hostLoading.value = true
  try {
    const hosts = await listHosts({ q: keywordText.trim() || undefined, limit: 50 })
    hostOptions.value = hosts.map((host) => ({ id: host.id, name: `${host.name}（${host.address}）` }))
  } catch {
    // 主机选项加载失败只影响下拉候选
  } finally {
    hostLoading.value = false
  }
}

// rowKey 告警行唯一键，不同源可能复用相同 eventid
function rowKey(row: ProblemItem): string {
  return `${row.source_id}-${row.eventid}`
}

// load 按当前筛选与页码拉取告警列表
async function load() {
  loading.value = true
  try {
    const q: ProblemQuery = {
      status: status.value || undefined,
      severity: severity.value,
      source_id: sourceId.value || undefined,
      domain_id: domainId.value || undefined,
      host_id: hostId.value || undefined,
      q: keyword.value.trim() || undefined,
      limit: PAGE_SIZE,
      offset: (page.value - 1) * PAGE_SIZE,
    }
    const data = await listMonitorProblems(q)
    rows.value = data.items ?? []
    total.value = data.total ?? 0
    degraded.value = data.degraded_sources ?? []
  } catch {
    ElMessage.error("加载告警列表失败")
  } finally {
    loading.value = false
  }
}

// search 应用筛选并回到第一页
function search() {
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

onMounted(() => {
  void loadOptions()
  void load()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">监控告警</span>
      </div>

      <el-alert
        v-if="degraded.length"
        class="degraded-alert"
        type="warning"
        show-icon
        :closable="false"
        :title="`部分监控源暂不可用：${degraded.map((item) => item.name).join('、')}`"
      />

      <div class="filters">
        <el-select v-model="status" placeholder="状态（默认未恢复）" clearable class="filter-status">
          <el-option label="未恢复" value="problem" />
          <el-option label="全部" value="all" />
          <el-option label="已恢复" value="resolved" />
        </el-select>
        <el-select v-model="severity" placeholder="等级" clearable class="filter-severity">
          <el-option
            v-for="item in severityOptions"
            :key="item.value"
            :label="`${item.value} ${item.label}`"
            :value="item.value"
          />
        </el-select>
        <el-select v-model="sourceId" placeholder="来源" clearable filterable class="filter-source">
          <el-option v-for="item in sourceOptions" :key="item.id" :label="item.name" :value="item.id" />
        </el-select>
        <el-select v-model="domainId" placeholder="业务域" clearable filterable class="filter-domain">
          <el-option v-for="item in domainOptions" :key="item.id" :label="item.name" :value="item.id" />
        </el-select>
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
        <el-input
          v-model="keyword"
          class="filter-keyword"
          placeholder="搜索问题名"
          clearable
          @keyup.enter="search"
        />
        <el-button type="primary" class="query-button" @click="search">查询</el-button>
      </div>

      <el-table v-loading="loading" :data="rows" :row-key="rowKey" empty-text="暂无告警">
        <el-table-column label="等级" width="130">
          <template #default="{ row }">
            <el-tag :type="severityType(row.severity)" size="small">
              {{ row.severity }} {{ severityLabel(row.severity) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="row.status === 'resolved' ? 'success' : 'danger'" size="small">
              {{ row.status === "resolved" ? "已恢复" : "未恢复" }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="source_name" label="来源" width="150" />
        <el-table-column label="主机" min-width="180">
          <template #default="{ row }">
            <div v-for="(host, idx) in row.hosts" :key="`${host.zabbix_hostid}-${idx}`">
              <router-link v-if="host.host_id" :to="`/hosts/${host.host_id}`">
                {{ host.host_name || host.zabbix_host_name }}
              </router-link>
              <span v-else>{{ host.zabbix_host_name || host.host_name }}</span>
            </div>
            <span v-if="!row.hosts?.length">-</span>
          </template>
        </el-table-column>
        <el-table-column prop="name" label="问题名" min-width="220" />
        <el-table-column label="开始时间" width="190">
          <template #default="{ row }">{{ formatTime(row.started_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="130">
          <template #default="{ row }">
            <a v-if="row.link" :href="row.link" target="_blank" rel="noopener">在 Zabbix 查看</a>
            <span v-else>-</span>
          </template>
        </el-table-column>
      </el-table>

      <div class="pager">
        <el-button class="prev-page" size="small" :disabled="page <= 1" @click="prevPage">上一页</el-button>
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
.degraded-alert {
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
