<!-- 文件名: SessionsPage.vue 描述: 会话录像列表页，展示终端会话元数据并进入回放 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { computed, onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { listHosts, type Host } from "../api/hosts"
import { listSessions, toSessionRow, type SessionRow } from "../api/sessions"

const router = useRouter()
const rows = ref<SessionRow[]>([])
const hostNames = ref<Record<string, string>>({})
const loading = ref(false)
const error = ref("")
const page = ref(1)
const pageSize = 20

// 后端一次最多返回 200 条，分页在浏览器侧完成
const pagedRows = computed(() => rows.value.slice((page.value - 1) * pageSize, page.value * pageSize))

// load 拉取会话列表；失败时保留错误提示而不是空白表格
async function load() {
  loading.value = true
  error.value = ""
  try {
    rows.value = (await listSessions()).map(toSessionRow)
  } catch {
    error.value = "加载会话列表失败"
  } finally {
    loading.value = false
  }
}

// loadHostNames 把主机 ID 渲染成名称，失败时回退展示短 ID
async function loadHostNames() {
  try {
    const hosts = await listHosts()
    hostNames.value = Object.fromEntries(hosts.map((h: Host) => [h.id, h.name]))
  } catch {
    // 名称缺失不影响列表展示
  }
}

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// hostLabel 主机名称优先，缺失时用短 ID
function hostLabel(id: string): string {
  return hostNames.value[id] ?? id.slice(0, 8)
}

// shortID 用户列没有名称接口，展示短 ID 并用 title 保留全量
function shortID(id: string): string {
  return id.slice(0, 8)
}

// statusType 会话状态到标签颜色
function statusType(status: string): "success" | "warning" | "danger" {
  if (status === "active") return "warning"
  if (status === "error") return "danger"
  return "success"
}

// replay 进入回放页
function replay(row: SessionRow) {
  void router.push(`/sessions/${row.id}/replay`)
}

onMounted(() => {
  void load()
  void loadHostNames()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">会话录像</span>
        <el-button @click="load">刷新</el-button>
      </div>

      <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" />

      <el-table v-else v-loading="loading" :data="pagedRows" row-key="id">
        <el-table-column label="开始时间" width="180">
          <template #default="{ row }">{{ formatTime(row.started_at) }}</template>
        </el-table-column>
        <el-table-column label="用户" width="120">
          <template #default="{ row }">
            <span :title="row.user_id">{{ shortID(row.user_id) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="主机">
          <template #default="{ row }">
            <span :title="row.host_id">{{ hostLabel(row.host_id) }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="account" label="账户" width="120" />
        <el-table-column prop="duration" label="时长" width="110" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="110">
          <template #default="{ row }">
            <el-button v-if="row.hasRecording" link type="primary" @click="replay(row)">回放</el-button>
            <span v-else class="muted">无录像</span>
          </template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无会话录像" />
        </template>
      </el-table>

      <el-pagination
        v-if="!error && rows.length > pageSize"
        v-model:current-page="page"
        :page-size="pageSize"
        :total="rows.length"
        layout="prev, pager, next, total"
        class="pagination"
      />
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
.muted {
  color: var(--el-text-color-secondary);
}
.pagination {
  margin-top: 16px;
  justify-content: flex-end;
}
</style>
