<!-- 文件名: TasksPage.vue 描述: 批量任务列表页，展示状态、类型、创建人与时间并跳转新建 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { listTasks, type Task } from "../api/tasks"

const router = useRouter()
const rows = ref<Task[]>([])
const loading = ref(false)
const errorText = ref("")

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// shortID 用户列没有名称接口，展示短 ID 并用 title 保留全量
function shortID(id: string): string {
  return id.slice(0, 8)
}

// statusType 任务状态到标签颜色
function statusType(status: string): "success" | "warning" | "danger" | "info" {
  switch (status) {
    case "succeeded":
      return "success"
    case "pending":
    case "running":
      return "warning"
    case "failed":
    case "interrupted":
      return "danger"
    default:
      return "info"
  }
}

// load 拉取任务列表；失败时展示错误提示
async function load() {
  loading.value = true
  errorText.value = ""
  try {
    rows.value = await listTasks()
  } catch {
    errorText.value = "加载任务列表失败"
  } finally {
    loading.value = false
  }
}

// create 进入新建任务页
function create() {
  void router.push("/tasks/new")
}

onMounted(load)
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">批量任务</span>
        <div class="actions">
          <el-button @click="load">刷新</el-button>
          <el-button type="primary" @click="create">新建任务</el-button>
        </div>
      </div>

      <el-alert v-if="errorText" :title="errorText" type="error" show-icon :closable="false" />

      <el-table v-else v-loading="loading" :data="rows" row-key="id" empty-text="暂无任务">
        <el-table-column label="状态" width="120">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ row.status }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="kind" label="类型" width="130" />
        <el-table-column label="创建人" width="140">
          <template #default="{ row }">
            <span :title="row.created_by">{{ shortID(row.created_by) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="时间" width="200">
          <template #default="{ row }">{{ formatTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="目标数" width="100">
          <!-- shortcut: 列表接口未返回目标明细，targets 为空数组时显示 "-"，详情页再展示准确数量 -->
          <template #default="{ row }">{{ row.targets?.length ? row.targets.length : "-" }}</template>
        </el-table-column>
        <el-table-column label="操作" width="100">
          <template #default="{ row }">
            <router-link :to="`/tasks/${row.id}`">查看</router-link>
          </template>
        </el-table-column>
      </el-table>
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
</style>
