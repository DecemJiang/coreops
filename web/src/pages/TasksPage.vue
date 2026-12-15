<!-- 文件名: TasksPage.vue 描述: 批量任务列表页，展示状态、类型、创建人与时间并跳转新建 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { ApiError, api } from "../api/client"
import { createNodeUpgrade, listNodePackages, listNodes, type NodeInfo, type NodePackage } from "../api/nodes"
import { listTasks, type Task } from "../api/tasks"

// 任务列表每页数量
const PAGE_SIZE = 50

const router = useRouter()
const rows = ref<Task[]>([])
const page = ref(1)
const hasMore = ref(false)
const loading = ref(false)
const errorText = ref("")

// 平台管理员才显示节点升级入口，最终权限仍由后端判定
const isAdmin = ref(false)
const upgradeOpen = ref(false)
const packages = ref<NodePackage[]>([])
const nodes = ref<NodeInfo[]>([])
const upgradePackageId = ref("")
const upgradeNodeIds = ref<string[]>([])
const upgradeSubmitting = ref(false)
const upgradeError = ref("")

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

// load 按当前页码拉取任务列表；满页时允许翻到下一页
async function load() {
  loading.value = true
  errorText.value = ""
  try {
    rows.value = await listTasks(PAGE_SIZE, (page.value - 1) * PAGE_SIZE)
    hasMore.value = rows.value.length === PAGE_SIZE
  } catch {
    errorText.value = "加载任务列表失败"
  } finally {
    loading.value = false
  }
}

// prevPage 切到上一页并加载
function prevPage() {
  if (page.value <= 1) return
  page.value--
  void load()
}

// nextPage 切到下一页并加载
function nextPage() {
  if (!hasMore.value) return
  page.value++
  void load()
}

// create 进入新建任务页
function create() {
  void router.push("/tasks/new")
}

// loadMe 查询当前用户是否平台管理员，用于决定是否展示节点升级入口
async function loadMe() {
  try {
    const me = await api.get<{ is_platform_admin?: boolean }>("/api/me")
    isAdmin.value = me?.is_platform_admin === true
  } catch {
    // 加载失败时不展示管理员入口
  }
}

// openUpgrade 打开节点升级表单并加载升级包与节点列表
async function openUpgrade() {
  upgradeOpen.value = true
  upgradeError.value = ""
  try {
    const [pkgList, nodeList] = await Promise.all([listNodePackages(), listNodes()])
    packages.value = pkgList
    nodes.value = nodeList
  } catch {
    upgradeError.value = "加载升级包或节点列表失败"
  }
}

// submitUpgrade 提交节点升级任务，成功后跳到任务详情
async function submitUpgrade() {
  upgradeError.value = ""
  if (!upgradePackageId.value) {
    upgradeError.value = "请选择升级包"
    return
  }
  if (upgradeNodeIds.value.length === 0) {
    upgradeError.value = "请至少选择一个节点"
    return
  }
  upgradeSubmitting.value = true
  try {
    const created = await createNodeUpgrade(upgradePackageId.value, upgradeNodeIds.value)
    ElMessage.success("升级任务已创建")
    await router.push(`/tasks/${created.id}`)
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      upgradeError.value = "仅平台管理员可创建节点升级任务"
    } else {
      upgradeError.value = "创建节点升级任务失败"
    }
  } finally {
    upgradeSubmitting.value = false
  }
}

onMounted(() => {
  void load()
  void loadMe()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">批量任务</span>
        <div class="actions">
          <el-button @click="load">刷新</el-button>
          <el-button v-if="isAdmin" class="upgrade-open" @click="openUpgrade">节点升级</el-button>
          <el-button type="primary" @click="create">新建任务</el-button>
        </div>
      </div>

      <el-card v-if="upgradeOpen" class="upgrade-panel" shadow="never">
        <div class="upgrade-title">节点升级</div>
        <el-alert
          v-if="upgradeError"
          :title="upgradeError"
          type="error"
          show-icon
          :closable="false"
          class="upgrade-alert"
        />
        <el-form label-width="90px">
          <el-form-item label="升级包">
            <el-select v-model="upgradePackageId" placeholder="选择升级包" class="full">
              <el-option
                v-for="pkg in packages"
                :key="pkg.id"
                :label="`${pkg.version} (${pkg.arch || 'any'})`"
                :value="pkg.id"
              />
            </el-select>
          </el-form-item>
          <el-form-item label="目标节点">
            <el-select v-model="upgradeNodeIds" multiple placeholder="选择节点" class="full">
              <el-option
                v-for="node in nodes"
                :key="node.id"
                :label="`${node.name} (${node.version || '未知版本'})`"
                :value="node.id"
                :disabled="node.status === 'disabled'"
              />
            </el-select>
          </el-form-item>
          <el-form-item>
            <el-button type="primary" class="upgrade-submit" :loading="upgradeSubmitting" @click="submitUpgrade">
              提交升级
            </el-button>
            <el-button @click="upgradeOpen = false">取消</el-button>
          </el-form-item>
        </el-form>
      </el-card>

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
      <div class="pager">
        <el-button class="prev-page" size="small" :disabled="page <= 1" @click="prevPage">上一页</el-button>
        <span class="page-no">第 {{ page }} 页</span>
        <el-button class="next-page" size="small" :disabled="!hasMore" @click="nextPage">下一页</el-button>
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
.upgrade-panel {
  margin-bottom: 16px;
}
.upgrade-title {
  font-weight: 600;
  margin-bottom: 12px;
}
.upgrade-alert {
  margin-bottom: 12px;
}
.full {
  width: 100%;
}
.pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 12px;
}
.page-no {
  color: var(--el-text-color-secondary);
}
</style>
