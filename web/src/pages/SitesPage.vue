<!-- 文件名: SitesPage.vue 描述: 站点管理页，支持站点列表/新建、节点列表/新建与一次性注册令牌展示 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, reactive, ref } from "vue"

import { ApiError } from "../api/client"
import { createNode, listNodes, type NodeInfo } from "../api/nodes"
import { canManageInventory, createSite, listSites, type Site } from "../api/sites"

const sites = ref<Site[]>([])
const loadingSites = ref(false)
const canManage = ref(false)
const selectedSite = ref<Site | null>(null)
const nodes = ref<NodeInfo[]>([])
const loadingNodes = ref(false)

// 新建站点对话框状态
const siteDialogVisible = ref(false)
const siteForm = reactive({ name: "", description: "" })
const siteError = ref("")
const savingSite = ref(false)

// 新建节点对话框状态
const nodeDialogVisible = ref(false)
const nodeSite = ref<Site | null>(null)
const nodeName = ref("")
const nodeError = ref("")
const savingNode = ref(false)

// 令牌只保存在当前页面内存中，关闭对话框即清空
const tokenDialogVisible = ref(false)
const tokenResult = ref<{ node_id: string; registration_token: string } | null>(null)

// formatTime 把 RFC3339 时间渲染为本地时间，缺省显示 -
function formatTime(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// errorText 把请求错误转为带状态码的提示
function errorText(prefix: string, err: unknown): string {
  if (err instanceof ApiError) {
    return `${prefix}（HTTP ${err.status}）`
  }
  return prefix
}

// loadSites 拉取站点列表，并同步当前选中站点
async function loadSites() {
  loadingSites.value = true
  try {
    sites.value = await listSites()
    if (selectedSite.value) {
      const latest = sites.value.find((s) => s.id === selectedSite.value?.id)
      if (latest) selectedSite.value = latest
    }
  } catch {
    ElMessage.error("加载站点列表失败")
  } finally {
    loadingSites.value = false
  }
}

// loadNodes 拉取指定站点的节点列表
async function loadNodes(siteId: string) {
  loadingNodes.value = true
  try {
    nodes.value = await listNodes(siteId)
  } catch {
    ElMessage.error("加载节点列表失败")
  } finally {
    loadingNodes.value = false
  }
}

// selectSite 选中站点并加载其节点
function selectSite(site: Site) {
  selectedSite.value = site
  void loadNodes(site.id)
}

// openAddSite 打开新建站点对话框
function openAddSite() {
  siteForm.name = ""
  siteForm.description = ""
  siteError.value = ""
  siteDialogVisible.value = true
}

// submitSite 校验并提交新建站点，成功后刷新列表
async function submitSite() {
  const name = siteForm.name.trim()
  const description = siteForm.description.trim()
  if (!name) {
    siteError.value = "请输入站点名称"
    return
  }
  savingSite.value = true
  siteError.value = ""
  try {
    await createSite({ name, description })
    siteDialogVisible.value = false
    ElMessage.success("站点已创建")
    await loadSites()
  } catch (err) {
    siteError.value = errorText("创建站点失败", err)
  } finally {
    savingSite.value = false
  }
}

// openAddNode 打开指定站点的新建节点对话框
function openAddNode(site: Site) {
  nodeSite.value = site
  nodeName.value = ""
  nodeError.value = ""
  nodeDialogVisible.value = true
}

// submitNode 提交新建节点，成功后展示仅显示一次的注册令牌
async function submitNode() {
  if (!nodeSite.value) return
  const name = nodeName.value.trim()
  if (!name) {
    nodeError.value = "请输入节点名称"
    return
  }
  savingNode.value = true
  nodeError.value = ""
  try {
    const created = await createNode(nodeSite.value.id, name)
    nodeDialogVisible.value = false
    // 记住创建节点的站点，关闭令牌弹窗后按该站点刷新节点列表
    selectedSite.value = nodeSite.value
    tokenResult.value = created
    tokenDialogVisible.value = true
  } catch (err) {
    nodeError.value = errorText("创建节点失败", err)
  } finally {
    savingNode.value = false
  }
}

// copyToken 把注册令牌复制到剪贴板
async function copyToken() {
  if (!tokenResult.value) return
  try {
    await navigator.clipboard.writeText(tokenResult.value.registration_token)
    ElMessage.success("注册令牌已复制")
  } catch {
    ElMessage.error("复制失败，请手动选择复制")
  }
}

// closeToken 关闭令牌对话框并清空内存中的令牌，随后刷新当前站点节点列表
async function closeToken() {
  const siteId = selectedSite.value?.id
  tokenDialogVisible.value = false
  tokenResult.value = null
  if (siteId) {
    await loadNodes(siteId)
  }
}

onMounted(() => {
  void loadSites()
  void canManageInventory().then((ok) => {
    canManage.value = ok
  })
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">站点管理</span>
        <el-button v-if="canManage" type="primary" class="add-site" @click="openAddSite">
          新建站点
        </el-button>
      </div>

      <el-table v-loading="loadingSites" :data="sites" row-key="id" empty-text="暂无站点">
        <el-table-column prop="name" label="名称" min-width="160" />
        <el-table-column prop="description" label="描述" min-width="240" />
        <el-table-column label="操作" width="200">
          <template #default="{ row }">
            <el-button link type="primary" class="view-nodes" @click="selectSite(row)">查看节点</el-button>
            <el-button v-if="canManage" link type="primary" class="add-node" @click="openAddNode(row)">
              新建节点
            </el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card v-if="selectedSite" class="nodes-card">
      <div class="header">
        <span class="title">节点：{{ selectedSite.name }}</span>
      </div>
      <el-table v-loading="loadingNodes" :data="nodes" row-key="id" empty-text="暂无节点">
        <el-table-column prop="name" label="名称" min-width="160" />
        <el-table-column prop="status" label="状态" width="120" />
        <el-table-column label="版本" width="140">
          <template #default="{ row }">{{ row.version || "-" }}</template>
        </el-table-column>
        <el-table-column label="最近心跳" width="200">
          <template #default="{ row }">{{ formatTime(row.last_seen_at) }}</template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-dialog v-model="siteDialogVisible" title="新建站点" width="480px">
      <el-form label-width="80px">
        <el-form-item label="名称" required>
          <el-input v-model="siteForm.name" class="site-name" placeholder="如 华东机房" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="siteForm.description" class="site-desc" placeholder="可选" />
        </el-form-item>
        <div v-if="siteError" class="form-error">{{ siteError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="siteDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-site" :loading="savingSite" @click="submitSite">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="nodeDialogVisible" :title="`新建节点：${nodeSite?.name ?? ''}`" width="480px">
      <el-form label-width="80px">
        <el-form-item label="名称" required>
          <el-input v-model="nodeName" class="node-name" placeholder="如 node-a" />
        </el-form-item>
        <div v-if="nodeError" class="form-error">{{ nodeError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="nodeDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-node" :loading="savingNode" @click="submitNode">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="tokenDialogVisible"
      title="节点注册令牌"
      width="560px"
      :show-close="false"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
    >
      <template v-if="tokenResult">
        <div class="token-tip">令牌仅显示一次，关闭后无法再次查看，请立即复制并妥善保存。</div>
        <div class="token-row">
          <span class="token-label">节点 ID</span>
          <span class="token-node-id">{{ tokenResult.node_id }}</span>
        </div>
        <div class="token-row">
          <span class="token-label">注册令牌</span>
          <code class="token-value">{{ tokenResult.registration_token }}</code>
        </div>
      </template>
      <template #footer>
        <el-button type="primary" class="copy-token" @click="copyToken">复制令牌</el-button>
        <el-button class="close-token" @click="closeToken">关闭</el-button>
      </template>
    </el-dialog>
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
.nodes-card {
  margin-top: 16px;
}
.form-error {
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
.token-tip {
  color: var(--el-color-warning);
  margin-bottom: 12px;
}
.token-row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 8px;
}
.token-label {
  width: 80px;
  flex-shrink: 0;
  color: var(--el-text-color-secondary);
}
.token-value {
  word-break: break-all;
}
</style>
