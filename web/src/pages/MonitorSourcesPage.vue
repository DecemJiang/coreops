<!-- 文件名: MonitorSourcesPage.vue 描述: 平台管理员监控源管理页，支持源 CRUD/立即同步与按源维护 Zabbix 主机映射 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage, ElMessageBox } from "element-plus"
import { onMounted, reactive, ref } from "vue"

import { ApiError } from "../api/client"
import { listHosts, type Host } from "../api/hosts"
import {
  createMonitorSource,
  deleteMonitorSource,
  listMonitorSourceHosts,
  listMonitorSources,
  setMonitorMapping,
  syncMonitorSource,
  updateMonitorSource,
  type MonitorSource,
  type MonitorSourceInput,
  type SourceHost,
} from "../api/monitor"

// 监控源主机列表每页数量
const HOST_PAGE_SIZE = 50
// 绑定主机时候选主机最多返回条数
const HOST_CANDIDATE_LIMIT = 20

// 四个可选指标 key，留空由后端使用 Zabbix 默认 key
const metricKeyNames = ["cpu", "memory", "disk", "uptime"] as const
type MetricKeyName = (typeof metricKeyNames)[number]

// 监控源表单结构
interface SourceForm {
  name: string
  api_url: string
  web_url: string
  token: string
  sync_interval_seconds: number
  metric_keys: Record<MetricKeyName, string>
}

// emptyForm 返回新增源的默认表单（间隔 60 秒、指标留空）
function emptyForm(): SourceForm {
  return {
    name: "",
    api_url: "",
    web_url: "",
    token: "",
    sync_interval_seconds: 60,
    metric_keys: { cpu: "", memory: "", disk: "", uptime: "" },
  }
}

const sources = ref<MonitorSource[]>([])
const loadingSources = ref(false)

// 新增/编辑对话框状态
const dialogVisible = ref(false)
const editingSource = ref<MonitorSource | null>(null)
const form = reactive<SourceForm>(emptyForm())
const formError = ref("")
const saving = ref(false)

// 当前选中的监控源与主机映射列表状态
const selectedSource = ref<MonitorSource | null>(null)
const hostRows = ref<SourceHost[]>([])
const hostTotal = ref(0)
const hostPage = ref(1)
const hostLoading = ref(false)
const mappingFilter = ref("all")
const hostKeyword = ref("")

// 绑定主机对话框状态
const bindVisible = ref(false)
const bindTarget = ref<SourceHost | null>(null)
const bindKeyword = ref("")
const candidates = ref<Host[]>([])
const selectedHostId = ref("")
const bindError = ref("")
const binding = ref(false)

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// statusLabel 监控源状态到中文文案
function statusLabel(status: string): string {
  if (status === "ok") return "正常"
  if (status === "degraded") return "监控暂不可用"
  if (status === "pending") return "待同步"
  return status
}

// statusType 监控源状态到标签颜色
function statusType(status: string): "success" | "danger" | "info" {
  if (status === "ok") return "success"
  if (status === "degraded") return "danger"
  return "info"
}

// loadSources 拉取监控源列表
async function loadSources() {
  loadingSources.value = true
  try {
    sources.value = await listMonitorSources()
    // 刷新后同步当前选中源的最新状态（保持对象引用不丢失）
    if (selectedSource.value) {
      const latest = sources.value.find((item) => item.id === selectedSource.value?.id)
      if (latest) selectedSource.value = latest
    }
  } catch {
    ElMessage.error("加载监控源列表失败")
  } finally {
    loadingSources.value = false
  }
}

// resetForm 把表单覆盖为指定内容（新增或编辑）
function resetForm(source?: MonitorSource | null) {
  const base = emptyForm()
  if (source) {
    base.name = source.name
    base.api_url = source.api_url
    base.web_url = source.web_url
    base.sync_interval_seconds = source.sync_interval_seconds
    for (const key of metricKeyNames) {
      base.metric_keys[key] = source.metric_keys?.[key] ?? ""
    }
  }
  Object.assign(form, base)
  formError.value = ""
}

// openCreate 打开新增监控源对话框
function openCreate() {
  editingSource.value = null
  resetForm(null)
  dialogVisible.value = true
}

// openEdit 打开编辑监控源对话框；token 输入框始终为空，留空保持原密文
function openEdit(source: MonitorSource) {
  editingSource.value = source
  resetForm(source)
  dialogVisible.value = true
}

// buildPayload 组装提交载荷；metric_keys 只发送非空覆盖项
function buildPayload(): MonitorSourceInput {
  const metricKeys: Record<string, string> = {}
  for (const key of metricKeyNames) {
    const value = form.metric_keys[key].trim()
    if (value) metricKeys[key] = value
  }
  return {
    name: form.name.trim(),
    api_url: form.api_url.trim(),
    web_url: form.web_url.trim(),
    token: form.token,
    sync_interval_seconds: Number(form.sync_interval_seconds) || 0,
    metric_keys: metricKeys,
  }
}

// submitForm 提交新增或编辑监控源
async function submitForm() {
  saving.value = true
  formError.value = ""
  try {
    const payload = buildPayload()
    if (editingSource.value) {
      await updateMonitorSource(editingSource.value.id, payload)
      ElMessage.success("监控源已更新")
    } else {
      await createMonitorSource(payload)
      ElMessage.success("监控源已创建")
    }
    dialogVisible.value = false
    await loadSources()
  } catch (err) {
    if (err instanceof ApiError && err.status === 503) {
      formError.value = "服务端未配置密钥（COREOPS_SECRET_KEY），无法保存监控源"
    } else if (err instanceof ApiError) {
      formError.value = `保存监控源失败（HTTP ${err.status}）`
    } else {
      formError.value = "保存监控源失败"
    }
  } finally {
    saving.value = false
  }
}

// syncSource 触发立即同步
async function syncSource(source: MonitorSource) {
  try {
    await syncMonitorSource(source.id)
    ElMessage.success("已触发同步，稍后刷新状态")
    await loadSources()
  } catch {
    ElMessage.error("触发同步失败")
  }
}

// removeSource 确认后删除监控源
async function removeSource(source: MonitorSource) {
  try {
    await ElMessageBox.confirm(
      `确定删除监控源“${source.name}”吗？将同时删除其主机映射与监控快照。`,
      "删除确认",
      { type: "warning", confirmButtonText: "删除", cancelButtonText: "取消" },
    )
  } catch {
    // 用户取消删除
    return
  }
  try {
    await deleteMonitorSource(source.id)
    ElMessage.success("监控源已删除")
    if (selectedSource.value?.id === source.id) {
      selectedSource.value = null
      hostRows.value = []
      hostTotal.value = 0
    }
    await loadSources()
  } catch {
    ElMessage.error("删除监控源失败")
  }
}

// loadHosts 按当前筛选与页码拉取选中源的 Zabbix 主机列表
async function loadHosts() {
  if (!selectedSource.value) return
  hostLoading.value = true
  try {
    const page = await listMonitorSourceHosts(selectedSource.value.id, {
      mapping: mappingFilter.value,
      q: hostKeyword.value.trim() || undefined,
      limit: HOST_PAGE_SIZE,
      offset: (hostPage.value - 1) * HOST_PAGE_SIZE,
    })
    hostRows.value = page.items ?? []
    hostTotal.value = page.total ?? 0
  } catch {
    ElMessage.error("加载主机映射列表失败")
  } finally {
    hostLoading.value = false
  }
}

// selectSource 选择监控源并重置主机列表筛选
function selectSource(source: MonitorSource) {
  selectedSource.value = source
  mappingFilter.value = "all"
  hostKeyword.value = ""
  hostPage.value = 1
  void loadHosts()
}

// searchHosts 应用主机筛选并回到第一页
function searchHosts() {
  hostPage.value = 1
  void loadHosts()
}

// prevHostPage 主机列表上一页
function prevHostPage() {
  if (hostPage.value <= 1) return
  hostPage.value--
  void loadHosts()
}

// nextHostPage 主机列表下一页
function nextHostPage() {
  if (hostPage.value * HOST_PAGE_SIZE >= hostTotal.value) return
  hostPage.value++
  void loadHosts()
}

// refreshAfterMapping 映射变更后刷新主机列表与源统计
async function refreshAfterMapping() {
  await Promise.all([loadHosts(), loadSources()])
}

// unbindHost 手工解绑（明确不再自动映射）
async function unbindHost(row: SourceHost) {
  if (!selectedSource.value) return
  try {
    await setMonitorMapping(selectedSource.value.id, row.zabbix_hostid, { host_id: null })
    ElMessage.success("已解绑主机")
    await refreshAfterMapping()
  } catch {
    ElMessage.error("解绑主机失败")
  }
}

// restoreAuto 清除手工标记并恢复自动匹配
async function restoreAuto(row: SourceHost) {
  if (!selectedSource.value) return
  try {
    await setMonitorMapping(selectedSource.value.id, row.zabbix_hostid, { mode: "auto" })
    ElMessage.success("已恢复自动匹配")
    await refreshAfterMapping()
  } catch {
    ElMessage.error("恢复自动匹配失败")
  }
}

// openBind 打开绑定主机对话框并加载初始候选主机
function openBind(row: SourceHost) {
  bindTarget.value = row
  bindKeyword.value = row.name || row.technical_name || ""
  candidates.value = []
  selectedHostId.value = ""
  bindError.value = ""
  bindVisible.value = true
  void searchCandidates()
}

// searchCandidates 按关键字搜索 CoreOps 主机候选
async function searchCandidates() {
  try {
    candidates.value = await listHosts({
      q: bindKeyword.value.trim() || undefined,
      limit: HOST_CANDIDATE_LIMIT,
    })
  } catch {
    bindError.value = "搜索主机失败"
  }
}

// confirmBind 提交手工绑定到所选 CoreOps 主机
async function confirmBind() {
  if (!selectedSource.value || !bindTarget.value) return
  if (!selectedHostId.value) {
    bindError.value = "请选择要绑定的 CoreOps 主机"
    return
  }
  binding.value = true
  bindError.value = ""
  try {
    await setMonitorMapping(selectedSource.value.id, bindTarget.value.zabbix_hostid, {
      host_id: selectedHostId.value,
    })
    bindVisible.value = false
    ElMessage.success("已绑定主机")
    await refreshAfterMapping()
  } catch (err) {
    bindError.value =
      err instanceof ApiError
        ? `绑定失败（HTTP ${err.status}）`
        : "绑定失败"
  } finally {
    binding.value = false
  }
}

onMounted(() => {
  void loadSources()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">监控源管理</span>
        <el-button type="primary" class="add-source" @click="openCreate">新增监控源</el-button>
      </div>

      <el-table v-loading="loadingSources" :data="sources" row-key="id" empty-text="暂无监控源">
        <el-table-column prop="name" label="名称" min-width="140" />
        <el-table-column prop="api_url" label="API 地址" min-width="220" />
        <el-table-column label="状态" min-width="180">
          <template #default="{ row }">
            <el-tag :type="statusType(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag>
            <div v-if="row.last_error" class="last-error">{{ row.last_error }}</div>
          </template>
        </el-table-column>
        <el-table-column label="最近成功时间" width="190">
          <template #default="{ row }">{{ formatTime(row.last_success_at) }}</template>
        </el-table-column>
        <el-table-column label="主机/已映射" width="120">
          <template #default="{ row }">{{ row.host_count }}/{{ row.mapped_count }}</template>
        </el-table-column>
        <el-table-column label="操作" width="320">
          <template #default="{ row }">
            <el-button link type="primary" class="manage-hosts" @click="selectSource(row)">
              主机映射
            </el-button>
            <el-button link type="primary" class="sync-source" @click="syncSource(row)">
              立即同步
            </el-button>
            <el-button link type="primary" class="edit-source" @click="openEdit(row)">编辑</el-button>
            <el-button link type="danger" class="delete-source" @click="removeSource(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-card v-if="selectedSource" class="hosts-card">
      <div class="header">
        <span class="title">主机映射：{{ selectedSource.name }}</span>
      </div>

      <div class="host-filters">
        <el-select v-model="mappingFilter" class="mapping-filter" placeholder="映射状态">
          <el-option label="全部" value="all" />
          <el-option label="未映射" value="unmapped" />
          <el-option label="已映射" value="mapped" />
        </el-select>
        <el-input
          v-model="hostKeyword"
          class="host-keyword"
          placeholder="搜索 Zabbix 主机名/技术名/IP"
          clearable
          @keyup.enter="searchHosts"
        />
        <el-button type="primary" class="host-query" @click="searchHosts">查询</el-button>
      </div>

      <el-table
        v-loading="hostLoading"
        :data="hostRows"
        row-key="zabbix_hostid"
        empty-text="暂无 Zabbix 主机"
      >
        <el-table-column label="Zabbix 主机" min-width="200">
          <template #default="{ row }">
            <div>{{ row.name || row.technical_name }}</div>
            <div class="sub-text">{{ row.technical_name }} {{ row.ip }}</div>
          </template>
        </el-table-column>
        <el-table-column label="映射方式" width="100">
          <template #default="{ row }">
            <el-tag :type="row.mapping === 'manual' ? 'warning' : 'info'" size="small">
              {{ row.mapping === "manual" ? "手工" : "自动" }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="CoreOps 主机" min-width="180">
          <template #default="{ row }">
            <template v-if="row.host_id">
              <div>{{ row.host_name }}</div>
              <div class="sub-text">{{ row.host_address }}</div>
            </template>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="260">
          <template #default="{ row }">
            <el-button link type="primary" class="bind-host" @click="openBind(row)">绑定主机</el-button>
            <el-button
              v-if="row.mapping === 'manual' || row.host_id"
              link
              type="warning"
              class="unbind-mapping"
              @click="unbindHost(row)"
            >
              解绑
            </el-button>
            <el-button
              v-if="row.mapping === 'manual'"
              link
              type="primary"
              class="restore-auto"
              @click="restoreAuto(row)"
            >
              恢复自动
            </el-button>
          </template>
        </el-table-column>
      </el-table>

      <div class="pager">
        <el-button class="prev-host-page" size="small" :disabled="hostPage <= 1" @click="prevHostPage">
          上一页
        </el-button>
        <span>第 {{ hostPage }} 页</span>
        <span>共 {{ hostTotal }} 条</span>
        <el-button
          class="next-host-page"
          size="small"
          :disabled="hostPage * HOST_PAGE_SIZE >= hostTotal"
          @click="nextHostPage"
        >
          下一页
        </el-button>
      </div>
    </el-card>

    <el-dialog
      v-model="dialogVisible"
      :title="editingSource ? '编辑监控源' : '新增监控源'"
      width="560px"
    >
      <el-form label-width="120px">
        <el-form-item label="名称" required>
          <el-input v-model="form.name" class="source-name" placeholder="如 机房 A Zabbix" />
        </el-form-item>
        <el-form-item label="API 地址" required>
          <el-input
            v-model="form.api_url"
            class="source-api-url"
            placeholder="http://zabbix/api_jsonrpc.php"
          />
        </el-form-item>
        <el-form-item label="Web 地址">
          <el-input v-model="form.web_url" class="source-web-url" placeholder="http://zabbix" />
        </el-form-item>
        <el-form-item label="API Token" :required="!editingSource">
          <el-input
            v-model="form.token"
            class="source-token"
            type="password"
            show-password
            :placeholder="editingSource?.token_set ? '已设置，留空保持' : '请输入只读 API Token'"
          />
        </el-form-item>
        <el-form-item label="同步间隔（秒）">
          <el-input
            class="source-interval"
            type="number"
            :model-value="String(form.sync_interval_seconds)"
            @update:model-value="(v: string) => (form.sync_interval_seconds = Number(v) || 0)"
          />
        </el-form-item>
        <el-form-item
          v-for="key in metricKeyNames"
          :key="key"
          :label="`指标 ${key}`"
        >
          <el-input
            v-model="form.metric_keys[key]"
            :class="`metric-${key}`"
            placeholder="留空使用默认 item key"
          />
        </el-form-item>
        <div v-if="formError" class="form-error">{{ formError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-source" :loading="saving" @click="submitForm">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="bindVisible" title="绑定 CoreOps 主机" width="520px">
      <div class="bind-toolbar">
        <el-input
          v-model="bindKeyword"
          class="host-search-input"
          placeholder="按名称/地址搜索主机"
          clearable
          @keyup.enter="searchCandidates"
        />
        <el-button class="host-search-button" @click="searchCandidates">搜索</el-button>
      </div>
      <div class="candidates">
        <div
          v-for="host in candidates"
          :key="host.id"
          class="host-candidate"
          :class="{ selected: host.id === selectedHostId }"
          @click="selectedHostId = host.id"
        >
          {{ host.name }}（{{ host.address }}）
        </div>
        <div v-if="!candidates.length" class="sub-text">暂无候选主机</div>
      </div>
      <div v-if="bindError" class="form-error">{{ bindError }}</div>
      <template #footer>
        <el-button @click="bindVisible = false">取消</el-button>
        <el-button type="primary" class="confirm-bind" :loading="binding" @click="confirmBind">
          绑定
        </el-button>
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
.hosts-card {
  margin-top: 16px;
}
.last-error {
  color: var(--el-color-danger);
  font-size: 12px;
  margin-top: 4px;
}
.sub-text {
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.host-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.mapping-filter {
  width: 140px;
}
.host-keyword {
  width: 260px;
}
.pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 12px;
}
.form-error {
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
.bind-toolbar {
  display: flex;
  gap: 8px;
  margin-bottom: 12px;
}
.candidates {
  max-height: 260px;
  overflow-y: auto;
}
.host-candidate {
  padding: 6px 8px;
  cursor: pointer;
  border-radius: 4px;
}
.host-candidate:hover,
.host-candidate.selected {
  background: var(--el-color-primary-light-9);
}
</style>
