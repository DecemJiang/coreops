<!-- 文件名: HostDetailPage.vue 描述: 主机详情页，展示基础信息、CMDB 资产（编辑/历史/密钥指纹/归档恢复）与账户 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { computed, onMounted, reactive, ref } from "vue"
import { useRoute, useRouter } from "vue-router"

import {
  canManageCmdb,
  getHostAssets,
  listCmdbFields,
  updateHostAssets,
  type AssetPayload,
  type CmdbField,
  type HostAssets,
} from "../api/cmdb"
import { ApiError, api } from "../api/client"
import {
  addHostAccount,
  collectHostInfo,
  getHost,
  getNodePublicKey,
  listHostAccounts,
  restoreHost,
  setHostKey,
  type Host,
  type HostAccount,
} from "../api/hosts"
import { getHostMonitor, type HostMonitor } from "../api/monitor"

// Named 节点/业务域的通用命名结构，仅用于把 ID 渲染成名称
interface Named {
  id: string
  name: string
}

// 固定资产文本字段与数值字段定义，表单与差异计算共用
const textFields = [
  { key: "idc", label: "机房" },
  { key: "rack", label: "机柜" },
  { key: "purpose", label: "用途" },
  { key: "owner", label: "负责人" },
  { key: "env", label: "环境" },
  { key: "asset_no", label: "资产编号" },
] as const
const intFields = [
  { key: "cpu_cores", label: "CPU 核数" },
  { key: "mem_mb", label: "内存 (MB)" },
  { key: "disk_gb", label: "磁盘 (GB)" },
] as const

interface FixedForm {
  idc: string
  rack: string
  purpose: string
  owner: string
  env: string
  asset_no: string
  cpu_cores: string
  mem_mb: string
  disk_gb: string
}

const route = useRoute()
const router = useRouter()
const hostId = String(route.params.id)

const host = ref<Host | null>(null)
const accounts = ref<HostAccount[]>([])
const nodeName = ref("")
const domainName = ref("")
const loading = ref(false)
// canWrite 由节点公钥接口探测得出，不在前端维护权限模型
const canWrite = ref(false)
// canManage 由 /api/me 与本人授权探测，仅用于决定资产编辑按钮是否可用，最终仍由后端判定
const canManage = ref(false)
const dialogVisible = ref(false)
const saving = ref(false)
// targetVisible/targetAccount/pendingAction 多账户时先选别名再进入终端或文件浏览
const targetVisible = ref(false)
const targetAccount = ref("")
const pendingAction = ref<"terminal" | "files">("terminal")
const form = reactive({ alias: "", username: "", auth_type: "password", password: "" })

// 资产区块状态：资产数据、字段定义与编辑表单
const assets = ref<HostAssets | null>(null)
const fields = ref<CmdbField[]>([])
const assetError = ref("")
const editing = ref(false)
const savingAsset = ref(false)
const fixedForm = reactive<FixedForm>({
  idc: "",
  rack: "",
  purpose: "",
  owner: "",
  env: "",
  asset_no: "",
  cpu_cores: "",
  mem_mb: "",
  disk_gb: "",
})
const customForm = reactive<Record<string, string>>({})
const hostKeyInput = ref("")
// 获取主机信息状态：采集进行中、多账户选择弹窗、选中账户与成功提示
const collecting = ref(false)
const collectAccountVisible = ref(false)
const collectAccount = ref("")
const collectHint = ref("")

// 监控区块状态：独立于主机/资产/账户加载，失败不影响其他区块
const monitor = ref<HostMonitor | null>(null)
const monitorError = ref("")
const monitorLoading = ref(false)
// hasDegraded 只要存在降级源就在区块顶部提示展示的是旧快照
const hasDegraded = computed(() => (monitor.value?.sources ?? []).some((s) => s.status === "degraded"))

// 告警等级文案，对应 Zabbix severity 0–5
const severityLabels: Record<number, string> = {
  0: "未分类",
  1: "信息",
  2: "警告",
  3: "一般严重",
  4: "严重",
  5: "灾难",
}

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value?: string | null): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// monitorStatusLabel 监控源状态到中文文案
function monitorStatusLabel(status: string): string {
  if (status === "ok") return "正常"
  if (status === "degraded") return "监控暂不可用"
  if (status === "pending") return "未同步"
  return status
}

// monitorStatusType 监控源状态到标签颜色
function monitorStatusType(status: string): "success" | "danger" | "info" {
  if (status === "ok") return "success"
  if (status === "degraded") return "danger"
  return "info"
}

// severityType 告警等级到标签颜色
function severityType(value: number): "info" | "warning" | "danger" {
  if (value >= 4) return "danger"
  if (value >= 2) return "warning"
  return "info"
}

// formatMetric 渲染指标值与单位，空值显示破折号
function formatMetric(value: string, units: string): string {
  if (!value) return "—"
  return units ? `${value} ${units}` : value
}

// formatValue 把资产变更历史中的值渲染为可读文本，空值显示为（空）
function formatValue(value: unknown): string {
  if (value === null || value === undefined || value === "") {
    return "（空）"
  }
  if (typeof value === "object") {
    return JSON.stringify(value)
  }
  return String(value)
}

// load 拉取主机与账户列表
async function load() {
  loading.value = true
  try {
    host.value = await getHost(hostId)
    accounts.value = await listHostAccounts(hostId)
  } catch {
    ElMessage.error("加载主机详情失败")
  } finally {
    loading.value = false
  }
}

// loadNames 把节点与业务域 ID 转成名称，失败时回退展示 ID
async function loadNames() {
  const current = host.value
  if (!current) {
    return
  }
  try {
    const [nodes, domains] = await Promise.all([api.get<Named[]>("/api/nodes"), api.get<Named[]>("/api/domains")])
    nodeName.value = nodes.find((n) => n.id === current.node_id)?.name ?? current.node_id
    domainName.value = current.domain_id
      ? domains.find((d) => d.id === current.domain_id)?.name ?? current.domain_id
      : "-"
  } catch {
    // 名称缺失不影响资产与账户展示
  }
}

// loadAssets 拉取资产与变更历史；无权限时给出提示而不是反复重试
async function loadAssets() {
  try {
    assets.value = await getHostAssets(hostId)
    assetError.value = ""
  } catch (err) {
    assetError.value = err instanceof ApiError && err.status === 403 ? "无权限查看资产信息" : "加载资产信息失败"
  }
}

// loadMonitor 独立拉取主机监控快照；403 与其余错误只影响监控区块
async function loadMonitor() {
  monitorLoading.value = true
  try {
    monitor.value = await getHostMonitor(hostId)
    monitorError.value = ""
  } catch (err) {
    monitorError.value = err instanceof ApiError && err.status === 403 ? "无权限查看监控" : "加载监控信息失败"
  } finally {
    monitorLoading.value = false
  }
}

// loadFields 拉取自定义字段定义；无全局读取权限时保持为空
async function loadFields() {
  try {
    fields.value = await listCmdbFields()
  } catch {
    fields.value = []
  }
}

// probeManage 探测当前用户是否持有 cmdb:manage，控制编辑入口可用性
async function probeManage() {
  try {
    canManage.value = await canManageCmdb()
  } catch {
    canManage.value = false
  }
}

// probeWrite 只探测一次节点公钥接口：403/404 表示无权限或节点缺少公钥，隐藏写入口
async function probeWrite() {
  try {
    await getNodePublicKey(hostId)
    canWrite.value = true
  } catch (err) {
    canWrite.value = false
    if (!(err instanceof ApiError && (err.status === 403 || err.status === 404))) {
      ElMessage.error("检测写权限失败")
    }
  }
}

// fillForms 用当前资产值填充编辑表单
function fillForms() {
  const a = assets.value
  if (!a) {
    return
  }
  for (const f of textFields) {
    fixedForm[f.key] = a[f.key] ?? ""
  }
  for (const f of intFields) {
    const v = a[f.key]
    fixedForm[f.key] = v === null || v === undefined ? "" : String(v)
  }
  for (const k of Object.keys(customForm)) {
    delete customForm[k]
  }
  for (const f of fields.value) {
    const v = a.custom?.[f.key]
    customForm[f.key] = v === null || v === undefined ? "" : String(v)
  }
}

// startEdit 进入资产编辑态并重置表单
function startEdit() {
  if (!assets.value || !canManage.value) {
    return
  }
  fillForms()
  collectHint.value = ""
  editing.value = true
}

// cancelEdit 放弃修改退出编辑态
function cancelEdit() {
  editing.value = false
  collectHint.value = ""
}

// openCollect 获取主机信息入口：单账户直接采集，多账户先弹选择
function openCollect() {
  if (accounts.value.length === 0) {
    ElMessage.error("暂无可用账户")
    return
  }
  if (accounts.value.length === 1) {
    void doCollect(accounts.value[0].alias)
    return
  }
  collectAccount.value = ""
  collectAccountVisible.value = true
}

// confirmCollect 校验账户选择后关闭弹窗并开始采集
function confirmCollect() {
  if (!collectAccount.value) {
    ElMessage.error("请选择账户")
    return
  }
  collectAccountVisible.value = false
  void doCollect(collectAccount.value)
}

// doCollect 调采集接口并仅回填非空资产数值字段，不自动保存；主机名与 OS 仅用于提示
async function doCollect(alias: string) {
  collecting.value = true
  try {
    const info = await collectHostInfo(hostId, alias)
    const missing: string[] = []
    for (const f of intFields) {
      const v = info[f.key]
      if (v != null) {
        fixedForm[f.key] = String(v)
      } else {
        missing.push(f.label)
      }
    }
    const base = `已获取：主机名 ${info.hostname || "-"}，OS ${info.os || "-"}`
    collectHint.value = missing.length > 0 ? `${base}；缺失字段：${missing.join("、")}` : base
    ElMessage.success("主机信息已获取")
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.status === 403) {
        ElMessage.error("无权限获取主机信息")
      } else if (err.status === 404) {
        ElMessage.error("账户不存在")
      } else if (err.status === 409) {
        ElMessage.error("主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机")
      } else if (err.status === 503) {
        ElMessage.error("节点不在线")
      } else if (err.status === 502) {
        // 后端 502 文案已按白名单过滤，可安全展示具体原因
        ElMessage.error(err.detail || "获取主机信息失败")
      } else {
        ElMessage.error("获取主机信息失败")
      }
    } else {
      ElMessage.error("获取主机信息失败")
    }
  } finally {
    collecting.value = false
  }
}

// saveAssets 只把与当前资产不同的字段提交到 PUT /api/hosts/{id}/assets
async function saveAssets() {
  const a = assets.value
  if (!a) {
    return
  }
  const payload: AssetPayload = {}
  for (const f of textFields) {
    const next = fixedForm[f.key] ?? ""
    if (next !== (a[f.key] ?? "")) {
      payload[f.key] = next
    }
  }
  for (const f of intFields) {
    const raw = fixedForm[f.key].trim()
    const orig = a[f.key] ?? null
    let next: number | null
    if (raw === "") {
      next = null
    } else {
      const n = Number(raw)
      if (!Number.isInteger(n)) {
        ElMessage.error(`${f.label}需为整数`)
        return
      }
      next = n
    }
    if (next !== orig) {
      payload[f.key] = next
    }
  }
  const custom: Record<string, unknown> = {}
  for (const f of fields.value) {
    const raw = (customForm[f.key] ?? "").trim()
    const orig = a.custom?.[f.key] ?? null
    let next: unknown
    if (f.kind === "number") {
      if (raw === "") {
        next = null
      } else {
        const n = Number(raw)
        if (!Number.isFinite(n)) {
          ElMessage.error(`${f.label}需为数字`)
          return
        }
        next = n
      }
    } else {
      next = raw === "" ? null : raw
    }
    if (JSON.stringify(next) !== JSON.stringify(orig)) {
      custom[f.key] = next
    }
  }
  if (Object.keys(custom).length > 0) {
    payload.custom = custom
  }
  if (Object.keys(payload).length === 0) {
    ElMessage.info("没有修改")
    return
  }
  savingAsset.value = true
  try {
    assets.value = await updateHostAssets(hostId, payload)
    editing.value = false
    ElMessage.success("资产已保存")
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      ElMessage.error("主机已归档，禁止修改资产")
    } else if (err instanceof ApiError && err.status === 403) {
      canManage.value = false
      editing.value = false
      ElMessage.error("无权限修改资产")
    } else {
      ElMessage.error("保存资产失败")
    }
  } finally {
    savingAsset.value = false
  }
}

// saveHostKey 保存或清除主机 SSH 密钥指纹，清空传空串
async function saveHostKey(clear: boolean) {
  const fp = clear ? "" : hostKeyInput.value.trim()
  try {
    await setHostKey(hostId, fp)
    ElMessage.success(clear ? "已清除密钥指纹" : "密钥指纹已保存")
    hostKeyInput.value = ""
    host.value = await getHost(hostId)
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      ElMessage.error("无权限设置主机密钥")
    } else if (err instanceof ApiError && err.status === 400) {
      ElMessage.error("指纹格式不正确")
    } else {
      ElMessage.error("保存密钥指纹失败")
    }
  }
}

// restore 恢复已归档主机并刷新详情
async function restore() {
  try {
    await restoreHost(hostId)
    ElMessage.success("主机已恢复")
    host.value = await getHost(hostId)
  } catch {
    ElMessage.error("恢复主机失败")
  }
}

// openDialog 重新打开添加账户弹窗并清空表单
function openDialog() {
  form.alias = ""
  form.username = ""
  form.auth_type = "password"
  form.password = ""
  dialogVisible.value = true
}

// submit 加密密码后写入账户
async function submit() {
  if (!form.alias.trim() || !form.username.trim() || !form.password) {
    ElMessage.error("请填写别名、用户名和密码")
    return
  }
  saving.value = true
  try {
    await addHostAccount(hostId, form.alias.trim(), form.username.trim(), form.auth_type, form.password)
    ElMessage.success("账户已保存")
    dialogVisible.value = false
    form.password = ""
    accounts.value = await listHostAccounts(hostId)
  } catch (err) {
    // 服务端拒绝说明当前用户不能写，收起入口而不是反复重试
    if (err instanceof ApiError && (err.status === 403 || err.status === 404)) {
      canWrite.value = false
      dialogVisible.value = false
      ElMessage.error("无权限添加账户")
    } else {
      ElMessage.error("保存账户失败")
    }
  } finally {
    saving.value = false
  }
}

// openTarget 账户唯一时直接进入目标页，多账户先弹出选择
function openTarget(action: "terminal" | "files") {
  if (accounts.value.length === 0) {
    ElMessage.error("暂无可用账户")
    return
  }
  if (accounts.value.length === 1) {
    enterTarget(action, accounts.value[0].alias)
    return
  }
  pendingAction.value = action
  targetAccount.value = ""
  targetVisible.value = true
}

// enterTarget 跳转到终端或文件浏览页，账户别名作为查询参数
function enterTarget(action: "terminal" | "files", alias: string) {
  targetVisible.value = false
  void router.push({ path: `/hosts/${hostId}/${action}`, query: { account: alias } })
}

// confirmTarget 校验选择后进入对应页面
function confirmTarget() {
  if (!targetAccount.value) {
    ElMessage.error("请选择账户")
    return
  }
  enterTarget(pendingAction.value, targetAccount.value)
}

onMounted(async () => {
  void probeWrite()
  void probeManage()
  void loadFields()
  void loadAssets()
  void loadMonitor()
  await load()
  await loadNames()
})
</script>

<template>
  <div v-loading="loading">
    <el-page-header content="主机详情" @back="router.push('/hosts')" />

    <el-card v-if="host" class="card">
      <div v-if="host.archived_at" class="archived-row">
        <el-tag type="warning" class="archived-tag">已归档</el-tag>
        <span class="archived-time">归档时间：{{ formatTime(host.archived_at) }}</span>
        <el-button type="primary" class="restore-host" @click="restore">恢复</el-button>
      </div>
      <el-descriptions :column="2" border>
        <el-descriptions-item label="名称">{{ host.name }}</el-descriptions-item>
        <el-descriptions-item label="地址">{{ host.address }}</el-descriptions-item>
        <el-descriptions-item label="端口">{{ host.port }}</el-descriptions-item>
        <el-descriptions-item label="操作系统">{{ host.os || "-" }}</el-descriptions-item>
        <el-descriptions-item label="节点">{{ nodeName || host.node_id }}</el-descriptions-item>
        <el-descriptions-item label="业务域">{{ domainName || "-" }}</el-descriptions-item>
        <el-descriptions-item label="标签" :span="2">
          <el-tag v-for="(value, key) in host.tags" :key="key" size="small" class="tag">{{ key }}={{ value }}</el-tag>
          <span v-if="Object.keys(host.tags).length === 0">-</span>
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">{{ formatTime(host.created_at) }}</el-descriptions-item>
        <el-descriptions-item label="更新时间">{{ formatTime(host.updated_at) }}</el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-card v-loading="monitorLoading" class="card monitor-card">
      <div class="card-header">
        <span>监控</span>
      </div>
      <div v-if="monitorError" class="monitor-error">{{ monitorError }}</div>
      <template v-else-if="monitor">
        <el-alert
          v-if="hasDegraded"
          class="monitor-degraded"
          type="warning"
          show-icon
          :closable="false"
          title="部分监控源暂不可用，展示最近一次成功数据"
        />
        <div v-if="monitor.sources.length === 0" class="empty">暂无映射的监控源</div>
        <div
          v-for="source in monitor.sources"
          :key="`${source.source_id}-${source.zabbix_hostid}`"
          class="monitor-source"
        >
          <div class="source-header">
            <span class="source-name">{{ source.source_name }}</span>
            <el-tag :type="monitorStatusType(source.status)" size="small">{{ monitorStatusLabel(source.status) }}</el-tag>
            <span class="source-success">最近成功：{{ formatTime(source.last_success_at) }}</span>
          </div>
          <div v-if="source.metrics.length" class="metrics">
            <div v-for="metric in source.metrics" :key="metric.key" class="metric-card">
              <div class="metric-label">{{ metric.label }}</div>
              <div class="metric-value">{{ formatMetric(metric.value, metric.units) }}</div>
            </div>
          </div>
          <div v-if="source.problems.length === 0" class="empty">暂无告警</div>
          <div v-for="problem in source.problems" :key="problem.eventid" class="problem-item">
            <el-tag :type="severityType(problem.severity)" size="small">
              {{ problem.severity }} {{ severityLabels[problem.severity] ?? problem.severity }}
            </el-tag>
            <el-tag :type="problem.status === 'resolved' ? 'success' : 'danger'" size="small">
              {{ problem.status === "resolved" ? "已恢复" : "未恢复" }}
            </el-tag>
            <span class="problem-name">{{ problem.name }}</span>
            <span class="problem-started">{{ formatTime(problem.started_at) }}</span>
            <a v-if="problem.link" :href="problem.link" target="_blank" rel="noopener">在 Zabbix 查看</a>
          </div>
        </div>
      </template>
    </el-card>

    <el-card class="card">
      <div class="card-header">
        <span>资产</span>
        <div class="header-actions">
          <el-button
            v-if="!editing"
            type="primary"
            class="asset-edit"
            :disabled="!canManage || !!host?.archived_at"
            @click="startEdit"
          >
            编辑
          </el-button>
          <template v-else>
            <el-button
              class="collect-info"
              :disabled="accounts.length === 0"
              :loading="collecting"
              @click="openCollect"
            >
              获取主机信息
            </el-button>
            <el-button class="cancel-assets" @click="cancelEdit">取消</el-button>
            <el-button type="primary" class="save-assets" :loading="savingAsset" @click="saveAssets">保存</el-button>
          </template>
        </div>
      </div>
      <div v-if="assetError" class="asset-error">{{ assetError }}</div>
      <template v-else-if="assets">
        <el-descriptions v-if="!editing" :column="2" border>
          <el-descriptions-item v-for="f in textFields" :key="f.key" :label="f.label">
            {{ assets[f.key] || "-" }}
          </el-descriptions-item>
          <el-descriptions-item v-for="f in intFields" :key="f.key" :label="f.label">
            {{ assets[f.key] ?? "-" }}
          </el-descriptions-item>
          <el-descriptions-item v-for="f in fields" :key="f.key" :label="f.label">
            {{ formatValue(assets.custom?.[f.key]) }}
          </el-descriptions-item>
        </el-descriptions>
        <el-form v-else label-width="100px" class="asset-form" @submit.prevent="saveAssets">
          <div v-if="collectHint" class="collect-hint">{{ collectHint }}</div>
          <el-form-item v-for="f in textFields" :key="f.key" :label="f.label">
            <el-input v-model="fixedForm[f.key]" :class="`field-${f.key}`" />
          </el-form-item>
          <el-form-item v-for="f in intFields" :key="f.key" :label="f.label">
            <el-input v-model="fixedForm[f.key]" :class="`field-${f.key}`" placeholder="留空表示未设置" />
          </el-form-item>
          <el-form-item v-for="f in fields" :key="f.key" :label="f.label">
            <el-input
              v-model="customForm[f.key]"
              :class="`custom-${f.key}`"
              :placeholder="f.kind === 'date' ? 'YYYY-MM-DD' : f.kind === 'number' ? '数字' : '文本'"
            />
          </el-form-item>
        </el-form>
      </template>
    </el-card>

    <el-card class="card">
      <div class="card-header">
        <span>变更历史</span>
      </div>
      <template v-if="assets">
        <div v-if="assets.history.length === 0" class="empty">暂无变更历史</div>
        <div v-for="(item, idx) in assets.history" :key="idx" class="history-item">
          <span class="history-time">{{ formatTime(item.changed_at) }}</span>
          <span class="history-actor">{{ item.actor_id || "-" }}</span>
          <span v-for="(change, field) in item.changes" :key="field" class="history-change">
            {{ field }}: {{ formatValue(change.old) }} → {{ formatValue(change.new) }}
          </span>
        </div>
      </template>
      <div v-else class="empty">-</div>
    </el-card>

    <el-card class="card">
      <div class="card-header">
        <span>SSH 主机密钥指纹</span>
      </div>
      <div class="host-key">
        <div class="host-key-current">
          当前指纹：<code>{{ host?.ssh_host_key || "未固定" }}</code>
        </div>
        <div class="host-key-edit">
          <el-input
            v-model="hostKeyInput"
            class="host-key-input"
            placeholder="SHA256:...（留空保存将清除）"
            clearable
          />
          <el-button type="primary" class="save-host-key" @click="saveHostKey(false)">保存指纹</el-button>
          <el-button class="clear-host-key" :disabled="!host?.ssh_host_key" @click="saveHostKey(true)">清除</el-button>
        </div>
      </div>
    </el-card>

    <el-card class="card">
      <div class="card-header">
        <span>账户</span>
        <div class="header-actions">
          <el-button :disabled="accounts.length === 0" @click="openTarget('terminal')">打开终端</el-button>
          <el-button :disabled="accounts.length === 0" @click="openTarget('files')">浏览文件</el-button>
          <el-button v-if="canWrite" type="primary" @click="openDialog">添加账户</el-button>
        </div>
      </div>
      <el-table :data="accounts" row-key="alias">
        <el-table-column prop="alias" label="别名" />
        <el-table-column prop="username" label="用户名" />
        <el-table-column prop="auth_type" label="认证方式" width="120" />
        <el-table-column label="更新时间">
          <template #default="{ row }">{{ formatTime(row.updated_at) }}</template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-dialog v-model="dialogVisible" title="添加账户" width="420px">
      <el-form label-width="88px" @submit.prevent="submit">
        <el-form-item label="别名">
          <el-input v-model="form.alias" placeholder="如 root" />
        </el-form-item>
        <el-form-item label="用户名">
          <el-input v-model="form.username" autocomplete="off" />
        </el-form-item>
        <el-form-item label="认证方式">
          <el-select v-model="form.auth_type">
            <el-option label="密码" value="password" />
          </el-select>
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="form.password" type="password" show-password autocomplete="new-password" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="submit">保存</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="collectAccountVisible" title="选择采集账户" width="360px">
      <el-select v-model="collectAccount" class="collect-account" placeholder="选择账户" style="width: 100%">
        <el-option
          v-for="item in accounts"
          :key="item.alias"
          :label="`${item.alias}（${item.username}）`"
          :value="item.alias"
        />
      </el-select>
      <template #footer>
        <el-button @click="collectAccountVisible = false">取消</el-button>
        <el-button type="primary" class="confirm-collect" :loading="collecting" @click="confirmCollect">获取</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="targetVisible" title="选择账户" width="360px">
      <el-select v-model="targetAccount" placeholder="选择登录账户" style="width: 100%">
        <el-option
          v-for="item in accounts"
          :key="item.alias"
          :label="`${item.alias}（${item.username}）`"
          :value="item.alias"
        />
      </el-select>
      <template #footer>
        <el-button @click="targetVisible = false">取消</el-button>
        <el-button type="primary" @click="confirmTarget">打开</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.card {
  margin-top: 16px;
}
.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.header-actions {
  display: flex;
  gap: 8px;
}
.tag {
  margin-right: 4px;
}
.archived-row {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.archived-time {
  color: var(--el-text-color-secondary);
}
.asset-error {
  color: var(--el-color-danger);
}
.asset-form {
  max-width: 640px;
}
.collect-hint {
  margin-bottom: 12px;
  color: var(--el-text-color-secondary);
}
.empty {
  color: var(--el-text-color-secondary);
}
.history-item {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.history-time,
.history-actor {
  color: var(--el-text-color-secondary);
}
.host-key-current {
  margin-bottom: 12px;
}
.host-key-edit {
  display: flex;
  gap: 8px;
  max-width: 720px;
}
.monitor-error {
  color: var(--el-color-danger);
}
.monitor-degraded {
  margin-bottom: 12px;
}
.monitor-source + .monitor-source {
  margin-top: 16px;
  padding-top: 16px;
  border-top: 1px solid var(--el-border-color-lighter);
}
.source-header {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.source-name {
  font-weight: 600;
}
.source-success {
  color: var(--el-text-color-secondary);
}
.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
  gap: 12px;
  margin-bottom: 12px;
}
.metric-card {
  padding: 10px 12px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 4px;
}
.metric-label {
  color: var(--el-text-color-secondary);
  font-size: 13px;
}
.metric-value {
  font-size: 18px;
  font-weight: 600;
  margin-top: 4px;
}
.problem-item {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid var(--el-border-color-lighter);
}
.problem-started {
  color: var(--el-text-color-secondary);
}
</style>
