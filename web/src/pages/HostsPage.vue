<!-- 文件名: HostsPage.vue 描述: 主机列表页，支持新增/编辑/归档/恢复、关键字/标签/资产字段筛选与服务端分页 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage, ElMessageBox } from "element-plus"
import { computed, onMounted, onUnmounted, reactive, ref } from "vue"
import { useRouter } from "vue-router"

import { ApiError, api } from "../api/client"
import { canManageCmdb } from "../api/cmdb"
import {
  archiveHost,
  batchCollectHostInfo,
  batchCreateHosts,
  createHost,
  encryptForNode,
  listHosts,
  restoreHost,
  scanHosts,
  updateHost,
  type Host,
  type ScanHostItem,
} from "../api/hosts"
import { canManageInventory } from "../api/sites"

// Named 节点/业务域的通用命名结构，仅用于把 ID 渲染成名称
interface Named {
  id: string
  name: string
}

const router = useRouter()
const hosts = ref<Host[]>([])
const nodeNames = ref<Record<string, string>>({})
const domainNames = ref<Record<string, string>>({})
const nodeOptions = ref<Named[]>([])
const domainOptions = ref<Named[]>([])
// canManage 仅控制界面入口显示，最终权限仍由后端 rbac 判定
const canManage = ref(false)
// canCollect 控制批量采集入口显示，同样仅影响界面，权限仍由后端判定
const canCollect = ref(false)

// 批量获取主机信息弹窗状态
const selectedHosts = ref<Host[]>([])
const batchCollectVisible = ref(false)
const batchCollecting = ref(false)
const batchCollectAccount = ref("")
const batchCollectError = ref("")
const batchCollectErrors = ref<{ host: string; error: string }[]>([])

// 新增/编辑主机弹窗状态
const hostDialogVisible = ref(false)
const editingHost = ref<Host | null>(null)
const savingHost = ref(false)
const formError = ref("")
const hostForm = reactive({
  node_id: "",
  name: "",
  address: "",
  port: "22",
  os: "linux",
  domain_id: "",
  tags: "",
})
const keyword = ref("")
const tag = ref("")
const idc = ref("")
const owner = ref("")
const env = ref("")
const includeArchived = ref(false)
const loading = ref(false)
const page = ref(1)
const pageSize = 20
const total = ref(0)
// showMore 控制资产更多列展开，默认不挤占基础列
const showMore = ref(false)

// IP 范围扫描与批量创建弹窗状态
const scanVisible = ref(false)
const scanning = ref(false)
const creatingScan = ref(false)
const scanError = ref("")
const scanResults = ref<ScanHostItem[]>([])
const selectedScanHosts = ref<ScanHostItem[]>([])
// scanSnapshot 保存扫描时的节点/端口/用户名快照，创建主机只使用该快照与同一份密文
const scanSnapshot = ref<{ node_id: string; port: number; username: string } | null>(null)
// scanCiphertext 保存加密后的密码密文，扫描与批量创建共用；明文密码仅在提交时短暂存在
const scanCiphertext = ref("")
const scanForm = reactive({
  node_id: "",
  range: "",
  port: "22",
  username: "",
  password: "",
})
// scanOkHosts 只展示扫描成功的地址，失败地址仅以计数提示
const scanOkHosts = computed(() => scanResults.value.filter((item) => item.ok))
const scanFailedCount = computed(() => scanResults.value.filter((item) => !item.ok).length)

// load 按当前筛选条件拉取当前页主机；多取一条用于判断是否还有下一页
async function load() {
  loading.value = true
  try {
    const offset = (page.value - 1) * pageSize
    const list = await listHosts({
      q: keyword.value.trim() || undefined,
      tag: tag.value.trim() || undefined,
      idc: idc.value.trim() || undefined,
      owner: owner.value.trim() || undefined,
      env: env.value.trim() || undefined,
      include_archived: includeArchived.value || undefined,
      limit: pageSize,
      offset: offset || undefined,
    })
    hosts.value = list
    // 后端列表接口不返回总数：满页时多留一页，否则以当前偏移量加本页条数为准
    total.value = list.length === pageSize ? offset + pageSize + 1 : offset + list.length
  } catch {
    ElMessage.error("加载主机列表失败")
  } finally {
    loading.value = false
  }
}

// loadNames 拉取节点与业务域名称映射，失败不阻塞列表展示
async function loadNames() {
  try {
    const [nodes, domains] = await Promise.all([
      api.get<Named[]>("/api/nodes"),
      api.get<Named[]>("/api/domains"),
    ])
    nodeOptions.value = nodes
    domainOptions.value = domains
    nodeNames.value = Object.fromEntries(nodes.map((n) => [n.id, n.name]))
    domainNames.value = Object.fromEntries(domains.map((d) => [d.id, d.name]))
  } catch {
    // 名称缺失时表格回退展示原始 ID
  }
}

// search 应用筛选并回到第一页
function search() {
  page.value = 1
  void load()
}

// reset 清空全部筛选条件并重新查询
function reset() {
  keyword.value = ""
  tag.value = ""
  idc.value = ""
  owner.value = ""
  env.value = ""
  includeArchived.value = false
  search()
}

// open 进入主机详情；已归档主机不提供进入详情，只允许恢复
function open(host: Host) {
  if (host.archived_at) {
    return
  }
  void router.push(`/hosts/${host.id}`)
}

// restore 恢复已归档主机并刷新列表
async function restore(host: Host) {
  try {
    await restoreHost(host.id)
    ElMessage.success("主机已恢复")
    await load()
  } catch {
    ElMessage.error("恢复主机失败")
  }
}

// openCreateHost 打开新增主机弹窗并重置默认值
function openCreateHost() {
  editingHost.value = null
  hostForm.node_id = nodeOptions.value.length === 1 ? nodeOptions.value[0].id : ""
  hostForm.name = ""
  hostForm.address = ""
  hostForm.port = "22"
  hostForm.os = "linux"
  hostForm.domain_id = ""
  hostForm.tags = ""
  formError.value = ""
  hostDialogVisible.value = true
}

// openEditHost 用当前行回填编辑表单，归档主机不提供编辑
function openEditHost(host: Host) {
  if (host.archived_at) {
    return
  }
  editingHost.value = host
  hostForm.node_id = host.node_id
  hostForm.name = host.name
  hostForm.address = host.address
  hostForm.port = String(host.port)
  hostForm.os = host.os
  hostForm.domain_id = host.domain_id ?? ""
  hostForm.tags = Object.entries(host.tags ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n")
  formError.value = ""
  hostDialogVisible.value = true
}

// parseTags 把多行 k=v 文本解析为标签对象，任一行格式错误即拒绝提交
function parseTags(text: string): { tags?: Record<string, string>; error?: string } {
  const tags: Record<string, string> = {}
  for (const raw of text.split("\n")) {
    const line = raw.trim()
    if (!line) {
      continue
    }
    const idx = line.indexOf("=")
    if (idx <= 0) {
      return { error: `标签格式应为 k=v：${line}` }
    }
    const key = line.slice(0, idx).trim()
    const value = line.slice(idx + 1).trim()
    if (!key || !value) {
      return { error: `标签格式应为 k=v：${line}` }
    }
    tags[key] = value
  }
  return { tags }
}

// errorText 把保存请求错误转为对话框内提示
function saveErrorText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "无权限保存主机"
    if (err.status === 400) return "参数不合法，请检查填写内容"
    if (err.status === 409) return "主机地址与端口冲突"
    return `保存主机失败（HTTP ${err.status}）`
  }
  return "保存主机失败"
}

// submitHost 校验表单后创建或更新主机并刷新列表
async function submitHost() {
  const address = hostForm.address.trim()
  if (!hostForm.node_id) {
    formError.value = "请选择节点"
    return
  }
  if (!address) {
    formError.value = "请输入地址"
    return
  }
  const port = Number(hostForm.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    formError.value = "端口需为 1-65535 的整数"
    return
  }
  const parsed = parseTags(hostForm.tags)
  if (parsed.error) {
    formError.value = parsed.error
    return
  }
  const input = {
    node_id: hostForm.node_id,
    name: hostForm.name.trim(),
    address,
    port,
    os: hostForm.os.trim() || "linux",
    domain_id: hostForm.domain_id || null,
    tags: parsed.tags ?? {},
  }
  savingHost.value = true
  formError.value = ""
  try {
    if (editingHost.value) {
      await updateHost(editingHost.value.id, input)
      ElMessage.success("主机已更新")
    } else {
      await createHost(input)
      ElMessage.success("主机已创建")
    }
    hostDialogVisible.value = false
    await load()
  } catch (err) {
    formError.value = saveErrorText(err)
  } finally {
    savingHost.value = false
  }
}

// archive 二次确认后归档主机，归档保留会话历史且可恢复
async function archive(host: Host) {
  try {
    await ElMessageBox.confirm(`确定归档主机“${host.name || host.address}”吗？归档后保留历史，可随时恢复。`, "归档主机", {
      type: "warning",
    })
  } catch {
    return
  }
  try {
    await archiveHost(host.id)
    ElMessage.success("主机已归档")
    await load()
  } catch (err) {
    if (err instanceof ApiError && err.status === 403) {
      ElMessage.error("无权限归档主机")
    } else {
      ElMessage.error("归档主机失败")
    }
  }
}

// resetScanState 清空扫描弹窗内的敏感信息与结果状态，避免密码/密文残留
function resetScanState() {
  scanForm.password = ""
  scanSnapshot.value = null
  scanCiphertext.value = ""
  scanResults.value = []
  selectedScanHosts.value = []
  scanError.value = ""
}

// openScanDialog 打开扫描弹窗并重置表单与状态
function openScanDialog() {
  scanForm.node_id = ""
  scanForm.range = ""
  scanForm.port = "22"
  scanForm.username = ""
  resetScanState()
  scanVisible.value = true
}

// onScanSelectionChange 同步结果表格勾选的成功主机
function onScanSelectionChange(rows: ScanHostItem[]) {
  selectedScanHosts.value = rows
}

// scanErrorText 把扫描请求错误转为弹窗内中文提示
function scanErrorText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "无权限扫描主机"
    if (err.status === 400) return "IP 范围或参数不合法"
    if (err.status === 503) return "节点不在线"
  }
  return "扫描主机失败"
}

// submitScan 校验表单、加密密码并扫描 IP 范围
async function submitScan() {
  if (!scanForm.node_id) {
    scanError.value = "请选择节点"
    return
  }
  const range = scanForm.range.trim()
  if (!range) {
    scanError.value = "请输入 IP 范围"
    return
  }
  const port = Number(scanForm.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    scanError.value = "端口需为 1-65535 的整数"
    return
  }
  const username = scanForm.username.trim()
  if (!username) {
    scanError.value = "请输入用户名"
    return
  }
  if (!scanForm.password) {
    scanError.value = "请输入密码"
    return
  }
  scanning.value = true
  scanError.value = ""
  scanResults.value = []
  selectedScanHosts.value = []
  // 固定本次扫描参数快照，后续创建主机不受弹窗内表单修改影响
  const snapshot = { node_id: scanForm.node_id, port, username }
  scanSnapshot.value = snapshot
  scanCiphertext.value = ""
  try {
    const ciphertext = await encryptForNode(snapshot.node_id, scanForm.password)
    // 加密完成后立即清空明文密码，后续流程只使用密文
    scanForm.password = ""
    scanCiphertext.value = ciphertext
    const res = await scanHosts({
      node_id: snapshot.node_id,
      range,
      port: snapshot.port,
      username: snapshot.username,
      ciphertext_b64: ciphertext,
    })
    scanResults.value = res.results
  } catch (err) {
    scanError.value = scanErrorText(err)
  } finally {
    scanning.value = false
  }
}

// createScanned 把勾选的扫描结果批量创建为主机
async function createScanned() {
  const snapshot = scanSnapshot.value
  if (!selectedScanHosts.value.length || !snapshot) {
    return
  }
  creatingScan.value = true
  scanError.value = ""
  try {
    const res = await batchCreateHosts({
      node_id: snapshot.node_id,
      port: snapshot.port,
      username: snapshot.username,
      auth_type: "password",
      ciphertext_b64: scanCiphertext.value,
      hosts: selectedScanHosts.value.map((h) => ({
        address: h.address,
        ssh_host_key: h.ssh_host_key ?? "",
      })),
    })
    if (res.errors.length) {
      scanError.value = res.errors.map((e) => `${e.address}: ${e.error}`).join("；")
      const createdAddresses = new Set(res.created.map((h) => h.address))
      scanResults.value = scanResults.value.filter((item) => !createdAddresses.has(item.address))
      selectedScanHosts.value = []
      await load()
      return
    }
    ElMessage.success(`已创建 ${res.created.length} 台主机`)
    scanVisible.value = false
    await load()
  } catch (err) {
    scanError.value = err instanceof ApiError && err.status === 403 ? "无权限创建主机" : "批量创建主机失败"
  } finally {
    creatingScan.value = false
  }
}

// isHostSelectable 归档主机不允许勾选参与批量采集
function isHostSelectable(row: Host): boolean {
  return !row.archived_at
}

// onHostSelectionChange 同步主表格勾选的主机
function onHostSelectionChange(rows: Host[]) {
  selectedHosts.value = rows
}

// openBatchCollect 打开批量采集弹窗并重置输入与错误
function openBatchCollect() {
  batchCollectAccount.value = ""
  batchCollectError.value = ""
  batchCollectErrors.value = []
  batchCollectVisible.value = true
}

// confirmBatchCollect 批量采集所选主机信息并写入资产字段
async function confirmBatchCollect() {
  if (batchCollecting.value || selectedHosts.value.length === 0) {
    return
  }
  batchCollecting.value = true
  batchCollectError.value = ""
  batchCollectErrors.value = []
  try {
    const hostsById = new Map(selectedHosts.value.map((h) => [h.id, h]))
    const res = await batchCollectHostInfo(
      selectedHosts.value.map((h) => h.id),
      batchCollectAccount.value.trim() || undefined,
    )
    if (res.updated > 0) {
      ElMessage.success(`已更新 ${res.updated} 台主机资产`)
    }
    batchCollectErrors.value = res.results
      .filter((r) => r.status === "failed")
      .map((r) => {
        const h = hostsById.get(r.host_id)
        const host = h ? (h.name ? `${h.name}（${h.address}）` : h.address) : r.host_id
        return { host, error: r.error || "采集失败" }
      })
    await load()
    selectedHosts.value = []
    if (res.failed === 0) {
      batchCollectVisible.value = false
    }
  } catch (err) {
    batchCollectError.value =
      err instanceof ApiError && err.status === 403 ? "无权限" : "批量获取主机信息失败"
  } finally {
    batchCollecting.value = false
  }
}

onMounted(() => {
  void load()
  void loadNames()
  void canManageInventory().then((ok) => {
    canManage.value = ok
  })
  void canManageCmdb()
    .then((ok) => {
      canCollect.value = ok
    })
    .catch(() => {
      canCollect.value = false
    })
})

onUnmounted(resetScanState)
</script>

<template>
  <div>
    <el-card>
      <div class="filters">
        <el-input
          v-model="keyword"
          placeholder="按名称/地址/负责人/用途/资产编号搜索"
          clearable
          class="filter"
          @keyup.enter="search"
          @clear="search"
        />
        <el-input
          v-model="tag"
          placeholder="标签筛选，如 env=prod"
          clearable
          class="filter filter-tag"
          @keyup.enter="search"
          @clear="search"
        />
        <el-input
          v-model="idc"
          placeholder="机房"
          clearable
          class="filter filter-idc"
          @keyup.enter="search"
          @clear="search"
        />
        <el-input
          v-model="owner"
          placeholder="负责人"
          clearable
          class="filter filter-owner"
          @keyup.enter="search"
          @clear="search"
        />
        <el-input
          v-model="env"
          placeholder="环境"
          clearable
          class="filter filter-env"
          @keyup.enter="search"
          @clear="search"
        />
        <el-checkbox v-model="includeArchived" @change="search">显示已归档</el-checkbox>
        <el-button type="primary" class="search-button" @click="search">查询</el-button>
        <el-button class="reset-button" @click="reset">清空</el-button>
      </div>
    </el-card>

    <el-card class="table-card">
      <div class="table-toolbar">
        <el-button v-if="canManage" type="primary" class="add-host" @click="openCreateHost">新增主机</el-button>
        <el-button v-if="canManage" class="scan-hosts" @click="openScanDialog">IP 范围扫描</el-button>
        <el-button
          v-if="canCollect"
          class="batch-collect"
          :disabled="selectedHosts.length === 0"
          @click="openBatchCollect"
        >
          批量获取主机信息
        </el-button>
        <span class="toolbar-spacer" />
        <el-button link type="primary" class="toggle-more-columns" @click="showMore = !showMore">
          {{ showMore ? "收起更多列" : "更多列" }}
        </el-button>
      </div>
      <el-table
        v-loading="loading"
        :data="hosts"
        row-key="id"
        class="clickable hosts-table"
        @row-click="open"
        @selection-change="onHostSelectionChange"
      >
        <el-table-column type="selection" width="44" :selectable="isHostSelectable" />
        <el-table-column label="名称">
          <template #default="{ row }">
            {{ row.name }}
            <el-tag v-if="row.archived_at" type="warning" size="small" class="archived-tag">已归档</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="address" label="地址" />
        <el-table-column prop="port" label="端口" width="90" />
        <el-table-column label="节点">
          <template #default="{ row }">{{ nodeNames[row.node_id] || row.node_id }}</template>
        </el-table-column>
        <el-table-column label="业务域">
          <template #default="{ row }">
            {{ row.domain_id ? domainNames[row.domain_id] || row.domain_id : "-" }}
          </template>
        </el-table-column>
        <el-table-column label="标签">
          <template #default="{ row }">
            <el-tag v-for="(value, key) in row.tags" :key="key" size="small" class="tag">{{ key }}={{ value }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column v-if="showMore" label="机房">
          <template #default="{ row }">{{ row.idc || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="机柜">
          <template #default="{ row }">{{ row.rack || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="负责人">
          <template #default="{ row }">{{ row.owner || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="环境">
          <template #default="{ row }">{{ row.env || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="用途">
          <template #default="{ row }">{{ row.purpose || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="资产编号">
          <template #default="{ row }">{{ row.asset_no || "-" }}</template>
        </el-table-column>
        <el-table-column v-if="showMore" label="CPU/内存/磁盘">
          <template #default="{ row }">
            {{ row.cpu_cores ?? "-" }} / {{ row.mem_mb ?? "-" }} / {{ row.disk_gb ?? "-" }}
          </template>
        </el-table-column>
        <el-table-column label="操作" width="220">
          <template #default="{ row }">
            <el-button
              v-if="row.archived_at && canManage"
              size="small"
              type="primary"
              class="restore-host"
              @click.stop="restore(row)"
            >
              恢复
            </el-button>
            <el-button v-if="!row.archived_at" link type="primary" class="open-host" @click.stop="open(row)">
              详情
            </el-button>
            <el-button
              v-if="canManage && !row.archived_at"
              link
              type="primary"
              class="edit-host"
              @click.stop="openEditHost(row)"
            >
              编辑
            </el-button>
            <el-button
              v-if="canManage && !row.archived_at"
              link
              type="danger"
              class="archive-host"
              @click.stop="archive(row)"
            >
              归档
            </el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-pagination
        v-model:current-page="page"
        :page-size="pageSize"
        :total="total"
        layout="prev, pager, next, total"
        class="pagination"
        @current-change="load"
      />
    </el-card>

    <el-dialog v-model="hostDialogVisible" :title="editingHost ? '编辑主机' : '新增主机'" width="560px">
      <el-form label-width="90px">
        <el-form-item label="节点" required>
          <el-select v-model="hostForm.node_id" class="host-node" placeholder="选择节点" filterable>
            <el-option v-for="n in nodeOptions" :key="n.id" :label="n.name" :value="n.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="名称">
          <el-input v-model="hostForm.name" class="host-name" placeholder="如 web-01" />
        </el-form-item>
        <el-form-item label="地址" required>
          <el-input v-model="hostForm.address" class="host-address" placeholder="如 10.0.0.1" />
        </el-form-item>
        <el-form-item label="端口" required>
          <el-input v-model="hostForm.port" class="host-port" />
        </el-form-item>
        <el-form-item label="操作系统">
          <el-input v-model="hostForm.os" class="host-os" placeholder="linux" />
        </el-form-item>
        <el-form-item label="业务域">
          <el-select v-model="hostForm.domain_id" class="host-domain" placeholder="可选" clearable>
            <el-option v-for="d in domainOptions" :key="d.id" :label="d.name" :value="d.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="标签">
          <el-input
            v-model="hostForm.tags"
            type="textarea"
            class="host-tags"
            :rows="3"
            placeholder="每行一个 k=v，如 env=prod"
          />
        </el-form-item>
        <div v-if="formError" class="form-error">{{ formError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="hostDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-host" :loading="savingHost" @click="submitHost">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="batchCollectVisible"
      title="批量获取主机信息"
      width="560px"
      class="batch-collect-dialog"
    >
      <p class="batch-collect-count">已选择 {{ selectedHosts.length }} 台主机</p>
      <p class="batch-collect-hint">采集成功后将直接写入所选主机的 CPU 核数/内存/磁盘资产字段</p>
      <el-form label-width="90px">
        <el-form-item label="账户别名">
          <el-input
            v-model="batchCollectAccount"
            class="batch-collect-account"
            placeholder="可选，留空使用主机默认账户"
          />
        </el-form-item>
      </el-form>
      <div v-if="batchCollectError" class="batch-collect-error">{{ batchCollectError }}</div>
      <ul v-if="batchCollectErrors.length" class="batch-collect-errors">
        <li v-for="item in batchCollectErrors" :key="item.host">{{ item.host }}：{{ item.error }}</li>
      </ul>
      <template #footer>
        <el-button @click="batchCollectVisible = false">取消</el-button>
        <el-button
          type="primary"
          class="confirm-batch-collect"
          :loading="batchCollecting"
          :disabled="batchCollecting"
          @click="confirmBatchCollect"
        >
          开始采集
        </el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="scanVisible"
      title="IP 范围扫描"
      width="640px"
      class="scan-dialog"
      @closed="resetScanState"
    >
      <el-form label-width="90px">
        <el-form-item label="节点" required>
          <el-select v-model="scanForm.node_id" class="scan-node" placeholder="选择节点" filterable>
            <el-option v-for="n in nodeOptions" :key="n.id" :label="n.name" :value="n.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="IP 范围" required>
          <el-input v-model="scanForm.range" class="scan-range" placeholder="如 192.168.1.1-100" />
        </el-form-item>
        <el-form-item label="端口" required>
          <el-input v-model="scanForm.port" class="scan-port" />
        </el-form-item>
        <el-form-item label="用户名" required>
          <el-input v-model="scanForm.username" class="scan-username" />
        </el-form-item>
        <el-form-item label="密码" required>
          <el-input v-model="scanForm.password" type="password" show-password class="scan-password" />
        </el-form-item>
        <div v-if="scanError" class="scan-error">{{ scanError }}</div>
        <div v-if="scanOkHosts.length || scanFailedCount" class="scan-summary">
          <span v-if="scanFailedCount" class="scan-failed">{{ scanFailedCount }} 个地址扫描失败</span>
        </div>
        <el-table
          v-if="scanResults.length"
          :data="scanOkHosts"
          class="scan-results"
          @selection-change="onScanSelectionChange"
        >
          <el-table-column type="selection" width="44" />
          <el-table-column prop="address" label="地址" />
          <el-table-column label="指纹">
            <template #default="{ row }">{{ row.ssh_host_key || "-" }}</template>
          </el-table-column>
        </el-table>
      </el-form>
      <template #footer>
        <el-button @click="scanVisible = false">取消</el-button>
        <el-button type="primary" class="submit-scan" :loading="scanning" @click="submitScan">
          扫描
        </el-button>
        <el-button
          type="primary"
          class="create-scanned"
          :disabled="selectedScanHosts.length === 0"
          :loading="creatingScan"
          @click="createScanned"
        >
          创建所选主机
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}
.filter {
  max-width: 240px;
}
.table-card {
  margin-top: 16px;
}
.table-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.toolbar-spacer {
  flex: 1;
}
.host-node,
.host-domain {
  width: 100%;
}
.form-error,
.scan-error,
.batch-collect-error {
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
.batch-collect-hint {
  color: var(--el-text-color-secondary);
  margin-bottom: 12px;
}
.batch-collect-errors {
  color: var(--el-color-danger);
  padding-left: 20px;
  margin-bottom: 8px;
}
.scan-summary {
  margin-bottom: 8px;
}
.scan-failed {
  color: var(--el-color-warning);
}
.clickable :deep(.el-table__row) {
  cursor: pointer;
}
.tag {
  margin-right: 4px;
}
.archived-tag {
  margin-left: 6px;
}
.pagination {
  margin-top: 16px;
  justify-content: flex-end;
}
</style>
