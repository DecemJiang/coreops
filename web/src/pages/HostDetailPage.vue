<!-- 文件名: HostDetailPage.vue 描述: 主机详情页，展示资产与账户，按权限添加账户（客户端加密） 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, reactive, ref } from "vue"
import { useRoute, useRouter } from "vue-router"

import { ApiError, api } from "../api/client"
import {
  addHostAccount,
  getHost,
  getNodePublicKey,
  listHostAccounts,
  type Host,
  type HostAccount,
} from "../api/hosts"

// Named 节点/业务域的通用命名结构，仅用于把 ID 渲染成名称
interface Named {
  id: string
  name: string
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
const dialogVisible = ref(false)
const saving = ref(false)
// targetVisible/targetAccount/pendingAction 多账户时先选别名再进入终端或文件浏览
const targetVisible = ref(false)
const targetAccount = ref("")
const pendingAction = ref<"terminal" | "files">("terminal")
const form = reactive({ alias: "", username: "", auth_type: "password", password: "" })

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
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
  await load()
  await loadNames()
})
</script>

<template>
  <div v-loading="loading">
    <el-page-header content="主机详情" @back="router.push('/hosts')" />

    <el-card v-if="host" class="card">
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
            <el-option label="密钥" value="key" />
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
</style>
