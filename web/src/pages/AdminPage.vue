<!-- 文件名: AdminPage.vue 描述: 系统管理页，平台管理员管理用户、用户组、角色与授权 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage, ElMessageBox } from "element-plus"
import { computed, onMounted, reactive, ref, watch } from "vue"

import {
  createGrant,
  createGroup,
  createRole,
  createUser,
  deleteGrant,
  deleteGroup,
  deleteRole,
  listAllGrants,
  listGroups,
  listRoles,
  listUsers,
  resetUserPassword,
  updateGroup,
  updateRole,
  updateUser,
  type AdminGrant,
  type GroupInfo,
  type RoleInfo,
  type UserInfo,
} from "../api/admin"
import { ApiError, api } from "../api/client"
import { listHosts, type Host } from "../api/hosts"

// 可分配动作与后端 rbac.KnownActions 保持一致，不含 platform:admin
const ACTIONS = [
  "host:terminal",
  "host:sftp",
  "host:exec",
  "deploy:run",
  "cmdb:read",
  "cmdb:manage",
  "monitor:view",
  "audit:view",
  "grant:manage",
  "inventory:manage",
]

// 授权范围类型选项
const SCOPE_TYPES = [
  { label: "全局", value: "global" },
  { label: "业务域", value: "domain" },
  { label: "主机", value: "host" },
  { label: "标签", value: "tag" },
]

// 授权效果选项；后端空值默认 allow
const EFFECT_OPTIONS = [
  { label: "允许", value: "allow" },
  { label: "拒绝", value: "deny" },
]

// 当前页签
const activeTab = ref("users")
// 初始化加载失败提示（任一接口 403 等错误时展示）
const loadError = ref("")
const loading = ref(false)
// 当前登录用户 ID，用于禁用自身的停用与降权操作
const currentUserId = ref("")

const users = ref<UserInfo[]>([])
const groups = ref<GroupInfo[]>([])
const roles = ref<RoleInfo[]>([])
const grants = ref<AdminGrant[]>([])
// 授权范围的业务域/主机可选项，复用现有列表接口
interface DomainOption {
  id: string
  name: string
}
const domainOptions = ref<DomainOption[]>([])
const hostOptions = ref<Host[]>([])

// errorText 把请求错误转为中文提示；400/404/409 展示后端原因，403 保持无权限文案
function errorText(prefix: string, err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return `${prefix}：无权限（HTTP 403）`
    if ((err.status === 400 || err.status === 404 || err.status === 409) && err.detail) {
      return `${prefix}：${err.detail}（HTTP ${err.status}）`
    }
    return `${prefix}（HTTP ${err.status}）`
  }
  return prefix
}

// showLoadError 记录并提示初始化失败，页面保持可用
function showLoadError(err: unknown) {
  const message = errorText("加载系统管理数据失败", err)
  loadError.value = message
  ElMessage.error(message)
}

// loadMe 加载当前用户，失败时不影响其余数据加载
async function loadMe() {
  try {
    const me = await api.get<{ id: string }>("/api/me")
    currentUserId.value = me.id
  } catch (err) {
    showLoadError(err)
  }
}

// loadUsers 拉取用户列表
async function loadUsers() {
  try {
    users.value = await listUsers()
  } catch (err) {
    showLoadError(err)
  }
}

// loadGroups 拉取用户组列表
async function loadGroups() {
  try {
    groups.value = await listGroups()
  } catch (err) {
    showLoadError(err)
  }
}

// loadRoles 拉取角色列表
async function loadRoles() {
  try {
    roles.value = await listRoles()
  } catch (err) {
    showLoadError(err)
  }
}

// loadGrants 按当前筛选条件拉取授权列表
async function loadGrants() {
  try {
    grants.value = await listAllGrants({
      subject_type: grantFilter.subject_type || undefined,
      subject_id: grantFilter.subject_id || undefined,
    })
  } catch (err) {
    showLoadError(err)
  }
}

// loadScopeOptions 加载业务域与主机选项供授权范围多选；单项失败不阻塞页面
async function loadScopeOptions() {
  const [domainsRes, hostsRes] = await Promise.allSettled([
    api.get<DomainOption[]>("/api/domains"),
    listHosts({ limit: 500 }),
  ])
  if (domainsRes.status === "fulfilled") domainOptions.value = domainsRes.value
  if (hostsRes.status === "fulfilled") hostOptions.value = hostsRes.value
}

// ===== 用户管理 =====
const userDialogVisible = ref(false)
const editingUser = ref<UserInfo | null>(null)
const userForm = reactive({
  username: "",
  display_name: "",
  password: "",
  is_platform_admin: false,
  is_active: true,
})
const userError = ref("")
const savingUser = ref(false)

// editingSelf 判断正在编辑的是否为当前登录用户，自身不可停用或降权
const editingSelf = computed(
  () => editingUser.value !== null && editingUser.value.id === currentUserId.value,
)

// openAddUser 打开新建用户对话框
function openAddUser() {
  editingUser.value = null
  userForm.username = ""
  userForm.display_name = ""
  userForm.password = ""
  userForm.is_platform_admin = false
  userForm.is_active = true
  userError.value = ""
  userDialogVisible.value = true
}

// openEditUser 打开编辑用户对话框并回填当前值
function openEditUser(user: UserInfo) {
  editingUser.value = user
  userForm.username = user.username
  userForm.display_name = user.display_name
  userForm.password = ""
  userForm.is_platform_admin = user.is_platform_admin
  userForm.is_active = user.is_active
  userError.value = ""
  userDialogVisible.value = true
}

// clearUserPassword 关闭用户对话框后不保留密码明文
function clearUserPassword() {
  userForm.password = ""
}

// submitUser 校验并提交新建或编辑用户，成功后刷新列表
async function submitUser() {
  savingUser.value = true
  userError.value = ""
  try {
    if (editingUser.value) {
      await updateUser(editingUser.value.id, {
        display_name: userForm.display_name.trim(),
        is_platform_admin: userForm.is_platform_admin,
        is_active: userForm.is_active,
      })
      ElMessage.success("用户已更新")
    } else {
      const username = userForm.username.trim()
      if (!username) {
        userError.value = "请输入用户名"
        return
      }
      if (!userForm.password) {
        userError.value = "请输入密码"
        return
      }
      await createUser({
        username,
        display_name: userForm.display_name.trim(),
        password: userForm.password,
        is_platform_admin: userForm.is_platform_admin,
      })
      // 密码明文不保留
      userForm.password = ""
      ElMessage.success("用户已创建")
    }
    userDialogVisible.value = false
    await loadUsers()
  } catch (err) {
    userError.value = errorText(editingUser.value ? "更新用户失败" : "创建用户失败", err)
  } finally {
    savingUser.value = false
  }
}

// toggleUserActive 切换用户启用状态，失败时重新加载恢复开关
async function toggleUserActive(user: UserInfo) {
  try {
    await updateUser(user.id, {
      display_name: user.display_name,
      is_platform_admin: user.is_platform_admin,
      is_active: user.is_active,
    })
    ElMessage.success(user.is_active ? "用户已启用" : "用户已停用")
  } catch (err) {
    ElMessage.error(errorText("更新用户状态失败", err))
    await loadUsers()
  }
}

// 重置密码对话框状态；明文只保存在内存中，提交后立即清空
const passwordDialogVisible = ref(false)
const passwordTarget = ref<UserInfo | null>(null)
const passwordValue = ref("")
const passwordError = ref("")
const savingPassword = ref(false)

// openResetPassword 打开重置密码对话框
function openResetPassword(user: UserInfo) {
  passwordTarget.value = user
  passwordValue.value = ""
  passwordError.value = ""
  passwordDialogVisible.value = true
}

// clearPassword 清空重置密码表单中的明文
function clearPassword() {
  passwordValue.value = ""
}

// submitResetPassword 提交新密码，无论成功失败都不保留明文
async function submitResetPassword() {
  if (!passwordTarget.value) return
  if (!passwordValue.value) {
    passwordError.value = "请输入新密码"
    return
  }
  savingPassword.value = true
  passwordError.value = ""
  try {
    await resetUserPassword(passwordTarget.value.id, passwordValue.value)
    passwordDialogVisible.value = false
    ElMessage.success("密码已重置")
  } catch (err) {
    passwordError.value = errorText("重置密码失败", err)
  } finally {
    savingPassword.value = false
    passwordValue.value = ""
  }
}

// ===== 用户组管理 =====
const groupDialogVisible = ref(false)
const editingGroup = ref<GroupInfo | null>(null)
const groupForm = reactive({ name: "", description: "", member_ids: [] as string[] })
const groupError = ref("")
const savingGroup = ref(false)

// openAddGroup 打开新建用户组对话框
function openAddGroup() {
  editingGroup.value = null
  groupForm.name = ""
  groupForm.description = ""
  groupForm.member_ids = []
  groupError.value = ""
  groupDialogVisible.value = true
}

// openEditGroup 打开编辑用户组对话框并回填成员
function openEditGroup(group: GroupInfo) {
  editingGroup.value = group
  groupForm.name = group.name
  groupForm.description = group.description
  groupForm.member_ids = group.members.map((m) => m.id)
  groupError.value = ""
  groupDialogVisible.value = true
}

// submitGroup 提交新建或更新用户组，成功后刷新列表
async function submitGroup() {
  const name = groupForm.name.trim()
  if (!name) {
    groupError.value = "请输入用户组名称"
    return
  }
  savingGroup.value = true
  groupError.value = ""
  const payload = {
    name,
    description: groupForm.description.trim(),
    member_ids: [...groupForm.member_ids],
  }
  try {
    if (editingGroup.value) {
      await updateGroup(editingGroup.value.id, payload)
      ElMessage.success("用户组已更新")
    } else {
      await createGroup(payload)
      ElMessage.success("用户组已创建")
    }
    groupDialogVisible.value = false
    await loadGroups()
  } catch (err) {
    groupError.value = errorText(editingGroup.value ? "更新用户组失败" : "创建用户组失败", err)
  } finally {
    savingGroup.value = false
  }
}

// removeGroup 确认后删除用户组并刷新列表
async function removeGroup(group: GroupInfo) {
  try {
    await ElMessageBox.confirm(`确定删除用户组“${group.name}”吗？`, "删除用户组", {
      type: "warning",
      confirmButtonText: "删除",
      cancelButtonText: "取消",
    })
  } catch {
    return
  }
  try {
    await deleteGroup(group.id)
    ElMessage.success("用户组已删除")
    await loadGroups()
    await loadGrants()
  } catch (err) {
    ElMessage.error(errorText("删除用户组失败", err))
  }
}

// ===== 角色管理 =====
const roleDialogVisible = ref(false)
const editingRole = ref<RoleInfo | null>(null)
const roleForm = reactive({ name: "", description: "", actions: [] as string[] })
const roleError = ref("")
const savingRole = ref(false)

// openAddRole 打开新建角色对话框
function openAddRole() {
  editingRole.value = null
  roleForm.name = ""
  roleForm.description = ""
  roleForm.actions = []
  roleError.value = ""
  roleDialogVisible.value = true
}

// openEditRole 打开编辑角色对话框并回填动作
function openEditRole(role: RoleInfo) {
  editingRole.value = role
  roleForm.name = role.name
  roleForm.description = role.description
  roleForm.actions = [...role.actions]
  roleError.value = ""
  roleDialogVisible.value = true
}

// submitRole 提交新建或更新角色，成功后刷新列表
async function submitRole() {
  const name = roleForm.name.trim()
  if (!name) {
    roleError.value = "请输入角色名称"
    return
  }
  if (roleForm.actions.length === 0) {
    roleError.value = "请至少选择一个动作"
    return
  }
  savingRole.value = true
  roleError.value = ""
  const payload = {
    name,
    description: roleForm.description.trim(),
    actions: [...roleForm.actions],
  }
  try {
    if (editingRole.value) {
      await updateRole(editingRole.value.id, payload)
      ElMessage.success("角色已更新")
    } else {
      await createRole(payload)
      ElMessage.success("角色已创建")
    }
    roleDialogVisible.value = false
    await loadRoles()
  } catch (err) {
    roleError.value = errorText(editingRole.value ? "更新角色失败" : "创建角色失败", err)
  } finally {
    savingRole.value = false
  }
}

// removeRole 确认后删除角色并刷新列表
async function removeRole(role: RoleInfo) {
  try {
    await ElMessageBox.confirm(`确定删除角色“${role.name}”吗？`, "删除角色", {
      type: "warning",
      confirmButtonText: "删除",
      cancelButtonText: "取消",
    })
  } catch {
    return
  }
  try {
    await deleteRole(role.id)
    ElMessage.success("角色已删除")
    await loadRoles()
  } catch (err) {
    ElMessage.error(errorText("删除角色失败", err))
  }
}

// ===== 授权管理 =====
const grantFilter = reactive({ subject_type: "", subject_id: "" })
// 筛选主体下拉选项随主体类型变化
const filterSubjectOptions = computed(() => {
  if (grantFilter.subject_type === "group") {
    return groups.value.map((g) => ({ value: g.id, label: g.name }))
  }
  if (grantFilter.subject_type === "user") {
    return users.value.map((u) => ({ value: u.id, label: u.display_name || u.username }))
  }
  return []
})

// onGrantFilterTypeChange 切换主体类型时清空主体筛选并重新加载
function onGrantFilterTypeChange() {
  grantFilter.subject_id = ""
  void loadGrants()
}

const grantDialogVisible = ref(false)
const savingGrant = ref(false)
const grantError = ref("")

// 标签键值对行
interface TagPair {
  key: string
  value: string
}

const grantForm = reactive({
  subject_type: "group",
  subject_id: "",
  role_id: "",
  actions: [] as string[],
  scope_type: "global",
  scope_ids: [] as string[],
  account_alias: "",
  effect: "allow",
  tagPairs: [{ key: "", value: "" }] as TagPair[],
})

// 新建授权主体下拉选项随主体类型变化
const subjectOptions = computed(() => {
  if (grantForm.subject_type === "group") {
    return groups.value.map((g) => ({ value: g.id, label: g.name }))
  }
  return users.value.map((u) => ({ value: u.id, label: u.display_name || u.username }))
})

// 切换主体类型后清空已选主体，避免残留不匹配的 ID
watch(
  () => grantForm.subject_type,
  () => {
    grantForm.subject_id = ""
  },
)

// 授权范围可选项随范围类型切换，提交时只使用 ID
const scopeOptions = computed(() => {
  if (grantForm.scope_type === "domain") {
    return domainOptions.value.map((d) => ({ value: d.id, label: d.name }))
  }
  if (grantForm.scope_type === "host") {
    return hostOptions.value.map((h) => ({
      value: h.id,
      label: h.name ? `${h.name}（${h.address}）` : h.address,
    }))
  }
  return []
})

// 切换范围类型后清空已选 ID，避免提交与当前类型不匹配的值
watch(
  () => grantForm.scope_type,
  () => {
    grantForm.scope_ids = []
  },
)

// openAddGrant 打开新建授权对话框并重置表单
function openAddGrant() {
  grantForm.subject_type = "group"
  grantForm.subject_id = ""
  grantForm.role_id = ""
  grantForm.actions = []
  grantForm.scope_type = "global"
  grantForm.scope_ids = []
  grantForm.account_alias = ""
  grantForm.effect = "allow"
  grantForm.tagPairs = [{ key: "", value: "" }]
  grantError.value = ""
  grantDialogVisible.value = true
}

// addTagPair 增加一行标签键值输入
function addTagPair() {
  grantForm.tagPairs.push({ key: "", value: "" })
}

// removeTagPair 删除指定标签键值行，至少保留一行
function removeTagPair(index: number) {
  if (grantForm.tagPairs.length <= 1) {
    grantForm.tagPairs[0].key = ""
    grantForm.tagPairs[0].value = ""
    return
  }
  grantForm.tagPairs.splice(index, 1)
}

// submitGrant 校验并提交新建授权，成功后刷新授权列表
async function submitGrant() {
  if (!grantForm.subject_id) {
    grantError.value = "请选择主体"
    return
  }
  if (!grantForm.role_id && grantForm.actions.length === 0) {
    grantError.value = "请选择角色或至少一个动作"
    return
  }
  let scopeIDs: string[] = []
  let scopeTags: Record<string, string> = {}
  if (grantForm.scope_type === "domain" || grantForm.scope_type === "host") {
    scopeIDs = grantForm.scope_ids.map((id) => id.trim()).filter(Boolean)
    if (scopeIDs.length === 0) {
      grantError.value = grantForm.scope_type === "domain" ? "请选择业务域" : "请选择主机"
      return
    }
  }
  if (grantForm.scope_type === "tag") {
    for (const pair of grantForm.tagPairs) {
      const key = pair.key.trim()
      const value = pair.value.trim()
      if (key && value) scopeTags[key] = value
    }
    if (Object.keys(scopeTags).length === 0) {
      grantError.value = "请输入标签键值"
      return
    }
  }
  savingGrant.value = true
  grantError.value = ""
  try {
    await createGrant({
      subject_type: grantForm.subject_type,
      subject_id: grantForm.subject_id,
      actions: [...grantForm.actions],
      role_id: grantForm.role_id || null,
      scope_type: grantForm.scope_type,
      scope_ids: scopeIDs,
      scope_tags: scopeTags,
      account_alias: grantForm.account_alias.trim(),
      effect: grantForm.effect,
    })
    grantDialogVisible.value = false
    ElMessage.success("授权已创建")
    await loadGrants()
  } catch (err) {
    grantError.value = errorText("创建授权失败", err)
  } finally {
    savingGrant.value = false
  }
}

// revokeGrant 确认后撤销授权并刷新列表
async function revokeGrant(grant: AdminGrant) {
  try {
    await ElMessageBox.confirm(
      `确定撤销主体“${grant.subject_name || grant.subject_id}”的授权吗？`,
      "撤销授权",
      {
        type: "warning",
        confirmButtonText: "撤销",
        cancelButtonText: "取消",
      },
    )
  } catch {
    return
  }
  try {
    await deleteGrant(grant.id)
    ElMessage.success("授权已撤销")
    await loadGrants()
  } catch (err) {
    ElMessage.error(errorText("撤销授权失败", err))
  }
}

// subjectTypeText 把主体类型转为中文
function subjectTypeText(value: string): string {
  if (value === "group") return "用户组"
  if (value === "user") return "用户"
  return value
}

// formatScope 把授权范围渲染为可读文本
function formatScope(grant: AdminGrant): string {
  if (grant.scope_type === "global") return "全局"
  if (grant.scope_type === "tag") {
    const pairs = Object.entries(grant.scope_tags).map(([k, v]) => `${k}=${v}`)
    return pairs.length > 0 ? `标签: ${pairs.join(", ")}` : "标签"
  }
  return `${grant.scope_type}: ${grant.scope_ids.join(", ")}`
}

// formatEffect 把授权效果转为中文
function formatEffect(effect: string): string {
  if (effect === "deny") return "拒绝"
  if (effect === "allow") return "允许"
  return effect || "允许"
}

onMounted(() => {
  loading.value = true
  void Promise.allSettled([
    loadMe(),
    loadUsers(),
    loadGroups(),
    loadRoles(),
    loadGrants(),
    loadScopeOptions(),
  ]).then(() => {
    loading.value = false
  })
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">系统管理</span>
      </div>

      <el-alert
        v-if="loadError"
        class="admin-error"
        :title="loadError"
        type="error"
        :closable="false"
        show-icon
      />

      <el-tabs v-model="activeTab">
        <el-tab-pane label="用户" name="users">
          <div class="toolbar">
            <el-button type="primary" class="add-user" @click="openAddUser">新建用户</el-button>
          </div>
          <el-table v-loading="loading" :data="users" row-key="id" empty-text="暂无用户">
            <el-table-column prop="username" label="用户名" min-width="140" />
            <el-table-column prop="display_name" label="显示名" min-width="140" />
            <el-table-column prop="source" label="来源" width="100" />
            <el-table-column label="平台管理员" width="120">
              <template #default="{ row }">{{ row.is_platform_admin ? "是" : "否" }}</template>
            </el-table-column>
            <el-table-column label="启用" width="100">
              <template #default="{ row }">
                <el-switch
                  v-model="row.is_active"
                  class="toggle-user"
                  :disabled="row.id === currentUserId"
                  @change="toggleUserActive(row)"
                />
              </template>
            </el-table-column>
            <el-table-column label="操作" width="200">
              <template #default="{ row }">
                <el-button link type="primary" class="edit-user" @click="openEditUser(row)">
                  编辑
                </el-button>
                <el-button
                  v-if="row.source === 'local'"
                  link
                  type="primary"
                  class="reset-password"
                  @click="openResetPassword(row)"
                >
                  重置密码
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="用户组" name="groups">
          <div class="toolbar">
            <el-button type="primary" class="add-group" @click="openAddGroup">新建用户组</el-button>
          </div>
          <el-table v-loading="loading" :data="groups" row-key="id" empty-text="暂无用户组">
            <el-table-column prop="name" label="名称" min-width="160" />
            <el-table-column prop="description" label="描述" min-width="200" />
            <el-table-column label="成员" min-width="200">
              <template #default="{ row }">
                {{ row.members.map((m: { display_name: string; username: string }) => m.display_name || m.username).join(", ") || "-" }}
              </template>
            </el-table-column>
            <el-table-column label="操作" width="160">
              <template #default="{ row }">
                <el-button link type="primary" class="edit-group" @click="openEditGroup(row)">
                  编辑
                </el-button>
                <el-button link type="danger" class="delete-group" @click="removeGroup(row)">
                  删除
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="角色" name="roles">
          <div class="toolbar">
            <el-button type="primary" class="add-role" @click="openAddRole">新建角色</el-button>
          </div>
          <el-table v-loading="loading" :data="roles" row-key="id" empty-text="暂无角色">
            <el-table-column prop="name" label="名称" min-width="140" />
            <el-table-column prop="description" label="描述" min-width="180" />
            <el-table-column label="动作" min-width="260">
              <template #default="{ row }">{{ row.actions.join(", ") }}</template>
            </el-table-column>
            <el-table-column label="操作" width="160">
              <template #default="{ row }">
                <el-button link type="primary" class="edit-role" @click="openEditRole(row)">
                  编辑
                </el-button>
                <el-button link type="danger" class="delete-role" @click="removeRole(row)">
                  删除
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>

        <el-tab-pane label="授权" name="grants">
          <div class="toolbar">
            <el-select
              v-model="grantFilter.subject_type"
              class="grant-filter-type"
              placeholder="全部主体"
              clearable
              @change="onGrantFilterTypeChange"
            >
              <el-option label="用户" value="user" />
              <el-option label="用户组" value="group" />
            </el-select>
            <el-select
              v-model="grantFilter.subject_id"
              class="grant-filter-subject"
              placeholder="全部主体对象"
              clearable
              :disabled="!grantFilter.subject_type"
              @change="loadGrants"
            >
              <el-option
                v-for="option in filterSubjectOptions"
                :key="option.value"
                :label="option.label"
                :value="option.value"
              />
            </el-select>
            <el-button type="primary" class="add-grant" @click="openAddGrant">新建授权</el-button>
          </div>
          <el-table v-loading="loading" :data="grants" row-key="id" empty-text="暂无授权">
            <el-table-column prop="id" label="ID" min-width="220" />
            <el-table-column label="主体类型" width="100">
              <template #default="{ row }">{{ subjectTypeText(row.subject_type) }}</template>
            </el-table-column>
            <el-table-column prop="subject_name" label="主体" min-width="140" />
            <el-table-column label="角色" min-width="120">
              <template #default="{ row }">{{ row.role_name || "-" }}</template>
            </el-table-column>
            <el-table-column label="动作" min-width="200">
              <template #default="{ row }">{{ row.actions.join(", ") || "-" }}</template>
            </el-table-column>
            <el-table-column label="范围" min-width="180">
              <template #default="{ row }">{{ formatScope(row) }}</template>
            </el-table-column>
            <el-table-column label="账户别名" width="110">
              <template #default="{ row }">{{ row.account_alias || "-" }}</template>
            </el-table-column>
            <el-table-column label="效果" width="90">
              <template #default="{ row }">{{ formatEffect(row.effect) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="100">
              <template #default="{ row }">
                <el-button link type="danger" class="revoke-grant" @click="revokeGrant(row)">
                  撤销
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </el-tab-pane>
      </el-tabs>
    </el-card>

    <el-dialog
      v-model="userDialogVisible"
      :title="editingUser ? '编辑用户' : '新建用户'"
      width="480px"
      @closed="clearUserPassword"
    >
      <el-form label-width="100px">
        <el-form-item label="用户名" required>
          <el-input
            v-model="userForm.username"
            class="user-username"
            :disabled="editingUser !== null"
            placeholder="登录用户名"
          />
        </el-form-item>
        <el-form-item label="显示名">
          <el-input v-model="userForm.display_name" class="user-display-name" placeholder="可选" />
        </el-form-item>
        <el-form-item v-if="!editingUser" label="密码" required>
          <el-input
            v-model="userForm.password"
            class="user-password"
            type="password"
            show-password
            autocomplete="new-password"
            placeholder="8-72 字节"
          />
        </el-form-item>
        <el-form-item label="平台管理员">
          <el-switch v-model="userForm.is_platform_admin" class="user-admin" :disabled="editingSelf" />
        </el-form-item>
        <el-form-item v-if="editingUser" label="启用">
          <el-switch v-model="userForm.is_active" class="user-active" :disabled="editingSelf" />
        </el-form-item>
        <div v-if="userError" class="form-error">{{ userError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="userDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-user" :loading="savingUser" @click="submitUser">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="passwordDialogVisible" title="重置密码" width="480px" @closed="clearPassword">
      <el-form label-width="90px">
        <el-form-item label="用户">
          <span>{{ passwordTarget?.username }}</span>
        </el-form-item>
        <el-form-item label="新密码" required>
          <el-input
            v-model="passwordValue"
            class="reset-password-input"
            type="password"
            show-password
            autocomplete="new-password"
            placeholder="8-72 字节"
          />
        </el-form-item>
        <div v-if="passwordError" class="form-error">{{ passwordError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="passwordDialogVisible = false">取消</el-button>
        <el-button
          type="primary"
          class="submit-reset-password"
          :loading="savingPassword"
          @click="submitResetPassword"
        >
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog
      v-model="groupDialogVisible"
      :title="editingGroup ? '编辑用户组' : '新建用户组'"
      width="520px"
    >
      <el-form label-width="90px">
        <el-form-item label="名称" required>
          <el-input v-model="groupForm.name" class="group-name" placeholder="用户组名称" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="groupForm.description" class="group-desc" placeholder="可选" />
        </el-form-item>
        <el-form-item label="成员">
          <el-select
            v-model="groupForm.member_ids"
            class="group-members"
            multiple
            filterable
            placeholder="选择成员"
          >
            <el-option
              v-for="user in users"
              :key="user.id"
              :label="user.display_name || user.username"
              :value="user.id"
            />
          </el-select>
        </el-form-item>
        <div v-if="groupError" class="form-error">{{ groupError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="groupDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-group" :loading="savingGroup" @click="submitGroup">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="roleDialogVisible" :title="editingRole ? '编辑角色' : '新建角色'" width="560px">
      <el-form label-width="90px">
        <el-form-item label="名称" required>
          <el-input v-model="roleForm.name" class="role-name" placeholder="角色名称" />
        </el-form-item>
        <el-form-item label="描述">
          <el-input v-model="roleForm.description" class="role-desc" placeholder="可选" />
        </el-form-item>
        <el-form-item label="动作" required>
          <el-checkbox-group v-model="roleForm.actions" class="role-actions">
            <el-checkbox
              v-for="action in ACTIONS"
              :key="action"
              :value="action"
              :class="'role-action-' + action.replace(':', '-')"
            >
              {{ action }}
            </el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <div v-if="roleError" class="form-error">{{ roleError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="roleDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-role" :loading="savingRole" @click="submitRole">
          保存
        </el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="grantDialogVisible" title="新建授权" width="600px">
      <el-form label-width="100px">
        <el-form-item label="主体类型" required>
          <el-select v-model="grantForm.subject_type" class="grant-subject-type">
            <el-option label="用户" value="user" />
            <el-option label="用户组" value="group" />
          </el-select>
        </el-form-item>
        <el-form-item label="主体" required>
          <el-select v-model="grantForm.subject_id" class="grant-subject" filterable placeholder="选择主体">
            <el-option
              v-for="option in subjectOptions"
              :key="option.value"
              :label="option.label"
              :value="option.value"
            />
          </el-select>
        </el-form-item>
        <el-form-item label="角色">
          <el-select
            v-model="grantForm.role_id"
            class="grant-role"
            clearable
            placeholder="可选，引用角色"
          >
            <el-option v-for="role in roles" :key="role.id" :label="role.name" :value="role.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="动作">
          <el-select
            v-model="grantForm.actions"
            class="grant-actions"
            multiple
            filterable
            placeholder="可选，未引用角色时至少选一个"
          >
            <el-option v-for="action in ACTIONS" :key="action" :label="action" :value="action" />
          </el-select>
        </el-form-item>
        <el-form-item label="范围类型" required>
          <el-select v-model="grantForm.scope_type" class="grant-scope-type">
            <el-option
              v-for="scope in SCOPE_TYPES"
              :key="scope.value"
              :label="scope.label"
              :value="scope.value"
            />
          </el-select>
        </el-form-item>
        <el-form-item
          v-if="grantForm.scope_type === 'domain' || grantForm.scope_type === 'host'"
          :label="grantForm.scope_type === 'domain' ? '业务域' : '主机'"
          required
        >
          <el-select
            v-model="grantForm.scope_ids"
            class="grant-scope-ids"
            multiple
            filterable
            :placeholder="grantForm.scope_type === 'domain' ? '选择业务域' : '选择主机'"
          >
            <el-option
              v-for="option in scopeOptions"
              :key="option.value"
              :label="option.label"
              :value="option.value"
            />
          </el-select>
        </el-form-item>
        <el-form-item v-if="grantForm.scope_type === 'tag'" label="标签" required>
          <div class="tag-list">
            <div v-for="(pair, index) in grantForm.tagPairs" :key="index" class="tag-row">
              <el-input v-model="pair.key" class="tag-key" placeholder="键，如 env" />
              <el-input v-model="pair.value" class="tag-value" placeholder="值，如 prod" />
              <el-button link type="danger" class="remove-tag" @click="removeTagPair(index)">
                删除
              </el-button>
            </div>
            <el-button link type="primary" class="add-tag" @click="addTagPair">添加标签</el-button>
          </div>
        </el-form-item>
        <el-form-item label="账户别名">
          <el-input
            v-model="grantForm.account_alias"
            class="grant-account-alias"
            placeholder="可选，如 root"
          />
        </el-form-item>
        <el-form-item label="效果">
          <el-select v-model="grantForm.effect" class="grant-effect">
            <el-option
              v-for="effect in EFFECT_OPTIONS"
              :key="effect.value"
              :label="effect.label"
              :value="effect.value"
            />
          </el-select>
        </el-form-item>
        <div v-if="grantError" class="form-error">{{ grantError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="grantDialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-grant" :loading="savingGrant" @click="submitGrant">
          保存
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
.admin-error {
  margin-bottom: 12px;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.form-error {
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
.tag-list {
  width: 100%;
}
.tag-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
}
</style>
