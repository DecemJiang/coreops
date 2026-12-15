<!-- 文件名: DangerRulesPage.vue 描述: 平台管理员危险命令规则管理页，支持规则列表与新增/编辑/删除 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage, ElMessageBox } from "element-plus"
import { onMounted, reactive, ref } from "vue"

import { api, ApiError } from "../api/client"

// DangerRule 危险命令规则结构，与 /api/danger-rules 返回字段对应
interface DangerRule {
  id: string
  name: string
  pattern: string
  action: "block" | "confirm"
  enabled: boolean
  description: string
  created_at: string
  updated_at: string
}

// RuleForm 新增/编辑对话框表单结构
interface RuleForm {
  name: string
  pattern: string
  action: "block" | "confirm"
  enabled: boolean
  description: string
}

// emptyForm 返回新增规则的默认表单（默认启用、阻断）
function emptyForm(): RuleForm {
  return { name: "", pattern: "", action: "block", enabled: true, description: "" }
}

const rules = ref<DangerRule[]>([])
const loading = ref(false)

// 新增/编辑对话框状态
const dialogVisible = ref(false)
const editingRule = ref<DangerRule | null>(null)
const form = reactive<RuleForm>(emptyForm())
const formError = ref("")
const saving = ref(false)

// actionLabel 动作值到中文文案
function actionLabel(action: "block" | "confirm"): string {
  return action === "block" ? "阻断" : "需确认"
}

// loadRules 拉取全部规则列表
async function loadRules() {
  loading.value = true
  try {
    rules.value = await api.get<DangerRule[]>("/api/danger-rules")
  } catch {
    ElMessage.error("操作失败")
  } finally {
    loading.value = false
  }
}

// resetForm 把表单覆盖为指定规则或默认值
function resetForm(rule?: DangerRule | null) {
  const base = emptyForm()
  if (rule) {
    base.name = rule.name
    base.pattern = rule.pattern
    base.action = rule.action
    base.enabled = rule.enabled
    base.description = rule.description
  }
  Object.assign(form, base)
  formError.value = ""
}

// openCreate 打开新增规则对话框
function openCreate() {
  editingRule.value = null
  resetForm(null)
  dialogVisible.value = true
}

// openEdit 打开编辑规则对话框
function openEdit(rule: DangerRule) {
  editingRule.value = rule
  resetForm(rule)
  dialogVisible.value = true
}

// buildPayload 组装提交载荷（PUT 全量字段含 enabled）
function buildPayload() {
  return {
    name: form.name.trim(),
    pattern: form.pattern,
    action: form.action,
    enabled: form.enabled,
    description: form.description.trim(),
  }
}

// submitForm 提交新增或编辑规则
async function submitForm() {
  saving.value = true
  formError.value = ""
  try {
    const payload = buildPayload()
    if (editingRule.value) {
      await api.put<DangerRule>(`/api/danger-rules/${editingRule.value.id}`, payload)
      ElMessage.success("规则已更新")
    } else {
      await api.post<DangerRule>("/api/danger-rules", payload)
      ElMessage.success("规则已创建")
    }
    dialogVisible.value = false
    await loadRules()
  } catch (err) {
    if (err instanceof ApiError && err.status === 400) {
      formError.value = "保存失败，请检查正则与名称"
    } else {
      formError.value = "操作失败"
    }
  } finally {
    saving.value = false
  }
}

// removeRule 确认后删除规则
async function removeRule(rule: DangerRule) {
  try {
    await ElMessageBox.confirm(`确定删除规则“${rule.name}”吗？`, "删除确认", {
      type: "warning",
      confirmButtonText: "删除",
      cancelButtonText: "取消",
    })
  } catch {
    // 用户取消删除
    return
  }
  try {
    await api.del<void>(`/api/danger-rules/${rule.id}`)
    ElMessage.success("规则已删除")
    await loadRules()
  } catch {
    ElMessage.error("操作失败")
  }
}

onMounted(() => {
  void loadRules()
})
</script>

<template>
  <div>
    <el-card>
      <div class="header">
        <span class="title">危险命令规则</span>
        <el-button type="primary" class="add-rule" @click="openCreate">新增规则</el-button>
      </div>

      <el-table v-loading="loading" :data="rules" row-key="id" empty-text="暂无规则">
        <el-table-column prop="name" label="名称" min-width="140" />
        <el-table-column prop="pattern" label="正则" min-width="200" />
        <el-table-column label="动作" width="100">
          <template #default="{ row }">
            <el-tag :type="row.action === 'block' ? 'danger' : 'warning'" size="small">
              {{ actionLabel(row.action) }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="启用状态" width="100">
          <template #default="{ row }">
            <el-tag :type="row.enabled ? 'success' : 'info'" size="small">
              {{ row.enabled ? "启用" : "停用" }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="description" label="说明" min-width="180" />
        <el-table-column label="操作" width="160">
          <template #default="{ row }">
            <el-button link type="primary" class="edit-rule" @click="openEdit(row)">编辑</el-button>
            <el-button link type="danger" class="delete-rule" @click="removeRule(row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <el-dialog
      v-model="dialogVisible"
      :title="editingRule ? '编辑规则' : '新增规则'"
      width="560px"
    >
      <el-form label-width="100px">
        <el-form-item label="名称" required>
          <el-input v-model="form.name" class="rule-name" placeholder="如 禁止 rm -rf" />
        </el-form-item>
        <el-form-item label="正则" required>
          <el-input v-model="form.pattern" class="rule-pattern" placeholder="如 rm\s+-rf\s+/" />
        </el-form-item>
        <el-form-item label="动作" required>
          <el-select v-model="form.action" class="rule-action">
            <el-option label="阻断" value="block" />
            <el-option label="需确认" value="confirm" />
          </el-select>
        </el-form-item>
        <el-form-item label="启用">
          <el-switch v-model="form.enabled" class="rule-enabled" />
        </el-form-item>
        <el-form-item label="说明">
          <el-input v-model="form.description" class="rule-description" placeholder="规则说明" />
        </el-form-item>
        <div v-if="formError" class="form-error">{{ formError }}</div>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" class="submit-rule" :loading="saving" @click="submitForm">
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
.form-error {
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
</style>
