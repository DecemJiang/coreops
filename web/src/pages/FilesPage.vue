<!-- 文件名: FilesPage.vue 描述: SFTP 文件浏览页，面包屑导航、目录列表、上传与下载 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { computed, onMounted, ref } from "vue"
import { useRoute, useRouter } from "vue-router"

import { ApiError } from "../api/client"
import { downloadURL, listDir, uploadFile, type SFTPEntry } from "../api/sftp"

const route = useRoute()
const router = useRouter()
const hostId = String(route.params.id)
const account = String(route.query.account ?? "")

const currentPath = ref("/")
const entries = ref<SFTPEntry[]>([])
const loading = ref(false)
const uploading = ref(false)
const errorText = ref("")
const fileInput = ref<HTMLInputElement | null>(null)

// crumbs 把当前绝对路径拆成可点击的面包屑，根为 "/"
const crumbs = computed(() => {
  const parts = currentPath.value.split("/").filter(Boolean)
  const list = [{ label: "/", path: "/" }]
  let acc = ""
  for (const part of parts) {
    acc += `/${part}`
    list.push({ label: part, path: acc })
  }
  return list
})

// parentPath 上一级路径；已在根目录时仍返回根
const parentPath = computed(() => crumbs.value[crumbs.value.length - 2]?.path ?? "/")

// joinPath 拼接目录与名称，避免根目录出现双斜杠
function joinPath(dir: string, name: string): string {
  return dir.endsWith("/") ? `${dir}${name}` : `${dir}/${name}`
}

// formatSize 字节数转可读大小；目录不显示大小
function formatSize(entry: SFTPEntry): string {
  if (entry.is_dir) {
    return "-"
  }
  const units = ["B", "KB", "MB", "GB"]
  let value = entry.size
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return unit === 0 ? `${value} B` : `${value.toFixed(1)} ${units[unit]}`
}

// formatTime 把 RFC3339 时间渲染为本地时间
function formatTime(value: string): string {
  return value ? new Date(value).toLocaleString() : "-"
}

// describeError 把后端状态码映射为用户可读提示
function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 400:
        return "账户或路径参数不合法"
      case 403:
        return "无权限访问该账户的文件"
      case 404:
        return "主机或账户不存在"
      case 409:
        return "控制节点离线，无法访问文件"
      case 413:
        return "文件超过 200MB 上限"
      case 502:
        return "节点文件操作失败"
    }
  }
  return "文件操作失败"
}

// load 拉取当前目录内容
async function load() {
  if (!account) {
    errorText.value = "缺少账户参数，无法浏览文件"
    return
  }
  loading.value = true
  errorText.value = ""
  try {
    entries.value = await listDir(hostId, account, currentPath.value)
  } catch (err) {
    entries.value = []
    errorText.value = describeError(err)
  } finally {
    loading.value = false
  }
}

// open 切换到指定目录
function open(path: string) {
  currentPath.value = path
  void load()
}

// onRowDblclick 双击目录进入；双击文件不做处理
function onRowDblclick(row: SFTPEntry) {
  if (row.is_dir) {
    open(joinPath(currentPath.value, row.name))
  }
}

// pickFile 触发隐藏的文件选择框
function pickFile() {
  fileInput.value?.click()
}

// onFileSelected 把选中的文件上传到当前目录，随后刷新列表
async function onFileSelected(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) {
    return
  }
  uploading.value = true
  errorText.value = ""
  try {
    await uploadFile(hostId, account, currentPath.value, file)
    ElMessage.success(`已上传 ${file.name}`)
    await load()
  } catch (err) {
    errorText.value = describeError(err)
  } finally {
    uploading.value = false
    // 清空 value 以便再次选择同一文件
    input.value = ""
  }
}

onMounted(load)
</script>

<template>
  <div>
    <el-page-header content="文件浏览" @back="router.push(`/hosts/${hostId}`)" />

    <div class="toolbar">
      <el-button :disabled="currentPath === '/'" @click="open(parentPath)">上一级</el-button>
      <el-button type="primary" :disabled="!account" @click="pickFile">上传</el-button>
      <input ref="fileInput" type="file" class="file-input" @change="onFileSelected" />
    </div>

    <el-breadcrumb separator="/">
      <el-breadcrumb-item v-for="crumb in crumbs" :key="crumb.path">
        <a class="crumb" href="#" @click.prevent="open(crumb.path)">{{ crumb.label }}</a>
      </el-breadcrumb-item>
    </el-breadcrumb>

    <el-progress v-if="uploading" :percentage="100" :indeterminate="true" :show-text="false" class="progress" />

    <el-alert v-if="errorText" :title="errorText" type="error" :closable="false" show-icon class="alert" />

    <el-table
      v-loading="loading"
      :data="entries"
      row-key="name"
      empty-text="目录为空"
      class="table"
      @row-dblclick="onRowDblclick"
    >
      <el-table-column label="名称">
        <template #default="{ row }">
          <span
            class="name"
            :class="{ dir: row.is_dir }"
            @click="row.is_dir && open(joinPath(currentPath, row.name))"
          >
            {{ row.name }}
          </span>
        </template>
      </el-table-column>
      <el-table-column label="大小" width="120">
        <template #default="{ row }">{{ formatSize(row) }}</template>
      </el-table-column>
      <el-table-column label="修改时间" width="200">
        <template #default="{ row }">{{ formatTime(row.mod_time) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="100">
        <template #default="{ row }">
          <a
            v-if="!row.is_dir"
            :href="downloadURL(hostId, account, joinPath(currentPath, row.name))"
            :download="row.name"
          >
            下载
          </a>
        </template>
      </el-table-column>
    </el-table>
  </div>
</template>

<style scoped>
.toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 16px 0 12px;
}
.file-input {
  display: none;
}
.crumb {
  color: var(--el-color-primary);
  text-decoration: none;
}
.progress {
  margin-top: 12px;
}
.alert {
  margin-top: 12px;
}
.table {
  margin-top: 12px;
}
.name.dir {
  color: var(--el-color-primary);
  cursor: pointer;
}
</style>
