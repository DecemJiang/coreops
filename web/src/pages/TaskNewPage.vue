<!-- 文件名: TaskNewPage.vue 描述: 新建批量任务页，选择目标、命令/脚本/文件内容与执行策略 作者: 江超欢 创建日期: 2026-12-15 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { ApiError, api } from "../api/client"
import { listHosts, type Host } from "../api/hosts"
import { createTask, type TaskCreateRequest, type TaskFileSpec } from "../api/tasks"

// 单个及全部文件大小上限，与后端 200 MiB 限制一致
const MAX_FILE_BYTES = 200 * 1024 * 1024
// 主机下拉每页数量，配合搜索与加载更多覆盖全部主机
const HOST_PAGE_SIZE = 100

/** Domain 业务域元信息，与后端 inventory.Domain JSON 对应 */
interface Domain {
  id: string
  name: string
}

/** DeployFile 待上传文件行：用户填写目标路径并选择本地文件 */
interface DeployFile {
  path: string
  file: File | null
}

const router = useRouter()

const hosts = ref<Host[]>([])
const hostSearch = ref("")
const hostLoading = ref(false)
const hostHasMore = ref(false)
const domains = ref<Domain[]>([])

const targetType = ref<"hosts" | "domain" | "tag" | "node">("hosts")
const hostIds = ref<string[]>([])
const domainId = ref("")
const tag = ref("")
const nodeId = ref("")

const contentType = ref<"command" | "script" | "deploy">("command")
const command = ref("")
const scriptFile = ref<File | null>(null)
const deployFiles = ref<DeployFile[]>([])
const backup = ref(false)

const accountAlias = ref("")
const batchSize = ref(10)
const concurrency = ref(10)
const onFailure = ref<"continue" | "stop">("continue")
const timeoutSeconds = ref(300)

const submitting = ref(false)
const errorText = ref("")

// loadHosts 按搜索词分页加载主机；reset 为 true 时从第一页重新加载
async function loadHosts(reset: boolean) {
  if (hostLoading.value) return
  hostLoading.value = true
  try {
    const list = await listHosts({
      q: hostSearch.value.trim() || undefined,
      limit: HOST_PAGE_SIZE,
      offset: reset ? undefined : hosts.value.length || undefined,
    })
    if (reset) {
      hosts.value = list
    } else {
      const known = new Set(hosts.value.map((h) => h.id))
      hosts.value = [...hosts.value, ...list.filter((h) => !known.has(h.id))]
    }
    hostHasMore.value = list.length === HOST_PAGE_SIZE
  } catch {
    if (reset) hosts.value = []
  } finally {
    hostLoading.value = false
  }
}

// loadOptions 加载主机与业务域下拉数据；失败不阻塞手工输入目标
async function loadOptions() {
  try {
    const [, domainList] = await Promise.all([
      loadHosts(true),
      api.get<Domain[]>("/api/domains"),
    ])
    domains.value = domainList
  } catch {
    // 下拉数据加载失败时仍可按标签/节点/手工主机 ID 提交
  }
}

// readBase64 把本地文件读为不带 DataURL 前缀的 base64
function readBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const result = String(reader.result ?? "")
      resolve(result.slice(result.indexOf(",") + 1))
    }
    reader.onerror = () => reject(reader.error ?? new Error("读取文件失败"))
    reader.readAsDataURL(file)
  })
}

// onScriptSelected 记录脚本文件并校验大小
function onScriptSelected(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0] ?? null
  errorText.value = ""
  if (file && file.size > MAX_FILE_BYTES) {
    errorText.value = "单个文件不能超过 200 MiB"
    scriptFile.value = null
    input.value = ""
    return
  }
  scriptFile.value = file
}

// addDeployFile 追加一行文件分发项
function addDeployFile() {
  deployFiles.value.push({ path: "", file: null })
}

// removeDeployFile 删除指定文件分发项
function removeDeployFile(index: number) {
  deployFiles.value.splice(index, 1)
}

// onDeployFileSelected 记录某行选中的文件，路径为空时用文件名填充
function onDeployFileSelected(index: number, event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0] ?? null
  errorText.value = ""
  if (file && file.size > MAX_FILE_BYTES) {
    errorText.value = "单个文件不能超过 200 MiB"
    deployFiles.value[index].file = null
    input.value = ""
    return
  }
  deployFiles.value[index].file = file
  if (file && !deployFiles.value[index].path) {
    deployFiles.value[index].path = file.name
  }
}

// buildTarget 按当前目标类型生成四选一目标条件
function buildTarget(): TaskCreateRequest["target"] {
  return {
    host_ids: targetType.value === "hosts" ? [...hostIds.value] : [],
    domain_id: targetType.value === "domain" ? domainId.value : "",
    tag: targetType.value === "tag" ? tag.value.trim() : "",
    node_id: targetType.value === "node" ? nodeId.value.trim() : "",
  }
}

// validate 校验目标与内容必填项，返回错误文案；通过返回空串
function validate(): string {
  if (targetType.value === "hosts" && hostIds.value.length === 0) return "请至少选择一台主机"
  if (targetType.value === "domain" && !domainId.value) return "请选择业务域"
  if (targetType.value === "tag" && !tag.value.trim()) return "请填写标签（k=v）"
  if (targetType.value === "node" && !nodeId.value.trim()) return "请填写节点 ID"
  if (contentType.value === "command" && !command.value.trim()) return "请填写命令"
  if (contentType.value === "script" && !scriptFile.value) return "请选择脚本文件"
  if (contentType.value === "deploy") {
    if (deployFiles.value.length === 0) return "请至少添加一个分发文件"
    if (deployFiles.value.some((f) => !f.path.trim() || !f.file)) return "请为每个文件填写目标路径并选择文件"
    const total = deployFiles.value.reduce((sum, f) => sum + (f.file?.size ?? 0), 0)
    if (total > MAX_FILE_BYTES) return "文件总大小不能超过 200 MiB"
  }
  return ""
}

// describeError 把后端状态码映射为用户可读提示
function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 400:
        return "任务参数不合法，请检查目标、账户别名与内容"
      case 403:
        return "无权限对目标主机执行该任务"
      case 413:
        return "请求内容超过 200 MiB 上限"
    }
  }
  return "创建任务失败"
}

// submit 组装请求并提交，成功后返回任务列表
async function submit() {
  errorText.value = validate()
  if (errorText.value) return

  submitting.value = true
  try {
    let scriptB64 = ""
    if (contentType.value === "script" && scriptFile.value) {
      scriptB64 = await readBase64(scriptFile.value)
    }
    const files: TaskFileSpec[] = []
    if (contentType.value === "deploy") {
      for (const item of deployFiles.value) {
        if (!item.file) continue
        // 留空由中心在创建任务时按 data_b64 计算 sha256，节点写入后校验
        files.push({ path: item.path.trim(), data_b64: await readBase64(item.file), sha256: "" })
      }
    }

    const payload: TaskCreateRequest = {
      kind: contentType.value === "deploy" ? "deploy" : "command",
      target: buildTarget(),
      command: contentType.value === "command" ? command.value : "",
      script_b64: scriptB64,
      files,
      backup: contentType.value === "deploy" ? backup.value : false,
      account_alias: accountAlias.value.trim(),
      strategy: {
        batch_size: Number(batchSize.value),
        concurrency: Number(concurrency.value),
        on_failure: onFailure.value,
        timeout_seconds: Number(timeoutSeconds.value),
      },
    }
    await createTask(payload)
    ElMessage.success("任务已创建")
    await router.push("/tasks")
  } catch (err) {
    errorText.value = describeError(err)
  } finally {
    submitting.value = false
  }
}

onMounted(loadOptions)
</script>

<template>
  <div>
    <el-page-header content="新建任务" @back="router.push('/tasks')" />

    <el-card class="card">
      <el-alert v-if="errorText" :title="errorText" type="error" show-icon :closable="false" class="alert" />

      <el-form label-width="110px">
        <el-form-item label="目标类型">
          <el-radio-group v-model="targetType">
            <el-radio-button value="hosts">主机列表</el-radio-button>
            <el-radio-button value="domain">业务域</el-radio-button>
            <el-radio-button value="tag">标签</el-radio-button>
            <el-radio-button value="node">节点</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item v-if="targetType === 'hosts'" label="目标主机">
          <div class="host-picker full">
            <div class="host-search-row">
              <el-input
                v-model="hostSearch"
                placeholder="按名称/地址/负责人等搜索主机"
                clearable
                class="host-search"
                @keyup.enter="loadHosts(true)"
                @clear="loadHosts(true)"
              />
              <el-button class="host-search-button" :loading="hostLoading" @click="loadHosts(true)">搜索</el-button>
            </div>
            <el-select v-model="hostIds" multiple filterable placeholder="选择主机" class="full">
              <el-option v-for="h in hosts" :key="h.id" :label="`${h.name} (${h.address})`" :value="h.id" />
            </el-select>
            <el-button v-if="hostHasMore" link type="primary" class="host-load-more" @click="loadHosts(false)">
              加载更多主机
            </el-button>
          </div>
        </el-form-item>
        <el-form-item v-else-if="targetType === 'domain'" label="业务域">
          <el-select v-model="domainId" placeholder="选择业务域" class="full">
            <el-option v-for="d in domains" :key="d.id" :label="d.name" :value="d.id" />
          </el-select>
        </el-form-item>
        <el-form-item v-else-if="targetType === 'tag'" label="标签">
          <el-input v-model="tag" placeholder="k=v" />
        </el-form-item>
        <el-form-item v-else label="节点 ID">
          <el-input v-model="nodeId" placeholder="节点 UUID" />
        </el-form-item>

        <el-form-item label="内容类型">
          <el-radio-group v-model="contentType">
            <el-radio-button value="command">命令</el-radio-button>
            <el-radio-button value="script">脚本</el-radio-button>
            <el-radio-button value="deploy">文件分发</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item v-if="contentType === 'command'" label="命令">
          <el-input v-model="command" type="textarea" :rows="4" placeholder="要执行的命令" />
        </el-form-item>

        <el-form-item v-else-if="contentType === 'script'" label="脚本文件">
          <input type="file" @change="onScriptSelected" />
          <span v-if="scriptFile" class="hint">{{ scriptFile.name }}</span>
        </el-form-item>

        <template v-else>
          <el-form-item label="分发文件">
            <div class="files">
              <div v-for="(item, index) in deployFiles" :key="index" class="file-row">
                <el-input v-model="item.path" placeholder="目标绝对路径" class="path" />
                <input type="file" @change="onDeployFileSelected(index, $event)" />
                <el-button link type="danger" @click="removeDeployFile(index)">移除</el-button>
              </div>
              <el-button @click="addDeployFile">添加文件</el-button>
            </div>
          </el-form-item>
          <el-form-item label="覆盖前备份">
            <el-checkbox v-model="backup">备份已有文件（保留 7 天）</el-checkbox>
          </el-form-item>
        </template>

        <el-form-item label="账户别名">
          <el-input v-model="accountAlias" placeholder="留空时要求目标主机仅有一个账户" />
        </el-form-item>

        <el-form-item label="分批大小">
          <el-input-number v-model="batchSize" :min="1" />
        </el-form-item>
        <el-form-item label="并发数">
          <el-input-number v-model="concurrency" :min="1" :max="50" />
        </el-form-item>
        <el-form-item label="失败策略">
          <el-select v-model="onFailure">
            <el-option label="继续执行其余目标" value="continue" />
            <el-option label="失败即停止" value="stop" />
          </el-select>
        </el-form-item>
        <el-form-item label="超时（秒）">
          <el-input-number v-model="timeoutSeconds" :min="1" :max="3600" />
        </el-form-item>

        <el-form-item>
          <el-button type="primary" class="submit" :loading="submitting" @click="submit">创建任务</el-button>
          <el-button @click="router.push('/tasks')">取消</el-button>
        </el-form-item>
      </el-form>
    </el-card>
  </div>
</template>

<style scoped>
.card {
  margin-top: 16px;
}
.alert {
  margin-bottom: 16px;
}
.full {
  width: 100%;
}
.files {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}
.file-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.path {
  width: 260px;
}
.hint {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
}
.host-picker {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.host-search-row {
  display: flex;
  gap: 8px;
}
</style>
