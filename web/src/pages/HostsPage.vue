<!-- 文件名: HostsPage.vue 描述: 主机列表页，支持关键字/标签筛选与分页，行点击进详情 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { computed, onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { api } from "../api/client"
import { listHosts, type Host } from "../api/hosts"

// Named 节点/业务域的通用命名结构，仅用于把 ID 渲染成名称
interface Named {
  id: string
  name: string
}

const router = useRouter()
const hosts = ref<Host[]>([])
const nodeNames = ref<Record<string, string>>({})
const domainNames = ref<Record<string, string>>({})
const keyword = ref("")
const tag = ref("")
const loading = ref(false)
const page = ref(1)
const pageSize = 20

// 后端一次返回全部主机，分页在浏览器侧完成
const pagedHosts = computed(() => hosts.value.slice((page.value - 1) * pageSize, page.value * pageSize))

// load 按当前筛选条件拉取主机列表
async function load() {
  loading.value = true
  try {
    hosts.value = await listHosts({
      q: keyword.value.trim() || undefined,
      tag: tag.value.trim() || undefined,
    })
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

// open 进入主机详情
function open(host: Host) {
  void router.push(`/hosts/${host.id}`)
}

onMounted(() => {
  void load()
  void loadNames()
})
</script>

<template>
  <div>
    <el-card>
      <div class="filters">
        <el-input
          v-model="keyword"
          placeholder="按名称或地址搜索"
          clearable
          class="filter"
          @keyup.enter="search"
          @clear="search"
        />
        <el-input
          v-model="tag"
          placeholder="标签筛选，如 env=prod"
          clearable
          class="filter"
          @keyup.enter="search"
          @clear="search"
        />
        <el-button type="primary" @click="search">查询</el-button>
      </div>
    </el-card>

    <el-card class="table-card">
      <el-table v-loading="loading" :data="pagedHosts" row-key="id" class="clickable" @row-click="open">
        <el-table-column prop="name" label="名称" />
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
      </el-table>
      <el-pagination
        v-model:current-page="page"
        :page-size="pageSize"
        :total="hosts.length"
        layout="prev, pager, next, total"
        class="pagination"
      />
    </el-card>
  </div>
</template>

<style scoped>
.filters {
  display: flex;
  gap: 12px;
}
.filter {
  max-width: 260px;
}
.table-card {
  margin-top: 16px;
}
.clickable :deep(.el-table__row) {
  cursor: pointer;
}
.tag {
  margin-right: 4px;
}
.pagination {
  margin-top: 16px;
  justify-content: flex-end;
}
</style>
