<!-- 文件名: HostsPage.vue 描述: 主机列表页，支持关键字/标签/资产字段筛选、归档恢复与服务端分页，行点击进详情 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ElMessage } from "element-plus"
import { onMounted, ref } from "vue"
import { useRouter } from "vue-router"

import { api } from "../api/client"
import { listHosts, restoreHost, type Host } from "../api/hosts"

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
        <el-button link type="primary" class="toggle-more-columns" @click="showMore = !showMore">
          {{ showMore ? "收起更多列" : "更多列" }}
        </el-button>
      </div>
      <el-table v-loading="loading" :data="hosts" row-key="id" class="clickable" @row-click="open">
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
        <el-table-column label="操作" width="100">
          <template #default="{ row }">
            <el-button
              v-if="row.archived_at"
              size="small"
              type="primary"
              class="restore-host"
              @click.stop="restore(row)"
            >
              恢复
            </el-button>
            <el-button v-else link type="primary" class="open-host" @click.stop="open(row)">详情</el-button>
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
  justify-content: flex-end;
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
