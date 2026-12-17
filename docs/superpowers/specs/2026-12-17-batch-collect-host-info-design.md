# 主机列表批量获取主机信息并直接写资产设计

日期：2026-12-17
状态：待确认
上游：`docs/superpowers/specs/2026-12-17-cmdb-host-management-design.md`

## 1. 意图与背景

单机“获取主机信息”按钮藏在主机详情页的资产编辑态中，不好找，且只能一台台点。本次在主机列表页增加可见的“批量获取主机信息”入口：勾选多台主机后，后端逐台采集主机信息并直接写入资产字段（不弹预览确认），返回成功/失败汇总。

## 2. 目标 / 非目标 / 反目标

**目标**

1. 主机列表表格增加勾选列（已归档主机不可选），工具栏增加“批量获取主机信息”按钮；对持有 `cmdb:manage` 的用户可见。
2. 新增 `POST /api/hosts/batch-collect-info`，一次请求完成多台主机的权限校验、账户解析、采集、资产写入、变更历史与审计。
3. 采集成功直接写入该主机的 `cpu_cores`、`mem_mb`、`disk_gb`（只写非空字段），记录 `asset_history` 与 `cmdb.update` 审计；单台失败不影响其他主机，并返回逐台失败原因。
4. 保留主机详情页现有单机“获取主机信息”按钮与接口不变。

**非目标**

- 不做结果预览确认、撤销或回滚；写入后按现有资产历史查看变更。
- 不采集/写入主机名、OS、自定义资产字段。
- 不做后台异步任务、进度推送或批量扫描历史。
- 不支持批量选择账户别名之外的认证方式，不支持 SSH 密钥批量采集。
- 不修改数据库迁移。

**反目标**

- 中心出现密码明文；批量接口的响应/审计/日志出现凭据或采集输出。
- 未按主机范围 `cmdb:manage` 判定的主机被采集或写入资产。
- 审计失败仍写入资产，或采集失败仍写入资产。

## 3. 方案取舍

- **方案 A（选中）**：后端新增批量接口，一次完成采集 + 资产写入 + 审计，前端只勾选主机、可选账户别名并展示汇总。
  - 每台主机独立事务写资产与 `cmdb.update` 审计，权限与凭据链集中在服务端，请求数与失败汇总清晰。
- **方案 B**：前端循环调用现有单机采集与 `PUT /assets`。改动小，但多轮请求、多账户解析分散在前端，主机多时慢且部分失败语义不统一；不采用。

## 4. 设计

### 4.1 后端接口 `POST /api/hosts/batch-collect-info`

请求体（上限 64 KiB）：

```json
{ "host_ids": ["uuid-1", "uuid-2"], "account": "可选账户别名" }
```

- 校验：`host_ids` 非空、≤100、UUID 合法且不重复；`account` 可空，非空时 TrimSpace；非法返回 400。
- 登录中间件保护；**不设全局门禁**，逐台按主机范围判定 `cmdb:manage`（平台管理员短路，其余 `rbac.Decide` 带 HostID/DomainID/Tags）；无权主机记为该台失败“无权限”，其余主机继续。
- 响应始终 200（请求级校验失败除外）：
  ```json
  {
    "updated": 1,
    "failed": 1,
    "results": [
      {"host_id": "uuid-1", "status": "updated", "fields": ["cpu_cores", "mem_mb", "disk_gb"]},
      {"host_id": "uuid-2", "status": "failed", "error": "主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机"}
    ]
  }
  ```
  `results` 按请求 `host_ids` 顺序返回，`updated`/`failed` 为计数。

### 4.2 单台处理流程

按顺序校验，任一失败记录该台 `failed` + 中文原因，不影响其他台：

1. `GetHost`：不存在 →“主机不存在”。
2. 权限：无该主机范围 `cmdb:manage` →“无权限”。
3. 已归档 →“主机已归档”。
4. `ssh_host_key` 为空 →“主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机”。
5. 账户解析：请求带 `account` 时按该别名 `GetHostAccount`（不存在 →“账户不存在”）；未带时 `ListHostAccounts`（仅元信息、不含密文），0 个 →“主机未配置账户”，多个 →“存在多个账户，请指定账户别名”，恰一个时取其别名并再次 `GetHostAccount` 获取含凭据密文的完整账户（失败 →“读取账户失败”）。
6. 节点隧道不在线 →“节点不在线”。
7. 写审计 `cmdb.collect`（TargetType `host`、TargetID 主机 ID、detail `{host_id, account_alias}`，不含密文/输出），失败则该台“审计失败”且不发帧。
8. 发 `host_collect` 帧（复用单机采集载荷与 20 秒等待；`CiphertextB64` 取账户密文，`HostKeyFP` 取主机指纹）；超时 →“采集超时”，节点失败按现有安全文案白名单映射（命中不到则“采集主机信息失败”）。
9. 采集成功：用非空的 `cpu_cores`/`mem_mb`/`disk_gb` 构造 `cmdb.AssetPatch{Int: {...}}`；若三个字段全为空 →“未采集到可写入字段”。
10. 调 `cmdb.Store.ApplyAssetPatch` 写资产与 `asset_history`，事务内回调写 `cmdb.update` 审计（detail `{host_id, fields: changed}`，不含值）；审计或落库失败整笔回滚，该台“写入资产失败”。成功记 `updated`，`fields` 为发生变化的字段名列表（可能为空数组）。

### 4.3 并发与依赖

- 最多 100 台，后端使用 8 并发 worker 采集，结果按输入顺序汇总。
- `HostOps` 增加 CMDB 写资产依赖（接口含 `ApplyAssetPatch`）和 `HostOpsStore.ListHostAccounts`；`server.go` 传入 `cmdb.NewStore(deps.Pool)`。现有单机采集/扫描/批量创建复用不变。
- 无数据库迁移。

### 4.4 前端

- `web/src/api/hosts.ts` 新增 `BatchCollectHostInfoResult`、`BatchCollectHostInfoResponse` 与 `batchCollectHostInfo(hostIds: string[], account?: string)`（POST `/api/hosts/batch-collect-info`，`account` 为空不传）。
- `HostsPage.vue`：
  - 用现有 `canManageCmdb()`（`api/cmdb.ts`）探测权限；工具栏按钮 `button.batch-collect` 文案“批量获取主机信息”，有权限即可见，无选中时禁用。
  - 表格增加勾选列（`selectable` 排除已归档主机），`@selection-change` 维护 `selectedHosts`。
  - 点击按钮打开对话框（`.batch-collect-dialog`）：显示选中数量、可选账户别名输入 `.batch-collect-account`、提示“采集成功后将直接写入所选主机的 CPU 核数/内存/磁盘资产字段”；确认按钮 `.confirm-batch-collect`。
  - 确认后调用批量接口；成功提示 `已更新 N 台主机资产`；有失败时在对话框内 `.batch-collect-errors` 展示“主机名/地址：原因”，并刷新主机列表；全部成功时关闭对话框并刷新列表。刷新后清空选中。
- 操作期间禁用重复提交；密码不涉及本流程。

### 4.5 权限、审计与安全

- 导出/请求/日志绝不包含账户密文或采集输出；错误文案使用固定中文/节点安全白名单。
- 审计：每台尝试采集写 `cmdb.collect`（fail-closed）；成功写入资产时在资产事务内写 `cmdb.update`（审计失败回滚资产）。
- 权限：逐台主机范围 `cmdb:manage`；不回退到全局 `inventory:manage`。

## 5. 测试与验收

- 后端单测（无数据库，用桩）：
  - 请求校验：空/超 100/非法 UUID/重复 → 400；未登录 401。
  - 逐台权限：有权限主机被采集更新、无权主机记失败但不影响其他台。
  - 归档、无指纹、无账户、多账户未指定、指定别名不存在、节点离线 → 对应失败原因且不发帧/不写资产。
  - 指定别名存在时使用该账户；单账户自动使用。
  - 成功：`cmdb.collect` 审计 + 帧载荷（密文字节 base64、HostKeyFP、TimeoutMS）+ 资产补丁只含非空字段 + `cmdb.update` 审计字段名；响应 `updated/failed/results` 顺序与计数正确。
  - 审计失败/写资产失败：该台失败且不写入资产；其他台不受影响。
  - 部分成功：一台成功一台失败，响应计数与结果正确。
- 前端 Vitest：
  - 无 `cmdb:manage` 不显示按钮；有权限无选中禁用；勾选后打开对话框。
  - 确认发送 `host_ids` 与可选 `account`，成功后提示并刷新列表；部分失败展示主机与原因；已归档行不可勾选。
- 文档：更新 `docs/operations-zh.md` 增加批量接口与页面入口说明。
- 验收：`go test ./...`、`cd web && npm test && npm run build` 通过。
