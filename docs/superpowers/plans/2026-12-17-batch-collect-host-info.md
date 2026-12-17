# 主机列表批量获取主机信息并直接写资产 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在主机列表页提供“批量获取主机信息”按钮，勾选多台主机后由后端逐台采集并直接写入 CPU/内存/磁盘资产字段与审计。

**Architecture:** 复用现有 `host_collect` 隧道帧、`hostCollectSafeErrors` 白名单与 `cmdb.Store.ApplyAssetPatch` 事务写资产；新增 `POST /api/hosts/batch-collect-info`（最多 100 台、8 并发，逐台权限/账户/审计/写资产，失败不影响其他台）。前端新增勾选列、批量按钮与确认对话框，可选填写账户别名，结果汇总失败列表。

**Tech Stack:** Go 1.22+（net/http、pgx/v5）、Vue 3 + TypeScript strict + Element Plus、Vitest。

**Spec:** `docs/superpowers/specs/2026-12-17-batch-collect-host-info-design.md`

## Global Constraints

- 注释用中文，文件头、结构体/接口、函数/方法注释齐全；已知取舍用 `shortcut: <限制>, <何时升级>` 标注。
- 不新增第三方依赖；不做数据库迁移。
- 响应、错误、审计 detail、日志绝不包含密码、凭据密文或采集输出。
- 逐台按主机范围 `rbac.Decide` 判定 `cmdb:manage`（平台管理员短路）；不使用全局门禁回退。
- 每台采集前先写 `cmdb.collect` 审计（失败则该台失败且不发帧）；资产写入经 `ApplyAssetPatch` 同一事务写 `asset_history` 与 `cmdb.update` 审计（detail 只含 host_id 与字段名列表），失败整笔回滚。
- 资产只写采集到的非空 `cpu_cores`/`mem_mb`/`disk_gb`，不写主机名、OS、自定义字段。
- 请求 `host_ids` 1–100、UUID 合法且不重复；非法整体 400；未登录 401；其余逐台结果始终 200。
- 结果按请求 `host_ids` 顺序返回；`results`、`errors` 等数组不得为 null。
- 前端请求统一走 `web/src/api/client.ts`。

## Review Focus

- 多台混合结果（部分成功/部分失败）与并发：任一主机失败、超时或审计失败不影响其他主机，结果顺序与输入 `host_ids` 一致。
- 账户解析边界：未指定别名时有且仅有一个账户才成功；0 个、多个、指定别名不存在都只让该台失败；不得用错账户密文。
- 主机范围权限：同一批勾选中含无权主机时，有权主机被更新、无权主机返回“无权限”，不发帧、不写审计、不写资产。
- 写入安全：采集结果只写非空数值字段；`cmdb.update` 审计失败时该台资产事务回滚且结果失败；采集失败/无字段时不调用 `ApplyAssetPatch`。
- 无副作用失败路径：非法请求 400、归档、空指纹、节点离线在该台失败且不发帧/不写资产；非法请求不产生任何采集或审计。

---

### Task 1: 后端批量采集并写资产接口

**Files:**
- Modify: `internal/httpapi/hostops.go`
- Modify: `internal/server/server.go`
- Test: `internal/httpapi/hostops_test.go`

**Interfaces:**
- Consumes: `cmdb.AssetPatch`、`cmdb.AssetAuditFunc`、`cmdb.Store.ApplyAssetPatch`；`tunnel.HostCollectRequest/Result`、`tunnel.TypeHostCollect`；现有 `HostOpsAuditor`/`HostOpsPeer(s)`/`hostCollectWaitTimeout`/`hostCollectSafeErrors`/`requireHostCMDBManage` 逻辑。
- Produces（`internal/httpapi/hostops.go`）：
  - `HostOpsStore` 增加 `ListHostAccounts(ctx context.Context, hostID uuid.UUID) ([]inventory.HostAccount, error)`。
  - 新增接口与构造签名：
    ```go
    // HostOpsAssetStore CMDB 资产写入能力，*cmdb.Store 直接满足
    type HostOpsAssetStore interface {
        ApplyAssetPatch(ctx context.Context, hostID uuid.UUID, patch cmdb.AssetPatch, actor *uuid.UUID, auditFn cmdb.AssetAuditFunc) error
    }
    // NewHostOps 构造主机运维接口
    func NewHostOps(store HostOpsStore, cmdbStore HostOpsAssetStore, peers HostOpsPeers, auditor HostOpsAuditor) *HostOps
    ```
    `server.go` 改为传入 `cmdb.NewStore(deps.Pool)`。
  - 路由 `POST /api/hosts/batch-collect-info`（RequireUser 包装）。
  - 请求/响应类型：
    ```go
    type hostBatchCollectRequest struct {
        HostIDs []string `json:"host_ids"`
        Account string   `json:"account"`
    }
    type hostBatchCollectItem struct {
        HostID string   `json:"host_id"`
        Status string   `json:"status"` // updated / failed
        Error  string   `json:"error,omitempty"`
        Fields []string `json:"fields,omitempty"`
    }
    type hostBatchCollectResponse struct {
        Updated int                     `json:"updated"`
        Failed  int                     `json:"failed"`
        Results []hostBatchCollectItem  `json:"results"`
    }
    ```
  - 常量：`hostBatchCollectMaxHosts = 100`、`hostBatchCollectConcurrency = 8`、`hostBatchCollectRequestMaxBytes = 64 << 10`。
  - 逐台固定失败文案：`主机不存在`、`读取主机失败`、`无权限`、`主机已归档`、`主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机`、`账户不存在`、`读取账户失败`、`主机未配置账户`、`存在多个账户，请指定账户别名`、`节点不在线`、`审计失败`、`采集超时`、`节点返回错误`、`未采集到可写入字段`、`写入资产失败`；节点 `Status!="ok"` 时若 `result.Error` 在 `hostCollectSafeErrors` 白名单则透传，否则 `采集主机信息失败`。

- [ ] **Step 1: 写失败测试**

在 `internal/httpapi/hostops_test.go` 扩展桩与写测试（保持现有测试通过）：
- 导入 `internal/cmdb`。`stubHostOpsStore` 增加 `hostAccounts map[uuid.UUID][]inventory.HostAccount` 与 `ListHostAccounts` 方法（返回预置切片，空则空切片）；`NewHostOps` 所有既有调用点补传新的 cmdb 资产桩参数（含 `newHostOpsFixture` 与 `TestBatchCreateHostsIntegration` 处）。
- 新增桩：
  ```go
  type appliedAssetPatch struct {
      hostID uuid.UUID
      patch  cmdb.AssetPatch
      actor  *uuid.UUID
  }
  type stubHostOpsAssetStore struct {
      applied []appliedAssetPatch
      changed []string
      err     error
  }
  ```
  `ApplyAssetPatch`：`err != nil` 直接返回；`changed` 为 nil 时取 `patch.Int` 的键按字母排序；若 `auditFn != nil` 先调用 `auditFn(ctx, nil, changed)`，返回错误则不记录 `applied` 并返回该错误（模拟事务回滚）；成功后记录 `applied` 并返回 nil。
- `fakeHostOpsAuditor` 增加可选 `failAction string`：`fail != nil` 且（`failAction == ""` 或等于 `e.Action`）时返回 `fail`；`LogTx` 复用同一逻辑。
- 新增 `newBatchCollectFixture()` 返回 `(nodeID, store, assetStore, peer, auditor, *HostOps)`：1 个节点（隧道在线），`peers` 里预置 peer 默认返回成功的 `HostCollectResult{Status:"ok", Hostname:"h", OS:"linux", CPUCores:&8, MemMB:&8192, DiskGB:&100}`（JSON 编码为 `Envelope{Type: tunnel.TypeHostCollectResult, Payload: ...}`）。
- 新增 helper `doBatchCollect(h http.HandlerFunc, user auth.User, body string) *httptest.ResponseRecorder`（POST `/api/hosts/batch-collect-info`，`withUser` 注入用户）与 `batchCollectBody(hostIDs []string, account string) string`。

测试用例：
- `TestBatchCollectHostInfoRequiresAuth`：未登录请求路由返回 401（用 `NewHostOps(stub, assetStub, HostOpsHubPeers(nil), nil).Register(mux, nil)` 或直接 handler 无用户上下文断言 401）。
- `TestBatchCollectHostInfoValidatesInput`：空 `host_ids`、超 100 个、非法 UUID、重复 ID → 400；断言 peer 未调用、auditor 无记录、assetStore 无 applied。
- `TestBatchCollectHostInfoPermissionPerHost`：两主机 hostA/hostB；用户仅持 hostA 范围 `cmdb:manage`；请求两台 → 200，hostA `updated` 且 assetStore.applied 有 hostA，hostB `failed` error `无权限`，peer 只调用 1 次（仅 hostA），审计只有 hostA 的 `cmdb.collect` 与 `cmdb.update`。
- `TestBatchCollectHostInfoAccountResolution`：构造不同主机场景：
  - 主机单账户且请求未带 account → `ListHostAccounts` 仅返回元信息（`hostAccounts` 中的条目故意不带密文/用户名可只设别名 `ops`），handler 再调 `GetHostAccount(host, "ops")` 取完整账户（`accounts["hostID/ops"]` 含用户名与密文字节）；帧载荷 `Username` 为该完整账户用户名、`CiphertextB64` 等于其密文字节 base64；若 `GetHostAccount` 失败 → failed `读取账户失败`；
  - 主机多账户未带 account → failed `存在多个账户，请指定账户别名`，不发帧、无审计；
  - 主机无账户 → failed `主机未配置账户`；
  - 请求带 `account:"ops"` 且主机存在该别名（存在别名表 `accounts[host/id]`）→ 成功；带不存在的别名 → failed `账户不存在`。
- `TestBatchCollectHostInfoSkipsInvalidHosts`：归档主机 failed `主机已归档`；空 `ssh_host_key` failed 固定指纹提示；节点不在线 failed `节点不在线`；不存在的 host_id failed `主机不存在`；每台均不发帧且无资产写入（除正常主机外）。
- `TestBatchCollectHostInfoSuccessWritesAssetsAndAudit`：两台主机，peer 返回 CPU=8、MemMB=nil、DiskGB=200；请求加 `account:"root"`；断言响应 200、`updated=2, failed=0`、results 顺序与 `host_ids` 一致，status `updated`，fields 对应桩 changed；assetStore.applied 两台补丁只含 `cpu_cores`、`disk_gb`（无 `mem_mb`），patches.Int 值 8 与 200、Text/Custom 为空 map；审计 entries 含每台 `cmdb.collect`（detail `host_id`/`account_alias`）与 `cmdb.update`（detail `host_id`/`fields`），所有 detail JSON 不含密文或 base64 密文；peer 收到 `TypeHostCollect` 帧，payload 的 `CiphertextB64` 与账户密文 base64 一致、`HostKeyFP` 为主机指纹、`TimeoutMS == tunnel.HostCollectTimeoutMS`。
- `TestBatchCollectHostInfoPartialFailureAndTimeout`：手工构造两个节点 nodeA/nodeB、各挂一个 `stubHostOpsPeer`，hostA 归属 nodeA、hostB 归属 nodeB，用户为平台管理员：
  - **部分失败**：peerA 返回 `HostCollectResult{Status:"failed", Error:"主机密钥指纹不匹配"}`，peerB 返回成功结果；请求 `[hostA, hostB]` → 200，`results[0].status=failed` 且 error 为 `主机密钥指纹不匹配`，`results[1].status=updated`，`updated=1, failed=1`，顺序与请求一致，assetStore 仅写 hostB。
  - **超时**：单主机，peer 返回 `context.DeadlineExceeded` → failed error `采集超时`，无资产写入。
  - **未知节点错误不透传**：单主机，peer 返回 `HostCollectResult{Status:"failed", Error:"secret-internal-detail"}` → failed error `采集主机信息失败`，响应与审计 detail 不含 `secret-internal-detail`。
- `TestBatchCollectHostInfoAuditFailClosed`：`fakeHostOpsAuditor{fail: errors.New("down")}` → 每台 failed `审计失败`，peer 未调用，assetStore 未写；再构造 `fakeHostOpsAuditor{failAction:"cmdb.update", fail: errors.New("down")}`（`cmdb.collect` 成功、`host_collect` 成功）→ 该台 failed `写入资产失败`，assetStore.applied 为空（桩模拟事务回滚）。
- `TestBatchCollectHostInfoNoFieldsOrStoreError`：peer 返回 `Status:"ok"` 但三个数值指针全 nil → failed `未采集到可写入字段`，assetStore 未调用；`stubHostOpsAssetStore{err: errors.New("db down")}` → failed `写入资产失败`。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/httpapi -run TestBatchCollectHostInfo`
Expected: FAIL（`HostOpsAssetStore`/路由/handler 未定义或 404）

- [ ] **Step 3: 实现**

`hostops.go`：
- 导入 `internal/cmdb`；按 Interfaces 增加接口/类型/常量/构造函数参数；`Register` 注册 `POST /api/hosts/batch-collect-info`。
- `batchCollectHostInfo` handler：`UserFrom` 取用户（无则 401）；`http.MaxBytesReader` 64 KiB + `decodeJSON`；校验 `host_ids` 1..100、逐个 `uuid.Parse(strings.TrimSpace(...))`、重复检查；`account := strings.TrimSpace(req.Account)`；非法 400。非平台管理员一次性 `ListGrantsForUser`（失败 500）。按请求顺序建结果切片，使用 8 并发 worker（jobs 通道送索引，`sync.WaitGroup`），每台调用 `collectAndUpdateHost(ctx, user, grants, hostID, account)` 写入对应下标；汇总 `updated/failed` 并返回 200（`Results` 始终非 nil）。
- `collectAndUpdateHost(ctx, user, grants, hostID, requestedAccount) hostBatchCollectItem`：
  1. `GetHost`：`ErrNotFound` → failed `主机不存在`；其他错误 → `读取主机失败`。
  2. 权限：平台管理员跳过；否则 `rbac.Decide(grants, rbac.Request{UserID:user.ID, Action:rbac.ActionCMDBManage, HostID:host.ID, DomainID:*host.DomainID(若), Tags:host.Tags})`，不允许 → `无权限`。
  3. 归档 → `主机已归档`；`strings.TrimSpace(host.SSHHostKey)==""` → `主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机`。
  4. 账户解析：`requestedAccount != ""` 时 `GetHostAccount`（`ErrNotFound` → `账户不存在`，其他 → `读取账户失败`），alias = requestedAccount；否则 `ListHostAccounts`（错误 → `读取账户失败`；len==0 → `主机未配置账户`；len>1 → `存在多个账户，请指定账户别名`；len==1 取 `alias = list[0].Alias` 并再次 `GetHostAccount(ctx, host.ID, alias)` 获取含凭据密文的完整账户，`ErrNotFound` → `账户不存在`、其他错误 → `读取账户失败`）。
  5. `peers.Peer(host.NodeID)` 不在线 → `节点不在线`。
  6. 先写 `cmdb.collect` 审计（ActorID `&user.ID`、TargetType host、TargetID host.ID、detail host_id/account_alias），失败 → `审计失败`。
  7. 构造并发 `HostCollectRequest`（CiphertextB64 base64(account.CredentialCiphertext)、HostKeyFP host.SSHHostKey、TimeoutMS tunnel.HostCollectTimeoutMS），`peer.Request(ctx, env, hostCollectWaitTimeout)`：deadline/ctx deadline → `采集超时`；其他错误/反序列化失败/top-level status!=ok 按 Interfaces 文案规则；成功取 result。
  8. 构造 `cmdb.AssetPatch{Text: map[string]string{}, Int: map[string]*int{}, Custom: map[string]any{}}`，非空 CPUCores/MemMB/DiskGB 写入 Int；Int 为空 → `未采集到可写入字段`。
  9. `assetStore.ApplyAssetPatch(ctx, host.ID, patch, &user.ID, auditFn)`：auditFn 内写 `cmdb.update` 审计（ActorID &user.ID、TargetType host、TargetID host.ID、detail `{"host_id": ..., "fields": changed}`，changed 为 nil 时用 `[]string{}`）；返回错误 → failed `写入资产失败`；成功返回 status `updated`、Fields 为 changed（nil 转空切片）。
- `server.go`：将 `httpapi.NewHostOps(invStore, cmdb.NewStore(deps.Pool), httpapi.HostOpsHubPeers(hub), auditor).Register(mux, sessions)` 接线。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/httpapi -run TestBatchCollectHostInfo` 与 `go test ./internal/httpapi ./internal/server`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/hostops.go internal/httpapi/hostops_test.go internal/server/server.go
git commit -m "feat: add batch host info collect and asset write endpoint"
```

---

### Task 2: 前端批量采集 API 封装

**Files:**
- Modify: `web/src/api/hosts.ts`
- Test: `web/src/api/hosts.test.ts`

**Interfaces:**
- Produces:
  - `interface BatchCollectHostInfoResult { host_id: string; status: "updated" | "failed"; error?: string; fields?: string[] }`
  - `interface BatchCollectHostInfoResponse { updated: number; failed: number; results: BatchCollectHostInfoResult[] }`
  - `function batchCollectHostInfo(hostIds: string[], account?: string): Promise<BatchCollectHostInfoResponse>`：POST `/api/hosts/batch-collect-info`；请求体 `{host_ids: hostIds}`，`account` TrimSpace 非空时附带 `account`，为空不传该键。

- [ ] **Step 1: 写失败测试**

在 `web/src/api/hosts.test.ts` 新增：
- 带账户别名 `batchCollectHostInfo(["h-1","h-2"], " root ")` 断言 POST `/api/hosts/batch-collect-info` body `{host_ids:["h-1","h-2"],account:"root"}` 并返回响应解析结果；
- 不传/空白账户别名仅发送 `{host_ids:["h-1"]}`（无 `account` 键）。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/api/hosts.test.ts`
Expected: FAIL（导出未定义）

- [ ] **Step 3: 实现**

在 `web/src/api/hosts.ts` 增加 Interfaces 中的类型与函数，复用 `api.post`，补中文注释。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/api/hosts.test.ts` 与 `cd web; npx vue-tsc --noEmit`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/api/hosts.ts web/src/api/hosts.test.ts
git commit -m "feat: add batch host info collect API helper"
```

---

### Task 3: 主机列表页勾选与“批量获取主机信息”入口

**Files:**
- Modify: `web/src/pages/HostsPage.vue`
- Test: `web/src/pages/HostsPage.test.ts`

**Interfaces:**
- Consumes: Task 2 的 `batchCollectHostInfo` 与 `BatchCollectHostInfoResponse`；现有 `canManageCmdb()`（`../api/cmdb`）。
- Produces: 主机列表表格 `.hosts-table` 增加勾选列（`type="selection"`，`selectable` 对 `archived_at` 主机返回 false）；工具栏 `button.batch-collect`（仅 `canCollect` 显示，无选中禁用）；对话框 `.batch-collect-dialog` 含选中数量、可选账户输入 `.batch-collect-account`、错误 `.batch-collect-error`、失败列表 `.batch-collect-errors`、确认按钮 `.confirm-batch-collect`；执行成功刷新列表，全部成功关闭对话框，存在失败时保留对话框展示“主机名/地址：原因”。

- [ ] **Step 1: 写失败测试**

更新 `web/src/pages/HostsPage.test.ts`：
- `mockGet` options 增加 `grants?: unknown[]`，`/api/grants` 返回 `grants ?? []`（现有测试不变）。
- 扩展现有 `hides management buttons without inventory:manage`：断言 `button.batch-collect` 不存在。
- 新增 `shows batch collect for cmdb:manage without inventory:manage`：`mockGet({admin:false, grants:[{actions:["cmdb:manage"], effect:"allow"}]})`；断言 `button.batch-collect` 存在且 `disabled`，`button.add-host`/`button.scan-hosts` 不存在。
- 新增 `selects hosts and batch collects into assets`：`mockGet({hostList:[host, host2]})`（host2 为不同 id/name/address）；挂载；找到 `.hosts-table` 的 ElTable 并 emit `selection-change` 传 `[host, host2]`；断言 `.batch-collect` 可用；点击打开对话框；断言文案含 `已选择 2 台主机`；`.batch-collect-account input` 填 `" root "`；`api.post` mockResolvedValue `{updated:2,failed:0,results:[{host_id:"h-1",status:"updated",fields:["cpu_cores"]},{host_id:"h-2",status:"updated",fields:["mem_mb"]}]}`；点 `.confirm-batch-collect` flush；断言 `api.post` 以 `/api/hosts/batch-collect-info`、`{host_ids:["h-1","h-2"],account:"root"}` 调用；对话框关闭；列表重新加载。
- 新增 `omits empty batch collect account`：单主机勾选，账户输入框留空，确认后断言 body 只有 `{host_ids:["h-1"]}`。
- 新增 `shows partial batch collect failures and keeps dialog open`：`api.post` resolve `{updated:1,failed:1,results:[{host_id:"h-1",status:"updated"},{host_id:"h-2",status:"failed",error:"无权限"}]}`；断言 `.batch-collect-errors` 文本含 host2 名称/地址与 `无权限`，对话框仍打开，列表已刷新。
- 新增 `disables selection for archived hosts`：主机列表含归档主机；找到含 `type="selection"` 的 ElTableColumn，断言其 `props("selectable")(archivedRow) === false` 且对普通 host 为 true。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/pages/HostsPage.test.ts`
Expected: FAIL（按钮/对话框不存在）

- [ ] **Step 3: 实现**

`HostsPage.vue`：
- import `canManageCmdb` 与 `batchCollectHostInfo`（及结果类型按需）；新增状态 `canCollect`、`selectedHosts`、`batchCollectVisible`、`batchCollecting`、`batchCollectAccount`、`batchCollectError`、`batchCollectErrors`（`{host:string; error:string}[]`）。
- `onMounted` 调用 `canManageCmdb().then(ok => { canCollect.value = ok }).catch(() => { canCollect.value = false })`；`onHostSelectionChange(rows)` 更新 `selectedHosts`；`isHostSelectable(row)` 返回 `!row.archived_at`；`openBatchCollect` 重置输入/错误并打开对话框；`confirmBatchCollect` 调用 `batchCollectHostInfo(selectedHosts.value.map(h => h.id), batchCollectAccount.value.trim() || undefined)`，按 `selectedHosts` 映射 host_id 到 `name || address` 生成失败列表；`updated>0` 时 `ElMessage.success(\`已更新 ${res.updated} 台主机资产\`)`，`await load()` 清空 `selectedHosts`；`res.failed === 0` 关闭对话框，否则保留并展示错误；catch 显示 `.batch-collect-error`（403 提示无权限，其余“批量获取主机信息失败”）。
- 模板：主表格加 class `hosts-table` 与勾选列（`type="selection" :selectable="isHostSelectable" @selection-change="onHostSelectionChange"` 放在 `el-table` 上）；工具栏按钮；对话框按 Interfaces class 布局并含提示“采集成功后将直接写入所选主机的 CPU 核数/内存/磁盘资产字段”。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/pages/HostsPage.test.ts` 与 `cd web; npx vue-tsc --noEmit`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/HostsPage.vue web/src/pages/HostsPage.test.ts
git commit -m "feat: add batch collect host info to host list"
```

---

### Task 4: 更新运维文档

**Files:**
- Modify: `docs/operations-zh.md`

- [ ] **Step 1: 补充文档**

在 `### CMDB 资产与检索` 下追加 `POST /api/hosts/batch-collect-info` 说明：请求 `{host_ids, account?}`（1–100 台、不可重复，账户可选）、权限逐台按主机范围 `cmdb:manage`、逐台采集并直接写入非空 `cpu_cores`/`mem_mb`/`disk_gb` 资产字段、为每台写 `cmdb.collect` 审计与事务内 `cmdb.update` 审计（失败回滚该台不影响其他台）、响应 `{updated, failed, results}` 及失败原因规则（多账户需指定别名、未固定指纹/归档/离线/无权限等按台失败）、页面“批量获取主机信息”入口与已归档不可勾选。

- [ ] **Step 2: 验证并提交**

Run: `git diff --check -- docs/operations-zh.md`

```bash
git add docs/operations-zh.md
git commit -m "docs: document batch collect host info"
```

---

## 收尾验收

- [ ] `go test ./...` 通过。
- [ ] `cd web; npm test; npm run build` 通过。
- [ ] 验收：主机列表勾选多台（已归档不可选）→ 批量获取主机信息 → 可选账户别名 → 确认后直接写入资产并提示更新数量，失败台列出原因，刷新列表可见新 CPU/内存/磁盘。
