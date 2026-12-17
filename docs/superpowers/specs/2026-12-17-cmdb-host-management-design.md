# CMDB 主机管理增强设计：菜单归组、IP 范围扫描与主机信息采集

日期：2026-12-17
状态：待确认
上游：`docs/superpowers/specs/2026-12-11-coreops-design.md`、`docs/superpowers/specs/2026-12-14-coreops-m2-design.md`

## 1. 意图与背景

M2 已实现 CMDB 资产字段、变更历史、检索与导入，但入口仍混在“主机”导航下，且新增主机需要手填 IP、账户与指纹，资产里的 CPU/内存/磁盘也要人工录入。本次把主机管理归到 CMDB 主菜单下，并补齐两条提效链路：

1. 选控制节点后按 IP 范围扫描，使用给定用户名/密码逐个 SSH 验证，人工勾选后批量创建主机，同时保存账户凭据密文与 SSH 主机密钥指纹。
2. 主机详情资产编辑时，通过已配置的主机账户获取真实主机信息，自动填写 CPU/内存/磁盘等资产字段，人工确认后再保存。

## 2. 目标 / 非目标 / 反目标

**目标**

1. 顶部导航出现一级主菜单“CMDB”，下挂二级菜单“主机管理”，点击进入现有主机列表。
2. 主机列表页新增“IP 范围扫描”入口：选控制节点、填 IP 范围、端口、用户名、密码；扫描后展示成功列表（地址 + SSH 指纹），人工勾选后一次创建主机、账户与指纹。
3. 主机详情资产编辑区新增“获取主机信息”按钮：选主机账户后采集主机名、OS、CPU 核数、内存、磁盘，自动回填资产表单中的 CPU 核数/内存/磁盘，人工保存生效。
4. 全程遵守安全红线：密码只在浏览器内存与节点内存中以明文出现，中心只收/存节点公钥加密后的密文；不写日志；所有状态变更写审计且审计失败即中止。

**非目标**

- 不做定时/后台自动发现、扫描任务队列或进度推送；扫描是一次同步 HTTP 请求。
- 不在扫描/创建主机时自动采集资产字段。
- 不做批量编辑、拓扑关系、资产盘点或配置下发。
- 扫描仅支持密码认证，不支持私钥；仅支持 IPv4。
- 不持久化扫描历史，不提供扫描任务查询接口。
- 不改变现有 `/hosts`、`/hosts/:id` 等路由与页面路径。

**反目标**

- 中心出现主机密码明文、明文被写日志/审计/错误信息，或中心直连主机/内网扫描。
- 无权限用户可借扫描接口探测任意网段，或绕过 `inventory:manage` / `cmdb:manage` 创建主机、写资产。
- 扫描结果未经验证（未真正登录成功）就被当作可纳管主机创建。

## 3. 约束与现状

- 中心节点不直连主机、不持有明文凭据；主机只在控制节点所在网络可达。扫描与采集必须由目标节点执行，经隧道 mTLS 往返。
- 现有凭据链路：浏览器用节点公钥做 RSA-OAEP(SHA-256) 加密（`web/src/crypto/credential.ts`），节点用本地 `enc.key` 解密（`nodeagent.DecryptCredential`）。扫描新增 `GET /api/nodes/{id}/public-key` 复用同一加密方式。
- 现有隧道支持 `Peer.Request(ctx, env, timeout)` 请求-响应（按 `Envelope.ID` 关联），适合新增同步的扫描/采集帧；`command_dispatch` 是异步任务链路，不复用。
- 主机与账户表已存在（`hosts.ssh_host_key`、`host_accounts.credential_ciphertext`），本次不需要数据库迁移。
- 资产编辑入口 `PUT /api/hosts/{id}/assets` 只写固定/自定义资产字段；主机名、OS 等基础字段属于 `PUT /api/hosts/{id}`，权限为 `inventory:manage`，两者不混用。

## 4. 方案取舍（已在对话中选定）

### 4.1 菜单结构：选 B（顶部导航 + CMDB 下拉二级菜单）

- **A**：改左侧边栏导航，改动大且牵动所有导航测试。
- **B（选中）**：保留顶部导航；把“主机”入口改为“CMDB”下拉菜单，下拉项“主机管理”指向现有 `/hosts`。路由保持不变，书签与测试路径不迁移。

### 4.2 扫描与批量创建：选 A（专用隧道帧 + 批量创建接口）

- **A（选中）**：新增 `host_scan` / `host_scan_result` 请求-响应帧与 `POST /api/hosts/scan`；节点并发 SSH 验证并回传成功 IP 与指纹；前端勾选后调 `POST /api/hosts/batch` 一次性创建主机 + 账户 + 指纹，逐条返回结果。
- **B**：扫描用新帧，但创建由前端逐台调现有接口；多台半途失败状态零散，密码多轮提交，体验与一致性差。

### 4.3 主机信息采集：选 A（专用 `host_collect` 请求-响应帧）

- **A（选中）**：新增 `host_collect` / `host_collect_result` 帧与 `POST /api/hosts/{id}/collect-info`；中心读取该主机已存账户密文与指纹，节点解密校验指纹后 SSH 执行固定只读采集命令，返回结构化信息；前端只回填表单，人工确认后走现有资产保存。
- **B**：复用 `command_dispatch` 异步任务链路并改造为同步等待，牵动任务调度，复杂度不低且语义不符。

## 5. 详细设计

### 5.1 导航与页面

- `web/src/layouts/AppLayout.vue`：顶部导航把“主机”替换为“CMDB”下拉菜单（Element Plus `el-dropdown`，点击/悬浮展开），菜单项“主机管理”链接 `/hosts`；当前路由以 `/hosts` 开头时高亮 CMDB。
- 其余导航项与路由（`/hosts`、`/hosts/:id`、`/hosts/:id/terminal`、`/hosts/:id/files` 等）保持不变。
- `web/src/layouts/AppLayout.test.ts` 同步更新：断言主菜单“CMDB”与二级菜单“主机管理”指向 `/hosts`，并保留管理员“系统管理”可见性测试。

### 5.2 隧道协议扩展（`internal/tunnel/protocol.go`）

新增消息类型：

- `host_scan` / `host_scan_result`
- `host_collect` / `host_collect_result`

载荷结构：

```go
// HostScanRequest 中心 -> 节点：对目标 IP 逐个 SSH 试登录
type HostScanRequest struct {
    Targets       []string `json:"targets"`
    Port          int      `json:"port"`
    Username      string   `json:"username"`
    CiphertextB64 string   `json:"ciphertext_b64"`
    TimeoutMS     int      `json:"timeout_ms"`
}

// HostScanResult 节点 -> 中心：逐 IP 结果；顶层 Error 表示整体失败（载荷非法/解密失败）
type HostScanResult struct {
    Error   string           `json:"error,omitempty"`
    Results []HostScanItem   `json:"results,omitempty"`
}

// HostScanItem 单个 IP 的扫描结果；成功时带 SSH 指纹
type HostScanItem struct {
    Address    string `json:"address"`
    OK         bool   `json:"ok"`
    SSHHostKey string `json:"ssh_host_key,omitempty"`
    Error      string `json:"error,omitempty"`
}

// HostCollectRequest 中心 -> 节点：用已存凭据与固定指纹登录采集主机信息
type HostCollectRequest struct {
    Address       string `json:"address"`
    Port          int    `json:"port"`
    Username      string `json:"username"`
    CiphertextB64 string `json:"ciphertext_b64"`
    HostKeyFP     string `json:"host_key_fp"`
    TimeoutMS     int    `json:"timeout_ms"`
}

// HostCollectResult 节点 -> 中心：结构化主机信息；Hostname/OS 仅用于前端提示
type HostCollectResult struct {
    Status   string `json:"status"` // ok / failed
    Error    string `json:"error,omitempty"`
    Hostname string `json:"hostname,omitempty"`
    OS       string `json:"os,omitempty"`
    CPUCores *int   `json:"cpu_cores,omitempty"`
    MemMB    *int   `json:"mem_mb,omitempty"`
    DiskGB   *int   `json:"disk_gb,omitempty"`
}
```

### 5.3 节点侧：IP 扫描（`internal/nodeagent/scan.go`、`internal/sshx`）

- `agent.go` 读循环分派：`host_scan` 与 `host_collect` 放独立协程处理（避免阻塞心跳），处理完成后用同一 `Envelope.ID` 回写结果帧。
- 新增 `sshx.Probe(ctx, address, port, username, secret)`：TCP 建链 + SSH 握手 + 密码认证，给连接设置由 ctx 推导的 deadline，返回观察到的 `ssh.FingerprintSHA256`；成功/失败后立即关闭连接。不改动现有 `sshx.Dial` 行为。
- 节点处理 `host_scan`：
  - 校验载荷：`Targets` 非空且 ≤1024、每项为合法 IPv4、端口 1–65535、用户名非空、密文 base64 合法且可解密；校验/解密失败返回顶层 `Error`，不回显密文或底层解密细节。
  - 并发 32 扫描所有目标；`TimeoutMS` 由中心固定填充 3000ms（请求体不接收客户端超时），节点单目标上限 10s；节点另设整体截止时间 90 秒，到期后停止剩余目标并把未完成项标记为 `ok:false`、`error:"扫描超时"` 返回。
  - 每个成功项返回 `ok:true` 与 `ssh_host_key`（形如 `SHA256:<base64>`）；失败项返回通用中文原因（连接失败/认证失败/超时），不返回底层地址以外细节。
  - 只做认证探测，不执行任何远端命令；不记录密码或密文日志。
- 中心端 `Peer.Request` 等待上限 120 秒，超时返回 504（`扫描超时`），节点返回顶层错误映射为 502。

### 5.4 中心侧：扫描与批量创建接口（`internal/httpapi/hostops.go` + 路由接线）

新增 `HostOps` handler（依赖 inventory store/service、tunnel Peer 查询、audit.Service），在 `server.go` 注册；权限判定复用 `rbac.Decide`。

**节点公钥**（放 `inventory.go`）：

- `GET /api/nodes/{id}/public-key`：要求平台管理员或全局 `inventory:manage`（复用 `requireManager`，判定请求不带 domain/tag/host，只有全局授权能通过）；返回 `{"pem":"..."}`；节点不存在或未注册公钥返回 404。
- 统一授权口径：节点公钥、`POST /api/hosts/scan`、`POST /api/hosts/batch` 都要求**平台管理员或全局 `inventory:manage`**；局部/范围授权不参与扫描与批量创建（新主机无 domain/tag 上下文，逐台判定实际也只认全局授权）。前端沿用现有 `canManageInventory()` 控制入口显示，最终以后端 403 为准。

**IP 范围解析**（中心展开后发给节点；节点仍独立校验目标列表）：

- 支持格式：单个 IPv4 `a.b.c.d`；末段简写 `a.b.c.d-e`（等价 `a.b.c.d`–`a.b.c.e`）；完整起止 `a.b.c.d-x.y.z.w`（闭区间，起 ≤ 止）；CIDR `a.b.c.d/n`（`n<=30` 时排除网络地址与广播地址，`/31`、`/32` 原样展开）。
- 展开后地址数 1–1024，超过或格式非法返回 400；仅支持 IPv4（代码用 `shortcut: 仅支持 IPv4 扫描范围，需要 IPv6 时扩展解析` 标注）。

**`POST /api/hosts/scan`**

- 请求体：`{node_id, range, port, username, ciphertext_b64}`。
- 入口门禁：平台管理员或全局 `inventory:manage`（与节点公钥接口同一判定）；校验参数与范围展开；校验目标节点存在（404）且隧道在线（不在线返回 503）；节点公钥缺失返回 400/404 提示。
- 先写审计 `host.scan`（detail：node_id、range、port、targets 数量；不含用户名/密码/密文），审计失败中止。
- 通过 `Peer.Request` 发送 `host_scan` 帧；节点返回顶层错误映射为 502。
- 响应：`{"results":[{"address":"...","ok":true,"ssh_host_key":"SHA256:..."}, ...]}`，失败项也返回 `ok:false` 与通用 `error`，前端只允许勾选 `ok:true` 项。

**`POST /api/hosts/batch`**

- 请求体：
  ```json
  {
    "node_id": "uuid",
    "port": 22,
    "username": "root",
    "auth_type": "password",
    "ciphertext_b64": "...",
    "hosts": [{"address": "192.168.1.10", "ssh_host_key": "SHA256:..."}]
  }
  ```
- 权限与校验：入口门禁同扫描（平台管理员或全局 `inventory:manage`）；校验目标节点存在（不存在 404）；批量创建只写数据库、不联系节点，因此不要求节点在线；`hosts` 非空、≤1024、地址合法且请求内不重复；端口 1–65535；用户名非空；`auth_type` 仅 `password`；密文非空 base64；每个 `ssh_host_key` 须匹配 `SHA256:<43 位 base64>`（复用 CSV 导入的指纹校验函数）。逐台按主机构造 `inventory.Host`（`name=address`、`os=linux`、`ssh_host_key` 取请求值）并按全局 `inventory:manage` 校验。
- 账户别名取用户名（`alias=username`），凭据密文原样写入 `host_accounts`；中心不解析密文内容。
- 创建：在 `inventory` 增加事务方法（如 `CreateHostWithAccount`），单台主机 + 账户 + 两条审计（`host.create`、`host_account.create`，detail 不含密文）同事务提交；单台失败记入错误列表并继续处理其他地址，不整体回滚。同一 `(node_id,address,port)` 已存在时该地址报"主机已存在"。
- 响应：`{"created":[Host...], "errors":[{"address":"...","error":"..."}]}`（200）。

### 5.5 主机信息采集

**`POST /api/hosts/{id}/collect-info?account=<alias>`**

- 权限：按主机范围判定 `cmdb:manage`（与 CMDB 资产接口同规则）；已归档主机返回 409。
- 读取主机与账户（`inventory.Store` 增加 `GetHostAccount(ctx, hostID, alias)` 到接口）；账户不存在返回 404；主机尚未固定 SSH 指纹（`ssh_host_key` 为空）返回 409，提示先在主机详情保存指纹或通过扫描创建主机（不做 TOFU 采集，避免把首次观察值当可信校验）；主机所属节点不在线返回 503。
- 先写审计 `cmdb.collect`（detail：host_id、account alias；不含输出与凭据），审计失败中止。
- 发送 `host_collect` 帧（携带 account 的密文 base64、主机指纹 `ssh_host_key`、超时 15s），中心等待上限 20s；返回 `{hostname, os, cpu_cores, mem_mb, disk_gb}`；节点失败映射为 502（指纹不匹配等保留可读中文原因）。

**节点侧采集（`internal/nodeagent/collect.go`）**

- 校验载荷参数；解密凭据；`sshx.Dial` 传入 `HostKeyFP` 校验主机指纹；中心保证 `HostKeyFP` 非空，节点对空指纹直接返回失败（不在采集链路做 TOFU）。
- 通过固定只读 shell 脚本（经 stdin 传 `sh -s`，无外部入参拼接）收集：
  - 主机名：`hostname`
  - OS：`/etc/os-release` 的 `PRETTY_NAME`，缺失回退 `uname -s`
  - CPU 核数：`nproc`，回退 `getconf _NPROCESSORS_ONLN`
  - 内存 MB：`/proc/meminfo` 的 `MemTotal` kB 换算 MiB 四舍五入
  - 磁盘 GB：根文件系统 `df -Pk /` 总容量 KiB 换算 GiB 四舍五入
- 超时 15 秒；逐字段独立解析，缺失字段为 `null`；脚本退出码为 0 且至少解析出一个字段时返回 `status:ok`，脚本执行失败或五个字段全为空时返回 `status:failed` 与通用错误；不记录凭据或明文输出中的敏感内容。前端仅回填非空字段，并在提示中说明缺失项。
- 防命令注入：脚本固定内嵌，不拼接任何请求字段；主机名等仅作为输出解析。

### 5.6 前端交互

**主机列表页（`HostsPage.vue`）**

- 有 `inventory:manage`（沿用现有 `canManage` 探测）时显示“IP 范围扫描”按钮，打开扫描对话框：
  - 表单：控制节点（下拉自 `/api/nodes`）、IP 范围（占位示例 `192.168.1.1-100`）、端口（默认 22）、用户名、密码（密码框，不回显）。
  - 提交：先拉 `GET /api/nodes/{node_id}/public-key`，在浏览器用 `encryptCredential` 加密密码，再调 `POST /api/hosts/scan`；loading 期间禁用提交。
  - 结果区：表格列出成功项（复选框、IP、SSH 指纹），可全选；失败项折叠/提示数量。
  - “创建选中主机”：调 `POST /api/hosts/batch`，携带扫描时同一份密文；展示创建成功数量与失败条目的地址/原因；关闭对话框并刷新主机列表。
  - 密码仅存在组件内存，提交/关闭/卸载时清空，不写 localStorage，不展示在 DOM 文本中。

**主机详情页（`HostDetailPage.vue`）**

- 资产编辑状态下、保存/取消按钮旁增加“获取主机信息”按钮：
  - 无账户时禁用并提示先添加账户；多账户时弹出账户选择（单账户直接使用）。
  - 调用 `POST /api/hosts/{id}/collect-info?account=<alias>`，成功后把非空结果回填 `fixedForm.cpu_cores`、`fixedForm.mem_mb`、`fixedForm.disk_gb`，并用提示/只读文本展示采集到的主机名与 OS（缺失字段跳过并提示）。
  - 主机名/OS 不自动写回主机基础字段（避免在 `cmdb:manage` 表单里调用需要 `inventory:manage` 的接口；基础字段仍通过主机编辑入口修改）。这是实现层取舍。
  - 不自动保存；用户点“保存”后仍走现有 `PUT /api/hosts/{id}/assets` 做差异提交、资产历史与 `cmdb.update` 审计。

### 5.7 安全、权限与审计汇总

- 新审计动作：`host.scan`、`cmdb.collect`；批量创建沿用 `host.create`、`host_account.create`。全部先写审计、失败即中止；detail 不包含密码、密文、采集输出。
- 权限：
  - 节点公钥、扫描、批量创建：平台管理员或 `inventory:manage`。
  - 采集信息：平台管理员或按主机范围 `cmdb:manage`。
- 信任边界校验：HTTP 入口校验全部入参/范围/指纹格式/大小上限；节点帧入口再次校验目标数量、IP、端口、密文长度与可解密性。
- 需更新 `docs/operations-zh.md` 的功能说明与限制（扫描上限、仅 IPv4/密码认证、采集字段口径、审计动作）。

## 6. 影响范围

- 后端：`internal/tunnel/protocol.go`；`internal/sshx`（新增 Probe）；`internal/nodeagent/agent.go`、新增 `scan.go`、`collect.go`；`internal/inventory`（IP 范围解析、`GetHostAccount` 接口、批量事务创建方法、指纹校验复用）；`internal/httpapi`（新增 `hostops.go`、`inventory.go` 节点公钥路由）；`internal/server/server.go` 接线。
- 前端：`web/src/layouts/AppLayout.vue` 与测试；`web/src/api/hosts.ts`（或新增 `hostops.ts`）与测试；`web/src/pages/HostsPage.vue`、`HostDetailPage.vue` 及测试。
- 文档：`docs/operations-zh.md`；本设计文档与后续实现计划。
- 无数据库迁移。

## 7. 测试与验收

- 单元测试：
  - IP 范围解析（单 IP、简写、完整区间、CIDR、非法格式、超 1024 上限）。
  - 采集脚本输出解析（字段齐全、缺失字段、异常输出）。
  - 节点帧参数校验（目标过多、非法 IP、空密文、端口越界、解密失败），节点不泄露凭据。
- 集成/接口测试：
  - 节点公钥接口权限与 404。
  - 扫描接口：门禁 403、非法范围 400、节点离线 503、审计 `host.scan` 写入且不含密文；stub Peer 返回结果透传。
  - 批量创建：创建主机+账户+指纹、事务失败回滚、重复地址报错、审计两条、非法指纹 400。
  - 采集接口：权限按主机范围 403/放行、归档 409、账户不存在 404、审计 `cmdb.collect`、stub Peer 返回结构化字段。
- 前端 Vitest：CMDB 主菜单下“主机管理”入口与现有管理员入口；扫描对话框加密密码后提交、结果勾选、批量创建与失败展示；采集按钮选择账户、回填 CPU/内存/磁盘、不自动保存。
- 命令验收：`go test ./...` 与 `cd web && npm test && npm run build` 通过。
