# CMDB 主机管理增强 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把主机管理归到 CMDB 主菜单下，并新增节点侧 IP 范围扫描批量纳管与主机信息采集自动填写资产字段。

**Architecture:** 扫描与采集都由目标控制节点执行，新增 `host_scan` / `host_collect` 隧道请求-响应帧；中心新增 `/api/nodes/{id}/public-key`、`/api/hosts/scan`、`/api/hosts/batch`、`/api/hosts/{id}/collect-info`，凭据仍只以节点公钥加密后的密文流转。前端顶部导航改为 CMDB 下拉二级菜单，主机列表加扫描对话框，主机详情资产编辑加“获取主机信息”。

**Tech Stack:** Go 1.22+（net/http、pgx/v5、golang.org/x/crypto/ssh、gliderlabs/ssh 测试依赖）、Vue 3 + TypeScript strict + Element Plus、Vitest。

**Spec:** `docs/superpowers/specs/2026-12-17-cmdb-host-management-design.md`

## Global Constraints

- 注释用中文，文件头、结构体/类、函数/方法注释齐全；已知取舍用 `shortcut: <限制>, <何时升级>` 标注（AGENTS.md）。
- 不新增第三方依赖、不做数据库迁移。
- 中心不接触密码明文：浏览器用节点公钥 RSA-OAEP(SHA-256) 加密；日志、错误信息、审计 detail 不得出现密码、密文、采集输出。
- 所有状态变更先写审计、审计失败中止（fail closed）；审计 detail 不含凭据。
- 扫描/批量创建/节点公钥仅平台管理员或全局 `inventory:manage`；采集按主机范围 `cmdb:manage`；范围判定集中在 `rbac.Decide`。
- 扫描：单范围 1–1024 个 IPv4、默认 3 秒/目标、节点并发 32、节点整体截止 90 秒、中心等待 120 秒超时返回 504。
- 采集必须已有固定 SSH 指纹（否则 409），不做 TOFU；脚本固定只读、不拼接请求输入。
- 前端请求统一走 `web/src/api/client.ts`。

## Review Focus

- 不可达/挂起目标（TCP 连接后不回 SSH banner）：单目标按时超时，中心 120 秒内返回而不是永久挂起。
- 批量创建重复地址、部分失败、审计写入失败：单台失败不拖垮其他地址，审计失败时该台主机与账户必须整体回滚。
- 凭据泄露：扫描/采集/批量创建的错误信息、审计 detail、响应体、前端 DOM/请求体都不得出现明文密码或凭据密文。
- 主机未固定指纹或指纹不匹配时采集：未固定返回 409 且不发节点帧；不匹配返回失败且不执行脚本。
- 范围授权误放行：仅持有 host/domain 范围 `inventory:manage` 的用户访问节点公钥、扫描、批量创建均返回 403；仅持有目标主机范围 `cmdb:manage` 的用户允许采集该主机。

---

### Task 1: 隧道协议新增扫描与采集帧

**Files:**
- Modify: `internal/tunnel/protocol.go`
- Test: `internal/tunnel/protocol_test.go`

**Interfaces:**
- Produces:
  - 消息类型常量：`TypeHostScan = "host_scan"`、`TypeHostScanResult = "host_scan_result"`、`TypeHostCollect = "host_collect"`、`TypeHostCollectResult = "host_collect_result"`。
  - 协议上限常量：`HostScanMaxTargets = 1024`、`HostScanDefaultTimeoutMS = 3000`、`HostScanMaxTimeoutMS = 10000`、`HostCollectTimeoutMS = 15000`。
  - 结构体：`HostScanRequest{Targets []string, Port int, Username, CiphertextB64 string, TimeoutMS int}`、`HostScanItem{Address string, OK bool, SSHHostKey, Error string}`、`HostScanResult{Error string, Results []HostScanItem}`、`HostCollectRequest{Address string, Port int, Username, CiphertextB64, HostKeyFP string, TimeoutMS int}`、`HostCollectResult{Status, Error, Hostname, OS string, CPUCores, MemMB, DiskGB *int}`，JSON 字段名与设计文档 5.2 一致（`ssh_host_key`、`host_key_fp`、`timeout_ms`、`cpu_cores`、`mem_mb`、`disk_gb` 等，可空字段带 `omitempty`）。

- [ ] **Step 1: 写失败测试**

在 `internal/tunnel/protocol_test.go` 新增 `TestHostOpsProtocolPayloads`：
- `HostScanRequest` 序列化含 `targets/port/username/ciphertext_b64/timeout_ms`；`HostScanItem` 含 `address/ok`，成功项含 `ssh_host_key`；`HostScanResult` 含 `results`。
- `HostCollectRequest` 含 `address/port/username/ciphertext_b64/host_key_fp/timeout_ms`；`HostCollectResult` 含 `status` 与可空数值字段；往返编解码一致。
在 `TestCommandFrameConstants` 或新测试中钉死 4 个新帧常量字符串与 4 个上限常量值。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/tunnel`
Expected: FAIL（结构体/常量未定义）

- [ ] **Step 3: 实现协议常量与结构体**

在 `internal/tunnel/protocol.go` 按 Interfaces 定义常量与结构体，补充中文注释；`HostScanResult.Results` 按设计文档使用 `json:"results,omitempty"`，成功响应由中心保证输出数组；`HostCollectResult.Status` 不带 `omitempty`。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/tunnel`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/tunnel/protocol.go internal/tunnel/protocol_test.go
git commit -m "feat: add host scan and collect tunnel frames"
```

---

### Task 2: IPv4 范围解析

**Files:**
- Create: `internal/inventory/range.go`
- Test: `internal/inventory/range_test.go`

**Interfaces:**
- Produces: `func ExpandIPv4Range(spec string) ([]string, error)`（`internal/inventory`）。成功返回规范点分十进制 IPv4 列表；非法格式、起 > 止、非 IPv4、数量超过 `tunnel.HostScanMaxTargets` 时返回包装 `ErrInvalid` 的错误。

- [ ] **Step 1: 写失败测试**

在 `internal/inventory/range_test.go` 写表驱动 `TestExpandIPv4Range`：
- `"192.168.1.1-100"` → 100 个地址，首个 `192.168.1.1`、末个 `192.168.1.100`。
- `"192.168.1.10-192.168.1.12"` → 3 个地址；`"10.0.0.5"` → 1 个地址。
- `"192.168.1.0/30"` → `192.168.1.1`、`192.168.1.2`（排除网络与广播）；`"192.168.1.4/31"` → `.4`、`.5`；`/32` → 自身。
- 带前后空白 `" 10.0.0.1-2 "` 正常解析。
- 错误用例（均 `errors.Is(err, ErrInvalid)`）：`"bad"`、`"192.168.1.1-256"`、`"192.168.1.20-10"`、`"192.168.1.10-192.168.1.5"`、`"2001:db8::1"`、`"10.0.0.0/0"`（超 1024）、`"10.0.0.1-10.4.5.6"`（超 1024）、空串。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/inventory -run TestExpandIPv4Range`
Expected: FAIL（`ExpandIPv4Range` 未定义）

- [ ] **Step 3: 实现解析**

在 `internal/inventory/range.go` 实现四种格式（单 IP、末段简写、完整起止闭区间、CIDR），用 `net/netip` 或 `net.ParseIP` 校验，展开后检查数量 ≤ `tunnel.HostScanMaxTargets`；`shortcut: 仅支持 IPv4 扫描范围，需要 IPv6 时扩展解析` 注释。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/inventory -run TestExpandIPv4Range`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/inventory/range.go internal/inventory/range_test.go
git commit -m "feat: parse IPv4 scan ranges"
```

---

### Task 3: SSH 探测函数

**Files:**
- Create: `internal/sshx/probe.go`
- Test: `internal/sshx/probe_test.go`

**Interfaces:**
- Produces: `func Probe(ctx context.Context, address string, port int, username, secret string) (string, error)`（`internal/sshx`）。TCP 建链 + SSH 密码认证 + 读取主机密钥指纹后立即关闭连接；受 ctx 截止时间约束；错误信息不得包含 `secret`。

- [ ] **Step 1: 写失败测试**

在 `internal/sshx/probe_test.go` 用 `github.com/gliderlabs/ssh` 启动本地临时 SSH 服务端（密码校验、`ssh.FingerprintSHA256(signer.PublicKey())` 计算期望指纹）：
- `TestProbeSuccessReturnsFingerprint`：正确密码返回指纹与期望一致；
- `TestProbeWrongPasswordFails`：错误密码返回 error，error 文本不含正确密码或尝试密码；
- `TestProbeHonorsContextTimeout`：监听一个 `accept` 后不回任何数据的 TCP 端口，`ctx` 50ms 超时，`Probe` 在 2 秒内返回错误。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/sshx -run TestProbe`
Expected: FAIL（`Probe` 未定义）

- [ ] **Step 3: 实现 Probe**

在 `internal/sshx/probe.go` 实现：`net.Dialer.DialContext`；截止时间取 ctx deadline，无则默认 8 秒；`conn.SetDeadline(deadline)`；`ssh.ClientConfig` 的 `HostKeyCallback` 记录 `ssh.FingerprintSHA256(key)` 并返回 nil；`ssh.NewClientConn` 成功后关闭连接并返回指纹；不修改现有 `sshx.Dial`。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/sshx`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/sshx/probe.go internal/sshx/probe_test.go
git commit -m "feat: add SSH password probe helper"
```

---

### Task 4: 节点侧扫描帧处理

**Files:**
- Modify: `internal/nodeagent/agent.go`（读循环增加 `TypeHostScan` 分支，独立协程调用 `handleHostScan`）
- Create: `internal/nodeagent/scan.go`
- Test: `internal/nodeagent/scan_test.go`

**Interfaces:**
- Consumes: Task 1 协议结构体与 `sshx.Probe`。
- Produces: `func (a *Agent) handleHostScan(send func(tunnel.Envelope) error, env tunnel.Envelope)`；节点常量 `hostScanConcurrency = 32`、`hostScanOverallTimeout = 90 * time.Second`。回复 `Envelope{Type: tunnel.TypeHostScanResult, ID: env.ID}`。

- [ ] **Step 1: 写失败测试**

在 `internal/nodeagent/scan_test.go` 复用 `exec_test.go` 的 gliderlabs SSH 服务端思路写 helper（生成 RSA 节点密钥、用 RSA-OAEP 加密密码、构造 `HostScanRequest` 帧、同步调用 `handleHostScan` 并读取信道帧）：
- `TestHostScanReturnsFingerprint`：目标为本地测试 SSH 服务端，返回 `TypeHostScanResult`、ID 相同，结果 1 项 `OK=true` 且 `SSHHostKey` 等于服务端指纹。
- `TestHostScanWrongPasswordFails`：错误密码返回 `OK=false`，`Error` 非空且不含密码明文。
- `TestHostScanHonorsPerTargetTimeout`：监听只 accept 不回数据的本地端口，请求 `TimeoutMS: 100`，2 秒内返回 1 项 `OK=false`。
- `TestHostScanRejectsInvalidPayload`：空 targets、1025 个 targets、非法 IP（`"not-ip"`）、端口 0、空用户名、空密文分别返回顶层 `Error` 非空且不 panic。
- `TestHostScanDecryptFailure`：密文随机字节返回顶层 `Error`，不泄露密文内容。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/nodeagent -run TestHostScan`
Expected: FAIL（`handleHostScan` 未定义）

- [ ] **Step 3: 实现**

`scan.go`：解析并校验载荷（`len(Targets)` 1..`tunnel.HostScanMaxTargets`，`net.ParseIP(t).To4()!=nil`，端口、用户名、密文非空）；base64 解码并 `DecryptCredential`（失败只返回通用错误）；`TimeoutMS` 缺省用 `tunnel.HostScanDefaultTimeoutMS`，超过 `HostScanMaxTimeoutMS` 截到上限；整体 `context.WithTimeout(..., hostScanOverallTimeout)`；32 并发 worker，目标上下文各自带单目标超时，调用 `sshx.Probe`；整体到期时剩余项标记 `OK:false, Error:"扫描超时"`；结果按输入顺序返回；任何日志不打印密码/密文。`agent.go` 增加分支 `if env.Type == tunnel.TypeHostScan { go a.handleHostScan(func(env tunnel.Envelope) error { return a.send(conn, env) }, env); continue }`。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/nodeagent`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/nodeagent/agent.go internal/nodeagent/scan.go internal/nodeagent/scan_test.go
git commit -m "feat: handle host scan frames in node agent"
```

---

### Task 5: 节点侧主机信息采集帧处理

**Files:**
- Modify: `internal/nodeagent/agent.go`（读循环增加 `TypeHostCollect` 分支）
- Create: `internal/nodeagent/collect.go`
- Test: `internal/nodeagent/collect_test.go`

**Interfaces:**
- Consumes: Task 1 协议结构体。
- Produces:
  - `func (a *Agent) handleHostCollect(send func(tunnel.Envelope) error, env tunnel.Envelope)`，回复 `Envelope{Type: tunnel.TypeHostCollectResult, ID: env.ID}`；
  - `func parseCollectOutput(stdout string) (hostname, osName string, cpu, memMB, diskGB *int)`；
  - 固定脚本常量 `collectScript string`（不接收任何请求输入拼接）。

- [ ] **Step 1: 写失败测试**

在 `internal/nodeagent/collect_test.go`：
- `TestParseCollectOutput` 表驱动：
  - 完整输出 `HOST=web-01\nOS=Ubuntu 24.04 LTS\nCPU=8\nMEM=8163040\nDISK=104857600\n` → hostname `web-01`、os `Ubuntu 24.04 LTS`、`*cpu=8`、`*memMB=7972`（`(8163040+512)/1024`）、`*diskGB=100`；
  - 部分输出 `HOST=web-01\nDISK=bad\n` → hostname 有值，其他为 nil/空；
  - 空输出/乱码 → 五字段全空或 nil。
- `TestHostCollectSuccess`：gliderlabs 服务端密码认证、Handler 写上述完整输出并退出 0；请求 `sh -s` 对应脚本经 stdin；断言 `Status=ok`、五字段与期望一致。
- `TestHostCollectRequiresFingerprint`：`HostKeyFP=""` 返回 `Status=failed` 且不发 SSH 握手（不连接）。
- `TestHostCollectRejectsHostKeyMismatch`：期望指纹错误时 `Status=failed`，错误不含密码明文。
- `TestHostCollectScriptFailure`：服务端返回非零退出码 → `Status=failed`。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/nodeagent -run TestHostCollect\|TestParseCollectOutput`
Expected: FAIL（未定义）

- [ ] **Step 3: 实现**

`collect.go`：校验载荷（地址、端口、用户名、密文、`HostKeyFP` 非空）；解码密文并解密；`context.WithTimeout` 取 `TimeoutMS`（缺省 `tunnel.HostCollectTimeoutMS`，上限 30s）；`sshx.Dial` 传 `HostKeyFP`；`ssh.Session` 设置 `Stdin = strings.NewReader(collectScript)` 并 `Run("sh -s")`，输出写入有限缓冲（复用 `limitedBuffer` 1 MiB 上限）；失败或退出非 0 返回 `status:failed` 通用错误。脚本输出 `HOST=`、`OS=`、`CPU=`、`MEM=`（kB）、`DISK=`（KiB）行；`parseCollectOutput` 逐行 `strings.Cut`，数值非法或 ≤0 视为 nil，内存按 `(kb+512)/1024` 四舍五入 MiB，磁盘按 `(kib+512*1024)/(1024*1024)` 四舍五入 GiB；五字段全空时 handler 返回 failed。`agent.go` 增加 `TypeHostCollect` 独立协程分支。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/nodeagent`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/nodeagent/agent.go internal/nodeagent/collect.go internal/nodeagent/collect_test.go
git commit -m "feat: handle host collect frames in node agent"
```

---

### Task 6: inventory 存储扩展（账户查询与事务创建）

**Files:**
- Modify: `internal/inventory/model.go`（`Store` 接口）
- Modify: `internal/inventory/repo.go`
- Test: `internal/inventory/repo_test.go`
- Test stubs: `internal/inventory/service_test.go`、`internal/httpapi/inventory_test.go`（编译所需）

**Interfaces:**
- Produces（`inventory.Store` 与 `*PGStore`）：
  - `GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (HostAccount, error)`（`PGStore` 已实现，补进接口）；
  - `CreateHostWithAccount(ctx context.Context, h Host, a HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (Host, error)`：同一事务插入主机（含 `ssh_host_key`）与账户，调用 `auditFn`，全部成功后提交；任一步失败回滚；`h.ID` 为空时生成 UUID 并写入 `a.HostID`；唯一冲突映射 `ErrConflict`。

- [ ] **Step 1: 写失败测试**

在 `internal/inventory/repo_test.go` 新增集成测试 `TestCreateHostWithAccountTransactional`（未设置 `TEST_DATABASE_URL` 时 skip）：创建站点与节点；
- `auditFn` 返回 `errors.New("audit down")` 时 `CreateHostWithAccount` 返回错误，查库确认主机与账户均未写入；
- 正常调用后主机存在且 `SSHHostKey` 落库，账户存在且凭据密文字节一致；`t.Cleanup` 清理主机/节点/站点。
在 `service_test.go` 的 `stubStore` 与 `httpapi/inventory_test.go` 的 `stubInventoryStore` 补 `GetHostAccount`（返回 `ErrNotFound`）与 `CreateHostWithAccount`（返回 `h, nil`，不调用 auditFn）；实现后运行全量测试检查是否还有其它 stub 编译失败。

- [ ] **Step 2: 运行确认失败**

Run: `$env:TEST_DATABASE_URL="postgres://coreops:coreops@localhost:5432/coreops?sslmode=disable"; go test ./internal/inventory -run TestCreateHostWithAccountTransactional`
Expected: FAIL（方法未定义）

- [ ] **Step 3: 实现**

`model.go` 增加 `GetHostAccount`（注释含“含凭据密文，调用方不得记录”）与 `CreateHostWithAccount`（`pgx.Tx` 导入）；`repo.go` 实现事务方法：`h.ID` 生成、`encodeTags`、`tx.QueryRow insert into hosts (id,node_id,name,address,port,os,domain_id,tags,ssh_host_key) ... returning hostColumns`、`tx.Exec insert into host_accounts ...`、`if auditFn != nil { if err := auditFn(ctx, tx); err != nil { return Host{}, err } }`、`tx.Commit`，`defer tx.Rollback(ctx)`，错误用 `mapErr` 包装。

- [ ] **Step 4: 运行确认通过**

Run: 带 `TEST_DATABASE_URL` 的 `go test ./internal/inventory` 与 `go test ./...`
Expected: PASS（所有 stub 已补齐）

- [ ] **Step 5: 提交**

```bash
git add internal/inventory/model.go internal/inventory/repo.go internal/inventory/repo_test.go internal/inventory/service_test.go internal/httpapi/inventory_test.go
git commit -m "feat: add transactional host-account creation store method"
```

---

### Task 7: 节点公钥接口

**Files:**
- Modify: `internal/httpapi/inventory.go`
- Test: `internal/httpapi/credentials_test.go`

**Interfaces:**
- Produces: `GET /api/nodes/{id}/public-key` → `200 {"pem":"..."}`；要求平台管理员或全局 `inventory:manage`（复用 `requireManager`）；节点不存在/无公钥返回 404。

- [ ] **Step 1: 写失败测试**

在 `internal/httpapi/credentials_test.go`：
- `TestCredentialRoutesRequireAuth` 增加 `GET /api/nodes/<uuid>/public-key` 期望 401。
- 新增集成测试 `TestNodePublicKeyEndpoint`（可用 `integrationPool`）：创建站点/节点并写 `enc_public_key`；平台管理员 200 返回 PEM；仅持 host 范围 `inventory:manage` 的用户 403；不存在的节点 404。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/httpapi -run TestCredentialRoutesRequireAuth` 与带 `TEST_DATABASE_URL` 的 `go test ./internal/httpapi -run TestNodePublicKeyEndpoint`
Expected: FAIL（路由 404）

- [ ] **Step 3: 实现**

在 `inventory.go` `Register` 加 `mux.Handle("GET /api/nodes/{id}/public-key", require(h.getNodeEncryptionKey))`（避免与现有 `getNodePublicKey` 重名）；handler：`requireManager(..., rbac.ActionInventoryManage)`，`pathUUID`，`h.store.NodePublicKey(ctx,id)`；`ErrNotFound` 走 `writeInventoryErr`，`pem==""` 返回 404，否则 `writeJSON` `map[string]string{"pem": pem}`。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/httpapi -run TestCredentialRoutesRequireAuth` 与带 `TEST_DATABASE_URL` 的 `go test ./internal/httpapi -run TestNodePublicKeyEndpoint`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/inventory.go internal/httpapi/credentials_test.go
git commit -m "feat: expose node public key endpoint"
```

---

### Task 8: 扫描接口 `POST /api/hosts/scan`

**Files:**
- Create: `internal/httpapi/hostops.go`
- Create: `internal/httpapi/hostops_test.go`

**Interfaces:**
- Produces:
  - 接口：
    ```go
    type HostOpsPeer interface {
        Request(ctx context.Context, env tunnel.Envelope, timeout time.Duration) (tunnel.Envelope, error)
    }
    type HostOpsPeers interface {
        Peer(nodeID uuid.UUID) (HostOpsPeer, bool)
    }
    type HostOpsAuditor interface {
        Log(ctx context.Context, e audit.Entry) error
        LogTx(ctx context.Context, tx pgx.Tx, e audit.Entry) error
    }
    type HostOpsStore interface {
        ListNodes(ctx context.Context, siteID uuid.UUID) ([]inventory.Node, error)
        GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
        GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
        ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
        CreateHostWithAccount(ctx context.Context, h inventory.Host, a inventory.HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error)
    }
    type HostOps struct { store HostOpsStore; peers HostOpsPeers; auditor HostOpsAuditor }
    func NewHostOps(store HostOpsStore, peers HostOpsPeers, auditor HostOpsAuditor) *HostOps
    func HostOpsHubPeers(hub *tunnel.Hub) HostOpsPeers   // *tunnel.Peer 满足 HostOpsPeer
    func (h *HostOps) Register(mux *http.ServeMux, sessions *auth.Sessions)
    ```
  - 路由 `POST /api/hosts/scan`；请求 `{node_id, range, port, username, ciphertext_b64}`；响应 `{"results":[HostScanItem...]}`；错误码：400 参数/范围/密文非法，403 非全局 `inventory:manage`，404 节点不存在，503 节点离线，500 审计失败，504 节点等待超时，502 节点返回错误。
  - `host.scan` 审计（TargetType `node`，TargetID 节点 ID，detail `{node_id, range, port, targets}`，不含用户名/密码/密文）；先审计后发帧，审计失败不发帧。

- [ ] **Step 1: 写失败测试**

在 `hostops_test.go` 写内存桩（`stubHostOpsStore` 保存 nodes/hosts/accounts/grants/hosts 创建记录；`stubHostOpsPeer` 记录收到的 `tunnel.Envelope` 并返回预置响应或错误；`fakeHostOpsAuditor` 记录 entries 并可设置失败），测试（直接调用 handler 并用 `withUser` 注入用户，参照 `cmdb_test.go` 的 `doCMDB` 模式）：
- `TestHostScanRequiresGlobalInventoryManage`：用户仅持 host 范围 `inventory:manage` → 403 且 peer 未收到帧；平台管理员/全局授权放行。
- `TestHostScanValidatesInput`：非法 JSON、空 range、非法 range（`"bad"`）、端口 0、空用户名、非法 base64/空密文 → 400 且 peer 未收到帧、无审计；节点不存在 → 404；节点不在线 → 503。
- `TestHostScanSuccess`：管理员 + `range:"192.168.1.1-2"`；断言收到帧 `Type=tunnel.TypeHostScan`、payload 解析后 `Targets=["192.168.1.1","192.168.1.2"]`、`Port`、`Username`、`CiphertextB64` 原样、`TimeoutMS=tunnel.HostScanDefaultTimeoutMS`；响应 200 透传 `results`；审计记录 action `host.scan`、detail 含 `targets=2`、全文不含 `ciphertext_b64` 与密文值。
- `TestHostScanAuditFailClosed`：审计失败 → 500 且 peer 未收到帧。
- `TestHostScanErrors`：peer 返回 `context.DeadlineExceeded` → 504；peer 返回其他错误 → 502；节点响应顶层 `Error` → 502。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/httpapi -run TestHostScan`
Expected: FAIL（`HostOps`/路由未定义）

- [ ] **Step 3: 实现**

新建 `hostops.go`：接口与适配器、`Register`（本任务只注册 scan 路由）、`requireGlobal(w,r,action) (auth.User,bool)`（`UserFrom` → 平台管理员短路 → `ListGrantsForUser` → `rbac.Decide(grants, rbac.Request{UserID, Action})`，无资源上下文所以只认全局授权）；`scanHosts`：`decodeJSON`、校验、`ExpandIPv4Range`、`ListNodes` 查找节点（找不到 404）、`peers.Peer`（不在线 503）、写 `host.scan` 审计（失败 500）、发帧 `peer.Request(ctx, env, 120*time.Second)`（`errors.Is(err, context.DeadlineExceeded)`/ctx 超时 → 504，其余 → 502）、解析结果（顶层 Error → 502）、`results` 为 nil 时返回空数组、返回 200。请求体使用 `http.MaxBytesReader` 限制 64 KiB。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/httpapi -run TestHostScan`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/hostops.go internal/httpapi/hostops_test.go
git commit -m "feat: add host scan HTTP endpoint"
```

---

### Task 9: 批量创建接口 `POST /api/hosts/batch`

**Files:**
- Modify: `internal/httpapi/hostops.go`
- Test: `internal/httpapi/hostops_test.go`

**Interfaces:**
- Produces:
  - 路由 `POST /api/hosts/batch`；请求 `{node_id, port, username, auth_type, ciphertext_b64, hosts:[{address, ssh_host_key}]}`；响应 `{"created":[Host...],"errors":[{"address":"...","error":"..."}]}`。
  - 校验：全局 `inventory:manage`（403）；节点不存在（404）；`hosts` 1..`tunnel.HostScanMaxTargets`、地址合法且请求内不重复、端口 1–65535、用户名非空、`auth_type=="password"`、密文合法非空、每个指纹非空且通过 `inventory.ValidateHostKeyFingerprint`，否则 400 且不创建任何主机。
  - 每台主机：`name=address`、`os="linux"`、`ssh_host_key` 取请求值；账户 `alias=username`、`auth_type="password"`、密文字节原样；通过 `store.CreateHostWithAccount` 在同一事务写两条审计 `host.create` 与 `host_account.create`（detail 不含密文）；`ErrConflict` 记为该地址错误"主机已存在"，其他失败记"创建失败"，不影响其他地址。

- [ ] **Step 1: 写失败测试**

在 `hostops_test.go` 增加：
- `TestBatchCreateHostsRequiresGlobalManage`：host 范围 `inventory:manage` → 403 且 store 未创建。
- `TestBatchCreateHostsValidation`：节点不存在 404；空 hosts、重复地址、非法地址、非法指纹（`"bad"` 或空）、`auth_type!="password"`、非法 base64 → 400 且不创建。
- `TestBatchCreateHostsSuccess`：2 个地址；桩 store 的 `CreateHostWithAccount` 记录 host/account 并调用 `auditFn(ctx, nil)`；断言 200、`created` 长度 2、host 字段与预期一致、账户别名=用户名且密文字节一致、模拟 auditor 收到 2 条 `host.create` + 2 条 `host_account.create` 且 detail 无密文、响应体不含密文明文；再断言 `auditFn` 返回审计失败时桩 store 不保存该主机并返回错误，响应中该地址进入 `errors`。
- `TestBatchCreateHostsPartialFailure`：桩 store 对某个地址返回 `inventory.ErrConflict` → 该地址错误为"主机已存在"，其余地址仍创建成功。
- 集成测试 `TestBatchCreateHostsIntegration`（`integrationPool`，未设 `TEST_DATABASE_URL` 时 skip）：创建站点/节点，先 `CreateHost` 占用一个地址；平台管理员发批量请求 2 个地址（一个重复、一个新地址）→ 200 `created=1`、`errors=1`；查库确认新主机 `ssh_host_key` 与账户密文落库，审计有 `host.create` 与 `host_account.create`；清理资源。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/httpapi -run TestBatchCreateHosts` 与带 `TEST_DATABASE_URL` 的 `go test ./internal/httpapi -run TestBatchCreateHostsIntegration`
Expected: FAIL（路由 404）

- [ ] **Step 3: 实现**

在 `hostops.go` `Register` 注册 batch 路由；`batchCreateHosts`：`requireGlobal`、限制请求体 128 KiB、`decodeJSON`、对节点/数量/端口/用户名/auth_type/密文/地址/指纹做预校验（先全部校验再创建）；预生成 `host.ID`；构造 `account`；校验 `inventory.ValidateHost(host)` 与 `inventory.ValidateHostAccount(account)`；`auditFn` 内调用 `h.auditor.LogTx` 写两条审计；调用 `store.CreateHostWithAccount`；聚合 `created` 与 `errors`（确保非 nil 切片），返回 200；错误信息映射 `errors.Is(err, inventory.ErrConflict)` → "主机已存在"，其余 → "创建失败"。

- [ ] **Step 4: 运行确认通过**

Run: 带/不带 `TEST_DATABASE_URL` 的 `go test ./internal/httpapi -run TestBatchCreateHosts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/hostops.go internal/httpapi/hostops_test.go
git commit -m "feat: add batch host creation endpoint"
```

---

### Task 10: 主机信息采集接口 `POST /api/hosts/{id}/collect-info`

**Files:**
- Modify: `internal/httpapi/hostops.go`
- Modify: `internal/server/server.go`（注册 HostOps 路由）
- Test: `internal/httpapi/hostops_test.go`

**Interfaces:**
- Produces:
  - 路由 `POST /api/hosts/{id}/collect-info?account=<alias>`；响应 `{"hostname","os","cpu_cores","mem_mb","disk_gb"}`；错误：403 无主机范围 `cmdb:manage`，404 主机/账户不存在，400 缺 account，409 主机已归档或未固定 `ssh_host_key`，503 节点离线，500 审计失败，504 等待超时，502 节点返回失败。
  - 审计 `cmdb.collect`（TargetType `host`，TargetID 主机 ID，detail `{host_id, account_alias}`，不含密文/输出）；先审计后发帧。
  - 发帧 `host_collect`：payload `Address=host.Address`、`Port=host.Port`、`Username=account.Username`、`CiphertextB64=base64(account.CredentialCiphertext)`、`HostKeyFP=host.SSHHostKey`、`TimeoutMS=tunnel.HostCollectTimeoutMS`；中心等待 20 秒。
  - 在 `server.go` hub 创建后注册：`httpapi.NewHostOps(invStore, httpapi.HostOpsHubPeers(hub), auditor).Register(mux, sessions)`。

- [ ] **Step 1: 写失败测试**

在 `hostops_test.go` 增加（沿用桩与 `doHostOps` helper，支持 PathValue `id`）：
- `TestCollectHostInfoPermission`：用户持 hostA 的 `cmdb:manage` 范围授权 → 允许；无授权 → 403 且不发帧、无审计。
- `TestCollectHostInfoValidation`：主机不存在 404；缺 `account` 400；未知账户（`GetHostAccount` 返回 `ErrNotFound`）404；已归档主机 409；`ssh_host_key==""` → 409 且不发帧、无审计；节点离线 503。
- `TestCollectHostInfoSuccess`：桩 peer 解析并校验收到 `host_collect` 帧载荷（密文 base64 等于存储密文、`HostKeyFP` 等于主机指纹、`TimeoutMS=tunnel.HostCollectTimeoutMS`），返回 `HostCollectResult{Status:"ok", Hostname:"web-01", OS:"Ubuntu", CPUCores:&eight, MemMB:&mem, DiskGB:&disk}`；响应 200 五字段正确；审计 `cmdb.collect` 存在且不含密文/输出。
- `TestCollectHostInfoNodeFailure`：peer 返回 `Status:"failed"` → 502；peer 超时 → 504；审计失败 → 500 且不发帧。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/httpapi -run TestCollectHostInfo`
Expected: FAIL（路由 404）

- [ ] **Step 3: 实现**

`hostops.go` 增加 collect 路由与 `collectHostInfo` handler：`pathUUID`、`GetHost`、`requireHostCMDBManage`（平台管理员或 `rbac.Decide` 带 `HostID/DomainID/Tags` 判 `cmdb:manage`）、归档 409、`account` 必填、`GetHostAccount`、空指纹 409、peer 离线 503、写 `cmdb.collect` 审计（失败 500）、构造并发送帧（20 秒上限）、解析结果，`Status!="ok"` → 502（返回 `Error` 若为安全通用文案）、否则 200 返回五字段 JSON。`server.go` 在 `hub` 创建并完成 `invStore` 初始化后注册 HostOps。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/httpapi ./internal/server`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/hostops.go internal/httpapi/hostops_test.go internal/server/server.go
git commit -m "feat: add host info collect endpoint and wire host ops routes"
```

---

### Task 11: 顶部导航 CMDB 主菜单与主机管理二级菜单

**Files:**
- Modify: `web/src/layouts/AppLayout.vue`
- Test: `web/src/layouts/AppLayout.test.ts`

**Interfaces:**
- Produces: 顶部导航一级菜单 `CMDB`（`<details class="nav-cmdb">`），展开后二级菜单“主机管理”指向现有 `/hosts`；路由路径不变。

- [ ] **Step 1: 写失败测试**

更新 `web/src/layouts/AppLayout.test.ts`：
- `vi.mock("vue-router")` 增加 `useRoute: () => ({ path: "/hosts" })`；
- 新增 `it("renders CMDB menu with host management submenu")`：断言 `.nav-cmdb summary` 文本为 `CMDB`，`.nav-cmdb a[href="/hosts"]` 文本为 `主机管理`；
- 保留管理员链接显隐两条测试。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/layouts/AppLayout.test.ts`
Expected: FAIL（找不到 `.nav-cmdb`）

- [ ] **Step 3: 实现**

`AppLayout.vue`：`import { useRoute } from "vue-router"`，`const route = useRoute()`；把 `<router-link to="/hosts">主机</router-link>` 替换为：
```html
<details class="nav-cmdb">
  <summary :class="{ active: route.path.startsWith('/hosts') }">CMDB</summary>
  <div class="submenu">
    <router-link to="/hosts">主机管理</router-link>
  </div>
</details>
```
补充样式使 summary 与现有 nav 链接一致、submenu 绝对定位浮层显示、`a` 样式沿用 `.nav a`（包括 `.router-link-active`）。其余导航项不变。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/layouts/AppLayout.test.ts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/layouts/AppLayout.vue web/src/layouts/AppLayout.test.ts
git commit -m "feat: group host management under CMDB menu"
```

---

### Task 12: 前端主机 API 封装（扫描、批量创建、采集）

**Files:**
- Modify: `web/src/api/hosts.ts`
- Test: `web/src/api/hosts.test.ts`

**Interfaces:**
- Produces（`web/src/api/hosts.ts`）：
  - 类型：`ScanHostItem { address: string; ok: boolean; ssh_host_key?: string; error?: string }`、`ScanHostsResponse { results: ScanHostItem[] }`、`BatchCreateHostsInput { node_id: string; port: number; username: string; auth_type: string; ciphertext_b64: string; hosts: { address: string; ssh_host_key: string }[] }`、`BatchCreateHostsResponse { created: Host[]; errors: { address: string; error: string }[] }`、`CollectHostInfo { hostname?: string; os?: string; cpu_cores?: number | null; mem_mb?: number | null; disk_gb?: number | null }`。
  - 函数：`getNodePublicKeyForNode(nodeId: string): Promise<string>`（GET `/api/nodes/${nodeId}/public-key` 返回 `pem`）；`encryptForNode(nodeId: string, password: string): Promise<string>`（取公钥后 `encryptCredential`）；`scanHosts(input): Promise<ScanHostsResponse>`（POST `/api/hosts/scan`）；`batchCreateHosts(input): Promise<BatchCreateHostsResponse>`（POST `/api/hosts/batch`）；`collectHostInfo(hostId: string, account: string): Promise<CollectHostInfo>`（POST `/api/hosts/${hostId}/collect-info?account=${encodeURIComponent(account)}`，无 body）。

- [ ] **Step 1: 写失败测试**

在 `web/src/api/hosts.test.ts`（已有 `encryptCredential` mock）增加：
- `encryptForNode` 先 GET `/api/nodes/n-1/public-key`，再用返回 PEM 调 `encryptCredential(pem, "s3cret")`，返回密文；
- `scanHosts` POST `/api/hosts/scan` 且请求体只含 `node_id/range/port/username/ciphertext_b64`；
- `batchCreateHosts` POST `/api/hosts/batch` 且原样发送 hosts 与密文；
- `collectHostInfo("h-1", "root ops")` POST 到 `/api/hosts/h-1/collect-info?account=root%20ops` 且无 body。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/api/hosts.test.ts`
Expected: FAIL（导出未定义）

- [ ] **Step 3: 实现**

在 `web/src/api/hosts.ts` 添加 Interfaces 中的类型与函数，复用现有 `api` 与 `encryptCredential`；补充中文文件/函数注释。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/api/hosts.test.ts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/api/hosts.ts web/src/api/hosts.test.ts
git commit -m "feat: add host scan, batch create and collect API helpers"
```

---

### Task 13: 主机列表页 IP 范围扫描与批量创建

**Files:**
- Modify: `web/src/pages/HostsPage.vue`
- Test: `web/src/pages/HostsPage.test.ts`

**Interfaces:**
- Consumes: Task 12 的 `encryptForNode`、`scanHosts`、`batchCreateHosts` 与类型。
- Produces: 主机列表工具栏 `button.scan-hosts`（仅 `canManage` 显示）打开扫描对话框；对话框含 `.scan-node`（ElSelect 节点）、`.scan-range`、`.scan-port`（默认 22）、`.scan-username`、`.scan-password`、`.submit-scan`、`.scan-error`、结果表格 `.scan-results`（选择列、地址、指纹，仅展示 `ok:true` 项）、失败计数文案（`N 个地址扫描失败`）、`.create-scanned`（无选中禁用）。创建成功后关闭对话框、清空密码与密文状态并刷新列表；有失败条目时保留对话框并在 `.scan-error` 展示地址与原因。

- [ ] **Step 1: 写失败测试**

更新 `web/src/pages/HostsPage.test.ts`：顶部 `vi.mock("../crypto/credential", () => ({ encryptCredential: vi.fn(async () => "Q0lQSEVSVEVYVA==") }))`；`mockGet` 增加 `/api/nodes/node-1/public-key` 返回 `{ pem: "PEM" }`。
- 扩展现有 `hides management buttons without inventory:manage`：断言 `button.scan-hosts` 不存在。
- 新增 `scans IP range and creates selected hosts`：点 `.scan-hosts`；`.scan-node` 的 ElSelect emit `update:modelValue: "node-1"`；填 range `"192.168.1.1-100"`、port `"22"`、username `"root"`、password `"pw-secret"`；`api.post` 第一次返回 `{results:[{address:"192.168.1.1",ok:true,ssh_host_key:"SHA256:AAA"},{address:"192.168.1.2",ok:false,error:"认证失败"}]}`；点 `.submit-scan`，flush；断言 `api.get` 调过 `/api/nodes/node-1/public-key`；`api.post` 第一次调用为 `/api/hosts/scan`，body 含 `ciphertext_b64:"Q0lQSEVSVEVYVA=="`、`range/port/username/node_id` 且 JSON 不含 `"pw-secret"`；页面文案含 `1 个地址扫描失败`、不展示失败地址行；对 `.scan-results` 内 ElTable emit `selection-change` 传 `[成功项]`；`api.post` 第二次 mock 返回 `{created:[host],errors:[]}`；点 `.create-scanned`，flush；断言第二次调用 `/api/hosts/batch` body 为 `{node_id:"node-1",port:22,username:"root",auth_type:"password",ciphertext_b64:"Q0lQSEVSVEVYVA==",hosts:[{address:"192.168.1.1",ssh_host_key:"SHA256:AAA"}]}`；断言对话框关闭且重新请求列表。
- 新增 `shows permission error when scan forbidden`：`api.post` reject `new ApiError(403)`；断言 `.scan-error` 文本含 `无权限扫描主机`。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/pages/HostsPage.test.ts`
Expected: FAIL（按钮不存在）

- [ ] **Step 3: 实现**

在 `HostsPage.vue`：
- 状态：`scanVisible`、`scanning`、`creatingScan`、`scanError`、`scanResults`、`selectedScanHosts`、`scanCiphertext`、`scanForm`（`node_id/range/port/username/password`）；计算属性 `scanOkHosts`（`results.filter(r => r.ok)`）、`scanFailedCount`。
- `openScanDialog` 重置表单与状态（默认端口 `"22"`）；`onScanSelectionChange(rows)` 更新 `selectedScanHosts`。
- `submitScan` 校验后 `ciphertext = await encryptForNode(...)`，立即清空 `scanForm.password`，保存 `scanCiphertext`，调 `scanHosts`；错误按 403/400/503/其他设置中文 `scanError`。
- `createScanned` 校验选中项后调 `batchCreateHosts`（`hosts` 映射 `address` 与 `ssh_host_key ?? ""`）；`res.errors.length` 非 0 时把错误拼成 `"地址: 原因"` 写入 `scanError`、从结果移除已创建地址并 `load()`；全部成功则 ElMessage.success、`scanVisible = false` 调 `load()`。
- 对话框 `@closed="resetScanState"` 清空密码、密文、结果与错误。模板按 Interfaces 的 class 增加按钮、对话框、表格与勾选。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/pages/HostsPage.test.ts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/HostsPage.vue web/src/pages/HostsPage.test.ts
git commit -m "feat: add IP range scan and batch create to host list"
```

---

### Task 14: 主机详情资产编辑“获取主机信息”

**Files:**
- Modify: `web/src/pages/HostDetailPage.vue`
- Test: `web/src/pages/HostDetailPage.test.ts`

**Interfaces:**
- Consumes: Task 12 的 `collectHostInfo` 与 `CollectHostInfo`。
- Produces: 资产编辑态按钮 `button.collect-info`（`accounts.length === 0` 禁用）；多账户时弹账户选择对话框（`.collect-account` ElSelect + `.confirm-collect`）；成功后仅回填非空的 `fixedForm.cpu_cores/mem_mb/disk_gb`，设置 `.collect-hint` 展示 `已获取：主机名 X，OS Y` 及缺失字段提示；不自动调用保存接口。

- [ ] **Step 1: 写失败测试**

更新 `web/src/pages/HostDetailPage.test.ts`：`mockApi` 增加第 4 参数 `accounts: unknown[] = []`（`/api/hosts/h-1/accounts` 返回它）；新增：
- `collects host info and fills asset form without auto-save`：账户 `[{host_id:"h-1",alias:"root",username:"root",auth_type:"password",updated_at:""}]`；`api.post` mockResolvedValue `{hostname:"web-01",os:"Ubuntu 24.04",cpu_cores:8,mem_mb:16384,disk_gb:200}`；点 `.asset-edit`，点 `.collect-info`，flush；断言 `api.post` 以 `/api/hosts/h-1/collect-info?account=root` 调用；`.field-cpu_cores input`、`.field-mem_mb input`、`.field-disk_gb input` 值为 `8/16384/200`；`.collect-hint` 含 `web-01` 与 `Ubuntu 24.04`；`api.put` 未被调用；点 `.save-assets` 后断言 `api.put` 载荷为 `{cpu_cores:8,mem_mb:16384,disk_gb:200}`。
- `disables collect button when host has no accounts`：默认空账户，编辑态下 `.collect-info` 有 `disabled` 属性。
- `prompts account selection for multiple accounts`：两账户；点 `.collect-info` 出现 `.confirm-collect`；选第二个账户并确认，断言请求 `?account=<第二个别名>`。
- `handles missing fingerprint 409`：`api.post` reject `new ApiError(409)`；spy `ElMessage.error`，断言提示含“尚未固定 SSH 指纹”。

- [ ] **Step 2: 运行确认失败**

Run: `cd web; npm test -- src/pages/HostDetailPage.test.ts`
Expected: FAIL（`.collect-info` 不存在）

- [ ] **Step 3: 实现**

`HostDetailPage.vue` 增加 `collecting`、`collectAccountVisible`、`collectAccount`、`collectHint` 状态与 `openCollect`、`confirmCollect`、`doCollect(alias)`；在资产编辑态 header actions 加 `.collect-info` 按钮与账户选择对话框；编辑表单显示 `.collect-hint`；错误按 403/404/409/503 映射中文提示；仅当响应数值 `!= null` 时写入 `fixedForm`。

- [ ] **Step 4: 运行确认通过**

Run: `cd web; npm test -- src/pages/HostDetailPage.test.ts`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add web/src/pages/HostDetailPage.vue web/src/pages/HostDetailPage.test.ts
git commit -m "feat: collect host info to fill asset form"
```

---

### Task 15: 更新运维文档

**Files:**
- Modify: `docs/operations-zh.md`

- [ ] **Step 1: 补充文档**

在 `### CMDB 资产与检索` 下追加：
- 菜单：顶部导航“CMDB → 主机管理”（`/hosts`）。
- 节点公钥、扫描、批量创建接口、权限（平台管理员或全局 `inventory:manage`）、IP 范围格式与上限（1–1024 个 IPv4，支持单 IP / `a.b.c.d-e` / `a.b.c.d-x.y.z.w` / CIDR）、超时（3 秒/目标、并发 32、节点整体 90 秒、中心 120 秒）、审计 `host.scan`；批量创建写主机 + 账户（别名=用户名）+ 指纹，审计 `host.create`、`host_account.create`，重复地址逐台报错。
- 采集接口 `POST /api/hosts/{id}/collect-info?account=`（按主机范围 `cmdb:manage`，审计 `cmdb.collect`），要求已固定指纹（未固定 409），字段口径（CPU 核数、内存 MiB、磁盘根分区 GiB 四舍五入），仅回填资产编辑表单人工保存。
- 说明密码仅浏览器用节点公钥加密后提交，中心不存明文。

- [ ] **Step 2: 检查与提交**

Run: `git diff -- docs/operations-zh.md`
确认描述与实现一致且不含密码示例。

```bash
git add docs/operations-zh.md
git commit -m "docs: document CMDB host scan and collect operations"
```

---

## 收尾验收

- [ ] 运行 `go test ./...`（带 `TEST_DATABASE_URL` 再跑一遍覆盖集成测试）全部通过。
- [ ] 运行 `cd web; npm test; npm run build` 全部通过。
- [ ] 验收：导航“CMDB → 主机管理”可进入主机列表；扫描 `192.168.1.1-100` 后勾选创建出主机、账户与指纹；主机详情编辑资产点“获取主机信息”能回填 CPU/内存/磁盘并保存。
