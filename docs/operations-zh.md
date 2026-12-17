# CoreOps

CoreOps 是内部使用的云端运维平台（PaaS 形态），用于管理散落在各机房与云上的服务器。

- **中心节点**：控制面与汇聚面，不直连内网主机，也不持有主机 SSH 凭据明文。
- **控制节点**：部署在站点内，主动出向连接中心，执行终端、文件传输与批量操作。
- **M1 能力**：浏览器内开终端、传文件、看录像，配套登录认证、RBAC 授权与审计哈希链。
- **M2 能力**：批量命令/脚本/文件分发（分批、重试、备份回滚）、CMDB 资产与检索、控制节点升级；并补齐录像掉线重传、节点证书指纹校验、按范围 `audit:view`、主机归档与 SSH 主机密钥固定。
- **M3 能力**：多套 Zabbix 只读聚合、主机自动/手工映射、主机详情监控区块与全局告警列表。
- **M4a 能力**：危险命令规则与交互式终端二次确认（中心网关 best-effort 匹配）、审计查询/导出（JSONL/CSV）与哈希链校验。

更完整的设计见 `docs/superpowers/specs/2026-12-11-coreops-design.md`，M2 细化见 `docs/superpowers/specs/2026-12-14-coreops-m2-design.md`，M3 细化见 `docs/superpowers/specs/2026-12-15-coreops-m3-design.md`，M4a 细化见 `docs/superpowers/specs/2026-12-15-coreops-m4a-design.md`。

## 前置条件

- Go 1.27.5+（以 `go.mod` 为准）
- Node.js 20+ 与 npm
- PostgreSQL 16
- Docker Desktop（仅 `docker compose` 冒烟需要）

## 快速冒烟

一条命令完成构建、启动依赖、端到端验证：

```powershell
powershell -File scripts/smoke.ps1
```

脚本会：

1. 构建 `coreops-server`、`coreops-node` 与前端；
2. 用 `scripts/gencert` 生成自签名 CA 与服务端证书到 `data/tls`；
3. `docker compose up -d postgres sshd` 启动 PostgreSQL 与测试 SSH 服务（`e2e` / `e2e-pass`，端口 2222）；
4. 以初始管理员 `admin` / `admin-pass` 启动中心；
5. 运行 `go test ./test/e2e -count=1 -v`，覆盖登录 → 建节点 → 节点上线 → 建主机/账户 → 终端执行 `echo coreops-e2e` → 录像回放；
6. 停止中心并 `docker compose down`，成功时打印 `SMOKE OK`。

> `docker compose` 中的 `center` 服务仅用于手动体验；冒烟脚本在宿主机直接运行中心，便于测试自行拉起控制节点。

## 本地手动运行

### 1. 启动数据库

```powershell
docker run -d --name coreops-pg -p 5432:5432 `
  -e POSTGRES_USER=coreops -e POSTGRES_PASSWORD=coreops -e POSTGRES_DB=coreops postgres:16
```

### 2. 生成证书

```powershell
go run ./scripts/gencert -dir data/tls
```

输出 `data/tls/ca.crt`、`server.crt`、`server.key`。服务端证书是运维方提供的，节点通过 `COREOPS_NODE_CA_FILE` 信任它。

### 3. 启动中心

```powershell
$env:COREOPS_LISTEN = ':8443'
$env:COREOPS_DATABASE_URL = 'postgres://coreops:coreops@localhost:5432/coreops?sslmode=disable'
$env:COREOPS_DATA_DIR = 'data/center'
$env:COREOPS_TLS_CERT = 'data/tls/server.crt'
$env:COREOPS_TLS_KEY = 'data/tls/server.key'
$env:COREOPS_WEB_DIR = 'web/dist'
$env:COREOPS_BOOTSTRAP_ADMIN_USER = 'admin'
$env:COREOPS_BOOTSTRAP_ADMIN_PASSWORD = 'admin-pass'
go run ./cmd/coreops-server
```

打开 `https://localhost:8443`，用初始管理员登录。`users` 表为空时才会创建该管理员，已有用户不会被覆盖。

### 4. 创建第一个节点

1. 登录后创建站点（或调用 `POST /api/sites`）。
2. 调用 `POST /api/nodes`，请求体 `{"site_id":"<站点ID>","name":"node-1"}`，响应只返回一次 `registration_token`。
3. 在站点机器上启动控制节点：

```powershell
$env:COREOPS_NODE_SERVER_URL = 'https://center.example.com:8443'
$env:COREOPS_NODE_TOKEN = '<registration_token>'
$env:COREOPS_NODE_CA_FILE = 'ca.crt'
$env:COREOPS_DATA_DIR = 'data/node'
$env:COREOPS_NODE_NAME = 'node-1'
go run ./cmd/coreops-node
```

节点会生成身份密钥、用一次性令牌换发客户端证书，随后以双向 mTLS 出向连接中心。首次注册后 `COREOPS_NODE_TOKEN` 可不再设置。

### 5. 创建第一台主机

1. `POST /api/hosts`，请求体包含 `node_id`、`name`、`address`、`port`，例如：

```json
{"node_id":"<节点ID>","name":"web-01","address":"10.0.0.10","port":22,"os":"linux"}
```

2. `GET /api/hosts/{id}/node-public-key` 取节点凭据加密公钥。
3. 在浏览器或客户端用该公钥以 **RSA-OAEP-SHA256** 加密主机密码，把 base64 密文写入账户：

```json
PUT /api/hosts/{id}/accounts/web
{"alias":"web","username":"root","auth_type":"password","ciphertext_b64":"<base64 密文>"}
```

4. 打开终端：`wss://<center>/api/hosts/{id}/terminal?account=web&cols=80&rows=24`，发送 `{"type":"terminal_data","payload":{"data":"<base64 输入>"}}`。
5. 会话结束后录像由节点上传，`GET /api/sessions` 查看，`GET /api/sessions/{id}/recording` 下载 asciicast v2。

## M2 使用说明

### 批量任务（命令 / 脚本 / 文件分发）

在页面「任务」中创建，或调用接口：

- 创建：`POST /api/tasks`，请求体顶层字段为 `kind`、`target`、`strategy` 以及按类型使用的 `command`/`script_b64`/`files`/`backup`、可选的 `account_alias`。`target` 四选一：`{"host_ids":[...]}` / `{"domain_id":"..."}` / `{"tag":"k=v"}` / `{"node_id":"..."}`；`strategy` 必填 `on_failure`（`continue` / `stop`），`batch_size`（默认 10）、`concurrency`（默认 10，上限 50）、`timeout_seconds`（默认 300，范围 1–3600）。示例：

```json
{
  "kind": "command",
  "target": {"host_ids": ["<主机ID>"]},
  "command": "uptime",
  "account_alias": "root",
  "strategy": {"on_failure": "stop", "batch_size": 1, "concurrency": 1, "timeout_seconds": 300}
}
```

- `kind=command`：顶层 `command` 为要执行的命令，或顶层 `script_b64` 为 base64 脚本（与 `command` 二选一；页面「脚本」即此模式，节点用 `bash -s` 通过 stdin 执行）。
- `kind=deploy`：顶层 `files` 为 `[{path, data_b64, sha256}]`，`backup=true` 时覆盖前把远端原文件备份到节点 `<DataDir>/backups/<task_id>/<host_id>/`；写入后始终读回校验 sha256（未提供或为空时中心在创建任务时按 `data_b64` 计算并归一化为小写 64 位十六进制，格式非法返回 400）。同一任务内目标路径不得重复，否则返回 400「文件目标路径重复」。原本不存在的目标文件不记入备份清单，回滚不会删除它。
- 逐台授权：命令/脚本需要目标主机 `host:exec`，文件分发只需 `deploy:run`；无权主机落 `unauthorized` 行。`account_alias` 可指定账户，缺省取主机唯一账户，多账户必须显式指定。
- 查看：`GET /api/tasks?limit=&offset=`、`GET /api/tasks/{id}`、`GET /api/tasks/{id}/targets/{hostID}/output`（输出单流上限 1 MiB，超出截断）。创建者、平台管理员、对任一目标有 `audit:view` 的人可查看；列表在 SQL 中先按可见性过滤再分页。
- 重试：`POST /api/tasks/{id}/retry` 为失败的 `command`/`deploy` 任务生成子任务，只重跑 `failed`/`interrupted` 目标。
- 回滚：`POST /api/tasks/{id}/rollback` 仅用于 `kind=deploy` 且有备份清单的目标，生成新的 `rollback` 任务；节点校验备份路径不越界并校验 sha256 后写回。备份保留默认 7 天（`COREOPS_BACKUP_RETENTION_DAYS`），超期申请回滚返回 400。
- 任务与输出默认保留 180 天（`COREOPS_TASK_RETENTION_DAYS`），中心启动时与每日自动清理过期终态任务；父任务被清理时，未过期子任务的 `parent_task_id` 置空。

### CMDB 资产与检索

- 资产写入：`PUT /api/hosts/{id}/assets`（按主机范围判定 `cmdb:manage`）是固定资产字段与自定义字段的唯一入口，固定字段为 `idc`、`rack`、`purpose`、`owner`、`env`、`cpu_cores`、`mem_mb`、`disk_gb`、`asset_no`，自定义字段放 `custom` 下；变更写入 `asset_history` 并审计 `cmdb.update`。`GET /api/hosts/{id}/assets`（`cmdb:read`）返回资产与最近 50 条历史。基础信息仍走 `PUT /api/hosts/{id}`，请求中出现资产字段会返回 400。
- 自定义字段定义：`GET /api/cmdb/fields` 需要全局 `cmdb:read`；`POST /api/cmdb/fields`（`{key,label,kind}`，`kind` 为 `text`/`number`/`date`）与 `DELETE /api/cmdb/fields/{key}` 需要全局 `cmdb:manage`；删除只移除定义，历史数据保留但不展示。
- 检索：`GET /api/hosts?q=&idc=&owner=&env=&purpose=&os=&domain_id=&tag=&include_archived=&limit=&offset=`；`q` 模糊匹配 name/address/owner/purpose/asset_no，其余等值过滤，默认返回 100 条、上限 500。
- 主机归档：`DELETE /api/hosts/{id}` 写 `archived_at` 并保留会话历史（审计沿用 `host.delete`，detail 含 `archived:true`）；`?include_archived=1` 可查已归档主机，`POST /api/hosts/{id}/restore` 恢复。已归档主机不可开终端、执行任务、写账户或写资产（资产写入返回 409）。
- CSV 导入：在原有表头外可选 `idc,rack,purpose,owner,env,cpu_cores,mem_mb,disk_gb,asset_no,ssh_host_key` 列（支持中文别名，如机房、机柜、负责人、环境、资产编号、主机密钥指纹）；资产列导入写资产历史，`ssh_host_key` 须为 `SHA256:<43 位 base64>`（空值保留原指纹），导入不清除归档标记且指纹不写入资产历史。
- 自定义字段目前只存储与展示，不参与检索。
- 导航：顶部主菜单“CMDB → 主机管理”进入主机列表（路由仍为 `/hosts`，其余主机相关路由不变）。
- 节点公钥：`GET /api/nodes/{id}/public-key` 返回 `{"pem":"..."}`，要求平台管理员或全局 `inventory:manage`；节点不存在或未注册公钥返回 404。
- IP 范围扫描：`POST /api/hosts/scan`，请求体 `{node_id,range,port,username,ciphertext_b64}`；权限为平台管理员或全局 `inventory:manage`（范围授权返回 403）。范围仅支持 IPv4，格式支持单 IP、`a.b.c.d-e`（末段简写）、`a.b.c.d-x.y.z.w`（闭区间）与 CIDR（`/31`、`/32` 原样展开，其余排除网络与广播地址），展开后须为 1–1024 个地址，格式非法或超限返回 400。节点不存在 404、不在线 503；节点按单目标 3 秒、并发 32 执行 SSH 认证探测（仅密码认证、不执行远端命令），整体 90 秒截止，中心等待上限 120 秒（超时 504），节点整体错误映射为 502。响应 `{"results":[{"address","ok","ssh_host_key","error"}]}`，成功项带 `SHA256:...` 指纹，失败项只返回通用中文原因；不持久化扫描历史。写审计 `host.scan`（detail：`node_id`、`range`、`port`、`targets` 数量，不含用户名与凭据），审计失败中止。
- 批量创建：`POST /api/hosts/batch`，请求体 `{node_id,port,username,auth_type,ciphertext_b64,hosts:[{address,ssh_host_key}]}`；权限同扫描。`auth_type` 仅支持 `password`，`hosts` 须为 1–1024 项、地址仅 IPv4 且请求内不重复，`ssh_host_key` 须匹配 `SHA256:<43 位 base64>`，非法返回 400；节点不存在返回 404，不要求节点在线。主机名取地址、OS 取 `linux`、账户别名取用户名，凭据密文原样写入账户。逐台独立事务创建主机与账户，并同事务写 `host.create`、`host_account.create` 审计（detail 不含密文）；响应 `{"created":[...],"errors":[{"address","error"}]}`（200），单台失败不影响其他地址，同一 `(node_id,address,port)` 已存在时该地址报“主机已存在”。
- 主机信息采集：`POST /api/hosts/{id}/collect-info?account=<别名>`，按主机范围要求 `cmdb:manage`（或平台管理员）。已归档主机或主机尚未固定 `ssh_host_key` 返回 409，账户不存在 404，节点不在线 503，节点失败映射为 502，中心等待 20 秒超时 504（节点采集超时 15 秒，不做 TOFU）。先写审计 `cmdb.collect`（detail：`host_id`、`account_alias`，不含输出与凭据），审计失败中止。响应 `{hostname,os,cpu_cores,mem_mb,disk_gb}`：CPU 为核数、内存按 `MemTotal` 换算 MiB 四舍五入、磁盘按根分区 `df -Pk /` 总容量换算 GiB 四舍五入，缺失的数值字段（`cpu_cores`/`mem_mb`/`disk_gb`）为 `null`，主机名/OS 缺失时为空字符串 `""`；结果仅回填主机详情资产编辑表单，由人工保存走现有 `PUT /api/hosts/{id}/assets`，不自动写回主机名/OS。
- 批量采集并写入资产：`POST /api/hosts/batch-collect-info`，请求体 `{host_ids, account?}`（上限 64 KiB）；`host_ids` 须为 1–100 个合法且不重复的 UUID，`account` 为可选账户别名，非法返回 400，未登录返回 401。不设全局门禁，逐台按主机范围要求 `cmdb:manage`（平台管理员放行），最多 8 并发采集，响应始终 200 `{updated, failed, results}`，`results` 按请求顺序返回 `{host_id, status, error?, fields?}`。逐台校验失败时该台记 `failed` 并给出中文原因（主机不存在、无权限、主机已归档、主机尚未固定 SSH 指纹、账户不存在、读取账户失败、主机未配置账户、节点不在线、审计失败、采集超时、节点返回错误、未采集到可写入字段、写入资产失败等），不影响其他台；未指定 `account` 时单账户自动解析，多账户或未配置账户该台失败（多账户需指定账户别名），指定别名不存在记“账户不存在”。每台采集前 fail-closed 写 `cmdb.collect` 审计（detail：`host_id`、`account_alias`，不含凭据与采集输出），审计失败不发帧；采集成功仅写非空的 `cpu_cores`/`mem_mb`/`disk_gb` 资产字段并记录 `asset_history`，在资产事务内写 `cmdb.update` 审计（detail：`host_id`、`fields` 字段名列表，不含值），审计或落库失败整笔回滚该台。页面：主机列表增加勾选列（已归档主机不可勾选），工具栏「批量获取主机信息」对持有 `cmdb:manage` 的用户可见、未选中时禁用；对话框展示已选数量、可选账户别名输入与“采集成功后将直接写入所选主机的 CPU 核数/内存/磁盘资产字段”提示，确认后显示更新数量、刷新列表并列出失败主机及原因。
- 凭据安全：密码仅在浏览器内存中用节点公钥按 RSA-OAEP-SHA256 加密后以 `ciphertext_b64` 提交，由目标节点解密使用；中心不存明文，也不将密码明文写入日志或审计，审计 detail 与失败响应不回显密文或凭据。

### 控制节点升级

1. 构建带版本号的节点二进制：

```powershell
make node VERSION=1.2.0
# 或
go build -ldflags "-X github.com/coreops/coreops/internal/nodeagent.Version=1.2.0" -o bin/coreops-node ./cmd/coreops-node
```

未注入版本时为 `dev`；`./coreops-node --version` 输出 `coreops-node <version>`，注册上报使用同一值。

2. 平台管理员上传升级包：`POST /api/node-packages`（multipart：`version`、`arch` 可选、`file`，单包上限 200 MiB）；列表 `GET /api/node-packages`。升级包保存在 `COREOPS_NODE_PACKAGE_DIR`（默认 `<DataDir>/node-packages`）。
3. 创建升级任务：`POST /api/tasks`，`{"kind":"node_upgrade","package_id":"<ID>","node_ids":["<节点ID>"]}`（或页面「任务 → 升级节点」）。默认逐台灰度、失败即停；中心下发后轮询节点以新版本重新上线，单台超时 120 秒。
4. 节点侧前置条件：**仅支持 systemd 托管的二进制安装**，unit 需 `Restart=always`；节点进程用户必须对二进制所在目录可写，否则升级会先自检失败且不改动当前二进制。节点下载包后校验 sha256、运行 `--version` 自检，成功才替换并把旧文件保留为 `coreops-node.prev`，随后退出由 systemd 拉起。
5. 人工回滚：升级后运行期崩溃不会自动回退；上传上一版本的升级包，再对问题节点发起一次 `node_upgrade` 任务即可。每次逐节点写 `node.upgrade` 审计（含旧版本、新版本、状态）。

## M3 使用说明

### Zabbix 接入（只读聚合）

- **版本前提**：按 Zabbix **5.4+/6.0/7.0** 标准 JSON-RPC API + API Token（`Authorization: Bearer`）接入；只调用只读方法 `host.get`、`problem.get`、`trigger.get`、`item.get`。单次请求超时 10 秒且不跟随 HTTP 重定向；HTTPS 使用系统根证书校验（内网自签证书需将 CA 加入操作系统信任，M3 不支持跳过校验或每源自定义 CA）。
- **配置密钥**：中心需设置 `COREOPS_SECRET_KEY`（32 字节密钥：base64，可用 `openssl rand -base64 32` 生成；或 64 位 hex）。格式非法时启动失败；留空时服务仍可启动、监控查看可用，但创建/更新带 Token 的监控源返回 503，已有源拉取失败降级（不退回明文）。更换密钥会导致既有 Token 无法解密，需在「监控源」页面重新录入 Token。
- **监控源管理**（页面「监控源」，仅平台管理员）：填写名称、API 地址（JSON-RPC 完整地址，如 `http://zabbix/api_jsonrpc.php`）、Web 地址（可选，用于跳转原始页面）、Token、同步间隔（默认 60 秒，范围 15–3600 秒），可选择覆盖 4 项指标 item key。Token 加密落库且只写不回显，接口仅返回 `token_set`；新增/修改/删除与手工映射均写 fail-closed 审计。
- **默认指标 key**（留空即用默认，可按源逐项覆盖）：

| 指标 | 默认 item key |
|---|---|
| `cpu` | `system.cpu.load[percpu,avg1]` |
| `memory` | `vm.memory.size[pused]` |
| `disk` | `vfs.fs.size[/,pused]` |
| `uptime` | `system.uptime` |

- **主机映射**：每次成功同步自动重算——先按 Zabbix 主接口 IP 与 CoreOps 主机地址精确匹配；若 IP 命中多个候选主机则视为歧义、保持未映射且不再回退主机名匹配；IP 无命中时才按 Zabbix 技术名/可见名与主机名精确匹配（大小写不敏感），多个候选命中同样视为歧义、保持未映射。管理员可在「监控源」页面手工绑定、解绑（`host_id: null` 表示手工禁止自动映射）或恢复自动；手工映射在同步中不被覆盖。未映射主机的告警仅对拥有全局 `monitor:view` 且无任何 `monitor:view` deny 的用户可见。
- **页面与接口**：
  - `/monitor`（监控告警）：全局告警列表，页面支持状态/等级/来源（`source_id`）/业务域（`domain_id`）/主机（`host_id`）/关键字筛选与分页，并可由 URL 查询参数 `status`/`severity`/`source_id`/`domain_id`/`host_id`/`q` 初始化筛选；含降级源提示条与 Zabbix 原始链接（`<web_url>/tr_events.php?triggerid=<triggerid>&eventid=<eventid>`，未配置 `web_url` 时不生成链接）。对应接口 `GET /api/monitor/problems`；来源下拉使用 `GET /api/monitor/sources/options`（登录且具备 `monitor:view` 授权或平台管理员可读，仅返回 `id`/`name`）。
  - `/monitor/sources`（监控源）：平台管理员维护监控源与手工映射，对应 `GET/POST /api/monitor/sources`、`PUT/DELETE /api/monitor/sources/{id}`、`POST /api/monitor/sources/{id}/sync`、`GET /api/monitor/sources/{id}/hosts`、`PUT /api/monitor/sources/{id}/hosts/{zhostid}/mapping`（均要求 `users.is_platform_admin`）。
  - 主机详情页监控区块：展示各映射源状态、4 项最新指标与最近 50 条告警，对应 `GET /api/hosts/{id}/monitor`。
- **权限**：查看接口要求对目标主机 `monitor:view`（按主机范围判定，deny 优先；平台管理员放行）；管理接口仅平台管理员。
- **降级语义**：拉取失败时保留上次成功快照并将该源标记为“监控暂不可用”（degraded），下次成功自动恢复；其他监控源与平台其他功能不受影响。
- **保留与清理**：已恢复告警保留 `COREOPS_MONITOR_RETENTION_DAYS` 天（默认 7），启动与每日清理，维护操作不写审计。

## M4a 使用说明

### 危险命令规则与二次确认

- **规则管理**：仅平台管理员可访问「设置 → 危险命令规则」（路由 `/settings/danger-rules`）与 `GET/POST /api/danger-rules`、`PUT/DELETE /api/danger-rules/{id}`。字段为名称（非空、≤100 字符、唯一）、匹配正则（非空、≤500 字符、Go RE2 语法，天然拒绝回溯/后向引用）、动作 `block`（阻断）或 `confirm`（需确认）、启用开关、说明（≤500 字符）；最多 200 条启用规则。新增/修改/删除先写 fail-closed 审计（`danger_rule.create/update/delete`），审计失败则回滚。
- **默认空表**：不预置任何启用规则，未配置规则时终端行为与改造前一致；管理员需按环境自行配置。示例正则：`rm\s+-rf\s+/`（`block`）、`reboot`（`confirm`）、`shutdown`（`confirm`）、`mkfs`（`block`）。
- **匹配位置与生效**：匹配在**中心终端网关**按行缓冲完成（best-effort），仅处理交互式 Web 终端；规则变更对已打开会话的下一行立即生效，无需重开会话或重启中心。`block` 优先于 `confirm`，同动作多规则命中取创建最早的一条展示。
- **命中阻断**：不向节点转发回车，网关向 shell 发送 Ctrl-C（`\x03`）清掉当前行，页面提示已被阻断，写审计 `terminal.command_blocked`（detail 不含命令文本）。
- **二次确认**：命中 `confirm` 时网关扣住回车，浏览器弹出确认框（“执行/取消”）；确认期间普通键盘输入被丢弃（窗口调整仍生效）；30 秒未操作自动按拒绝处理。确认后先写 `terminal.command_confirmed` 审计，写库成功才放行命令，审计失败则按拒绝处理、命令不执行；取消或超时发送 Ctrl-C 清行并写 `terminal.command_rejected`（`reason: canceled|timeout|audit_failed`，其中确认放行审计失败按拒绝处理并记 `audit_failed`）。
- **规则不可用时**：规则加载/编译失败按失败关闭处理——回车被阻止、发送 Ctrl-C，页面显示“危险命令规则暂不可用，输入未执行”提示，会话保持可用不中断。

### 审计查询、导出与验链

- **页面与接口**：「审计日志」页（`/audit`）支持按时间范围（`from`/`to`，RFC3339 半开区间）、动作、用户名、主机筛选与分页；对应 `GET /api/audit/logs`、`GET /api/audit/export?format=jsonl|csv`、`POST /api/audit/verify`。
- **权限**：查询、导出、验链共用同一判定——平台管理员，或持有全局 `audit:view` allow 且不存在任何 `audit:view` deny 的用户；仅持有主机/业务域/标签范围 `audit:view` 的用户访问返回 403（仍可查看其范围内会话/录像）。规则管理接口非平台管理员返回 403。
- **导出**：流式输出 JSONL 或 CSV（CSV 含表头 `id,ts,actor_id,actor_username,action,target_type,target_id,detail,prev_hash,hash`），每条记录保留 `prev_hash`/`hash` 供复核；过滤后的导出不保证哈希链连续。导出前先写 `audit.export` 审计（含过滤参数与快照上界 `up_to_id`），审计失败返回 500 且不输出任何数据；导出结果不包含本次 `audit.export` 自身及导出开始后并发写入的记录。
- **验链**：`POST /api/audit/verify` 重算整条哈希链，返回 `{ok:true}` 或 `{ok:false, message}`（指出第一条损坏记录 id）；验链本身不写审计。

### 上线检查清单

- **单副本部署**：M4a 仅支持中心单副本运行；待确认状态保存在网关内存，中心重启或断线会终止会话。
- **PostgreSQL 备份与恢复**：定期备份并演练恢复；`audit_logs` 只追加、哈希链需整体保留。
- **`COREOPS_DATA_DIR` 备份**：包含中心 CA（`ca/`）与本地录像等；更换数据目录等于更换 CA，已注册节点会全部失联。
- **TLS 与反代/WAF**：生产必须成对配置 `COREOPS_TLS_CERT` / `COREOPS_TLS_KEY` 并前置反向代理/WAF 与限流；中心仅暴露 443。
- **Cookie 安全**：HTTPS 部署确认 `COREOPS_COOKIE_SECURE=true`（或 `auto` 且反代正确传递 TLS 信息），避免明文传输会话 Cookie。
- **`COREOPS_SECRET_KEY`**：生成并妥善保管 32 字节密钥（`openssl rand -base64 32` 或 64 位 hex）用于监控源 Token 加密；更换密钥会导致已有 Token 无法解密，需在「监控源」页重新录入 Token，并提前规划轮换流程。
- **中心 CA 保护**：中心 CA 私钥与证书位于中心 `COREOPS_DATA_DIR/ca`；限制该目录权限与访问，纳入中心数据目录备份并妥善保管（CA 一旦更换，全部已注册节点失联）。
- **节点身份与凭据密钥保护**：各控制节点的客户端证书、TLS 私钥与凭据解密私钥保存在该节点自身数据目录（`COREOPS_DATA_DIR` 下的 `node.crt`、`node.key`、`enc.key`）；限制节点数据目录权限并纳入节点侧备份与访问审计，丢失或泄露需重新注册节点。
- **注册令牌与主机凭据密文**：注册令牌仅在创建响应中明文返回一次，PostgreSQL 只保存其哈希（`node_registration_tokens`）；主机凭据密文保存在 PostgreSQL（`host_accounts`），中心不持有明文凭据；二者随 PostgreSQL 备份保护并限制数据库访问权限。
- **初始管理员与 LDAP 保底**：`COREOPS_BOOTSTRAP_ADMIN_USER/PASSWORD` 仅在 `users` 表为空时创建初始管理员，上线后及时修改密码；启用 LDAP 时保留本地管理员应急登录通道，避免 LDAP 故障导致无法管理。
- **按环境配置危险命令规则**：默认无启用规则；上线前由平台管理员按业务环境配置 `block`/`confirm` 规则并验证终端行为与审计记录。
- **审计与录像保留**：确认任务/备份/监控告警保留期配置及磁盘容量；导出重要审计记录归档留存，定期执行“验链”确认哈希链完整。

## 环境变量

### 中心（coreops-server）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `COREOPS_DATABASE_URL` | 必填 | PostgreSQL 连接串 |
| `COREOPS_LISTEN` | `:8080` | HTTP(S) 监听地址 |
| `COREOPS_DATA_DIR` | `./data` | 本地数据目录（CA、录像等） |
| `COREOPS_NODE_PACKAGE_DIR` | `<DataDir>/node-packages` | 节点升级包存储目录 |
| `COREOPS_TLS_CERT` / `COREOPS_TLS_KEY` | 空 | HTTPS 证书与私钥，必须成对配置；都为空时以明文 HTTP 运行（仅开发） |
| `COREOPS_COOKIE_SECURE` | `auto` | 会话 Cookie Secure 策略：`auto`（按请求 TLS 判断）/`true`/`false` |
| `COREOPS_SESSION_TTL` | `8h` | 登录会话有效期 |
| `COREOPS_WEB_DIR` | `./web/dist` | 前端构建产物目录 |
| `COREOPS_BOOTSTRAP_ADMIN_USER` / `COREOPS_BOOTSTRAP_ADMIN_PASSWORD` | 空 | `users` 表为空时创建的初始管理员 |
| `COREOPS_TASK_RETENTION_DAYS` | `180` | 任务与输出保留天数（正整数） |
| `COREOPS_BACKUP_RETENTION_DAYS` | `7` | 文件分发备份保留天数（正整数），中心据此拒绝过期回滚 |
| `COREOPS_SECRET_KEY` | 空 | 监控源 Token 加密密钥：32 字节的 base64（如 `openssl rand -base64 32`）或 64 位 hex；格式非法启动失败，为空时允许启动但监控源写接口 503、已有源降级；更换后需重录 Token |
| `COREOPS_MONITOR_RETENTION_DAYS` | `7` | 已恢复告警保留天数（正整数） |
| `COREOPS_LDAP_URL` | 空 | LDAP 地址，为空时不启用 LDAP 登录 |
| `COREOPS_LDAP_BASE_DN` / `COREOPS_LDAP_BIND_DN` / `COREOPS_LDAP_BIND_PASSWORD` | 空 | LDAP 搜索起点与绑定账号 |
| `COREOPS_LDAP_USER_FILTER` | `(uid=%s)` | LDAP 用户过滤条件 |

### 控制节点（coreops-node）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `COREOPS_NODE_SERVER_URL` | 必填 | 中心地址，如 `https://center.example.com:8443` |
| `COREOPS_NODE_TOKEN` | 空 | 一次性注册令牌；首次注册成功后可不设 |
| `COREOPS_NODE_CA_FILE` | 空 | 校验中心服务端证书的 CA 文件；为空按系统根证书 |
| `COREOPS_NODE_NAME` | 主机名 | 节点名称 |
| `COREOPS_DATA_DIR` | `./data` | 节点数据目录（证书、录像、备份等） |
| `COREOPS_BACKUP_RETENTION_DAYS` | `7` | 节点本地备份保留天数（正整数），启动与每日清理过期备份 |

## 容器方式运行控制节点

镜像内同时包含中心与控制节点两个二进制，默认入口是中心。控制节点用同一镜像改入口启动：

```powershell
docker compose build center
docker run --rm --entrypoint /usr/local/bin/coreops-node `
  -e COREOPS_NODE_SERVER_URL=https://center.example.com:8443 `
  -e COREOPS_NODE_TOKEN=<registration_token> `
  -e COREOPS_NODE_CA_FILE=/certs/ca.crt `
  -e COREOPS_DATA_DIR=/data `
  -v ${PWD}/data/tls:/certs:ro `
  -v coreops-node:/data `
  coreops-center
```

首次注册后卷里会保留节点证书与私钥，后续启动不再需要 `COREOPS_NODE_TOKEN`。

## TLS 信任说明

- 中心 HTTPS 证书由运维方提供（生产可用正式 CA 签发，本地可用 `scripts/gencert`）。
- 控制节点使用 `COREOPS_NODE_CA_FILE` 指向的 CA 文件校验中心证书；该文件必须在节点首次启动前预置，缺失时按系统根证书校验。
- 注册响应中的 `ca_pem` 只用于签发节点客户端证书，不能当作中心服务端信任锚。
- 中心校验节点客户端证书所用的 CA 自动生成并保存在 `COREOPS_DATA_DIR/ca`，更换数据目录等于更换该 CA，已注册节点会全部失联。

## 已知限制

- **节点升级只支持 systemd 二进制安装**：单元需 `Restart=always` 且节点用户对二进制目录可写；容器化节点不支持在线升级，需通过更新镜像完成。升级替换后运行期崩溃不会自动回退，需上传上一版本包再次发起升级任务人工回滚（自检失败场景才会自动保持原二进制）。
- **任务输出可能含敏感数据**：输出不做内容脱敏，仅创建者、平台管理员及对目标主机有 `audit:view` 的用户可见；输出单流超过 1 MiB 会截断。
- **SSH 主机密钥默认为 TOFU**：任务成功时固定节点观察到的主机指纹，首次连接前若已被劫持会固定攻击者指纹；管理员可通过 `PUT /api/hosts/{id}/host-key` 设置或清除指纹（重装主机后使用），或在 CSV 导入时预置 `ssh_host_key` 列，变更写 `host.host_key` 审计。
- **CMDB 自定义字段不参与检索**：字段只存储与展示，`GET /api/cmdb/fields` 及字段维护接口要求全局授权（范围授权会收到 403）；主机列表默认 100 条、上限 500，界面分页总数为近似值。
- **监控聚合不含静默/通知/回写/自动发现**：不做告警静默、邮件/IM 通知、回写 Zabbix（确认/关闭/维护窗口）、时序指标与趋势图（仅 4 项最新值快照）、自动发现主机或 tag/inventory 字段映射；不做多副本同步去重（仅单中心进程拉取）。
- **Zabbix 自签证书**：仅用系统根证书校验，不支持跳过校验或每源自定义 CA；需把内网 CA 加入系统信任。
- **Zabbix 跳转链接与 API 版本差异**：链接按标准 `<web_url>/tr_events.php?triggerid=...&eventid=...` 生成，不同 Zabbix 版本页面路径可能有差异，需按实际版本核对；`problem.get` 的 `recent`、`item.get` 的 `lastvalue` 亦按标准 API 实现。当前仅用内置假 Zabbix 服务自动化测试，尚未与真实 Zabbix 环境联调验收。
- **告警恢复时间**：源故障期间发生的告警恢复，会在恢复后的下一轮同步才对账为 `resolved`；若 API 未返回 `r_clock`，`resolved_at` 取该轮对账轮询时间而非真实恢复时间。已恢复告警默认保留 7 天（`COREOPS_MONITOR_RETENTION_DAYS`）。
- **监控源密钥轮换**：更换 `COREOPS_SECRET_KEY` 会使已有 Token 无法解密，需在「监控源」页面重新录入 Token；未实现多密钥轮换。
- **危险命令规则仅 best-effort**：按行匹配无法防变量拼接、别名、脚本、base64、heredoc、TUI 程序、非行编辑模式、tab 补全/方向键历史改写等绕过；命中提示与确认弹窗是用户提示与留痕机制，不是防恶意用户手段，有终端授权的用户仍可通过脚本或批量任务操作主机。
- **危险命令管控仅覆盖交互式终端**：不含批量任务/脚本/文件分发/节点升级；未做内置审批单流程（提交-审批-执行状态机），M4a 仅当前用户在浏览器二次确认，审批流、HA 多副本、节点灰度升级编排与 200 并发压测均未实现（留待 M4b）。
- **二次确认的边界**：确认期间键盘输入被丢弃；确认放行依赖审计写库成功（fail-closed）；在个别 TUI/非常规 readline 模式下取消发送的 Ctrl-C 可能表现异常。
- **审计导出与验链规模**：导出流式无行数上限，超大区间耗时较长；验链为同步全表重算，数据量大时接口耗时增加；审计日志无自动保留期清理（沿用现状）。
- 录像与节点备份落本地磁盘；录像在隧道断开后保留在节点本地并在重连注册后整段重传；长期对象存储不在当前范围内。
- 冒烟测试每次运行会创建新节点与主机，重复运行会在数据库中累积资源；端到端测试需要本地 PostgreSQL + sshd 或 Docker（或通过环境变量指向可用环境）。

## 常用命令

```powershell
go test ./...                 # 单元测试（数据库测试自动跳过）
go vet ./...
cd web; npm test; npm run build
make node VERSION=1.2.0       # 构建带版本号的控制节点
go run ./scripts/gencert -dir data/tls
powershell -File scripts/smoke.ps1
```
