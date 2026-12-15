# CoreOps M2 设计：批量执行与发布、CMDB 资产、节点升级

日期：2026-12-14
状态：待评审
上游：`docs/superpowers/specs/2026-12-11-coreops-design.md`（M2 条目：6.1 节点升级、6.3 批量执行与发布、6.4 CMDB、7.4 协议、7.5 流程）

本文件只写设计文档没展开、但实现必须定的部分。与上游冲突时以上游为准；本文档补充的取舍视为对上游的细化。

---

## 1. 意图与背景

M1 已交付：中心 + 控制节点、mTLS 隧道、浏览器终端与 SFTP、本地/LDAP 登录、RBAC、审计哈希链、录像。M2 要解决"效率"：

- 一次对多台主机执行命令/脚本、分发文件，并拿到逐台结果与可回滚的记录。
- 把服务器资产信息集中到一处并能组合检索。
- 中心能升级控制节点，复用任务通道。
- 顺带还清 M1 遗留的四个洞（录像重传、节点证书指纹、scoped `audit:view`、主机归档）与主机密钥固定（M1 已注明延到 M2）。

## 2. 目标 / 非目标 / 反目标

**目标**

1. 提交一次任务 → 按业务域/标签/主机列表展开目标 → 逐台授权 → 分批执行 → 完整报告（stdout/stderr/退出码/耗时）→ 失败重试。
2. 文件分发支持"下发前备份 + 回滚"，备份保留 7 天。
3. 主机资产字段可维护、可检索、变更有历史。
4. 一个站点的节点可以灰度升级，成功后版本回执。
5. M1 遗留：隧道断开后录像自动重传；节点只接受登记过的证书；`audit:view` 按范围生效；删除主机改为归档。

**非目标（M2 不做）**

- Zabbix 接入（M3）、危险命令管控 / 审批流 / HA / 压测（M4）。
- 配置管理、配置下发（CMDB 只存资产信息）。
- 定时任务、任务模板、任务编排 DAG、发布窗口/冻结期。
- 自动发现主机、资产自动采集。
- CMDB 自定义字段参与检索（只存、只展示；检索按固定字段）。
- 节点升级的运行期自愈/自动回退（见 §7.4，仅覆盖"新版本自检失败"）。

**反目标**

- 任务输出里出现明文凭据（凭据只以密文下发，输出由用户命令产生，平台不记录凭据）。
- 任何目标主机在未通过 `rbac.Decide` 的情况下收到指令。
- 引入 Redis/NATS/队列中间件（M4 才考虑）。

## 3. 约束（继承 M1）

- 中心不持有明文凭据；凭据由浏览器用节点公钥加密，节点解密。
- 所有发往节点的指令先做服务端权限判定；前端隐藏不算权限。
- 所有状态变更写审计；审计写失败即中止。
- 节点只出向，双向 mTLS；中心不向节点建入向连接（节点升级的下载由节点主动发起）。
- 规模：约 4000 台主机、30+ 节点、200–300 同时在线。

## 4. 现状（M1 可直接复用的部分）

- 隧道：`internal/tunnel`，`Peer.Request/Subscribe`，帧为 JSON 信封 `{type,id,session_id,seq,payload}`。
- 节点：`internal/nodeagent`，`HandleFrame` 钩子处理非终端/非 SFTP 帧；`internal/sshx.Dial` 建立密码认证 SSH；`internal/nodeagent/sftp.go` 已有 SFTP 写文件能力。
- 权限：`rbac.Decide`，动作里已预留 `host:exec`、`deploy:run`、`cmdb:read`、`cmdb:manage`。
- 审计：`audit.LogTx` 可在事务内写链。
- 录像：节点 `DataDir/rec/<session>.cast`；中心 `recording.UploadSink` 按 seq 组装。
- 主机：`hosts` 表已有 name/address/port/os/domain_id/tags；`terminal_sessions` 对 hosts 有外键。

## 5. 方案取舍

**任务编排位置**

- A（选中）：中心进程内调度器 + 数据库状态机。创建任务落库，调度 goroutine 按节点分批下发，结果幂等落库。进程重启把未完成任务标 `interrupted`，可一键重试。
- B：独立 worker 进程轮询任务表。多一个进程与部署形态，M2 单副本下没有收益。
- C：引入 NATS/队列。设计把消息总线留给 M4。

选 A：单副本、无新组件；中断语义诚实（不假装续跑），重试是显式动作。

**节点升级机制**

- A（选中）：节点主动下载升级包（mTLS 认证）→ 校验 sha256 → 写 `.new` → 跑 `--version` 自检 → 原子替换并退出，systemd 拉起 → 重新注册上报版本即成功。
- B：中心只推包 + 执行运维脚本。等价于 A 但把替换逻辑外置成脚本，节点无自更新能力，版本回执也不可靠。
- C：容器镜像更新。部署形态升级，涉及 registry 和编排，超出 M2。

选 A：符合上游 D19"复用任务通道"，代码量最小且可观测；运行期崩溃回退用"换回上一版包再升级一次"实现（配置回执见 §7.4）。

**回滚**

- A（选中）：只有文件分发可回滚；节点备份原文件，回滚是新的任务（`rollback`），复用同一调度与报告。
- B：中心侧保存文件内容再下发。中心会持有业务文件，且大文件不适合存 PG。

**CMDB 存储**

- A（选中）：固定字段加 `hosts` 列；自定义字段存一张 `host_assets.data jsonb`，字段定义在 `asset_fields`。
- B：全 EAV（字段-值行）。查询与展示复杂度高，M2 固定字段够用。
- C：每加一个字段就改表。无法满足"可扩展自定义字段"。

**主机删除**

- A（选中）：软删除 `hosts.archived_at`，删除即归档；默认列表过滤；提供恢复。
- B：有会话历史 409、无历史硬删（M1 现状）。管理员正常操作会撞 409，体验差。

## 6. M1 遗留补丁（M2 第一批任务）

### 6.1 录像掉线重传

- 节点在隧道断开时不再丢弃录像：`closeTerminals` 关闭文件后保留，并写 `<DataDir>/rec/<session_id>.json` 元数据（`{terminal_session_id, last_seq, finished_at}`）。
- 启动时与每次注册成功后扫描 `rec/*.json`，**从 seq=1 完整重发**到文件尾（最后一帧 `last=true`），收到最后一帧 ack 后删除 `.cast` 与 `.json`。
  - 为什么不续传：中心 `recording.Assembler` 的已收分块只在内存，10 分钟空闲或中心重启即丢；节点记录的 `uploaded_seq` 无法判断中心是否还留着前面分块，续传会导致录像永远拼不齐。录像单次几 MB，整段重发的代价可接受。
- 中心 `UploadSink` 改为按会话幂等：`recordings` 增加 `unique(terminal_session_id)`，对象 key 用会话 `started_at` 生成（消除跨月重复行）；重复分块组装覆盖同一位置，重复完成只更新已有行。中心对组装状态不做长期承诺（重启丢失时节点会整段重发）。
- 保留期清理保留：超过 7 天仍未上传成功的按现有规则删除并记日志（不静默）。

### 6.2 节点证书指纹

- 注册时已写 `nodes.cert_fingerprint`。`/api/node/connect` 在现有 CA + CN + disabled 校验之后，比对客户端证书 SHA-256 指纹与该字段；不一致 403，不升级 WebSocket。为空（历史节点）时写回一次，视为迁移（同事务写 `node.fingerprint_pin` 审计，审计失败不写回）。
- 指纹格式为证书 DER 的 SHA-256 小写十六进制、无前缀，与注册落库及节点下载升级包校验一致。

### 6.3 scoped `audit:view`

- 会话列表与录像回放不再只看"全局 `audit:view`"：对每一行用 `rbac.Decide(grants, {Action: audit:view, HostID: row.host_id, DomainID: row.domain_id})` 判定；列表在 SQL 里按"属主 OR 可审计主机集合"过滤，回放单条同样判定。
- 全局 `audit:view` 或平台管理员仍可看全部。

### 6.4 主机归档

- `hosts` 加 `archived_at timestamptz`；`DELETE /api/hosts/{id}` 改为写 `archived_at`（仍写 `host.delete` 审计，detail 含 `archived:true`），返回 204；不再依赖外键 409；恢复写 `host.restore` 审计。
- `GET /api/hosts` 默认排除已归档，`?include_archived=1` 可查；`POST /api/hosts/{id}/restore` 恢复。
- 已归档主机不可开终端/执行任务/加账户（403 或 400），列表外键与历史保留。
- 导入按 `(node_id,address,port)` 命中已归档主机时不自动恢复，只更新普通字段并跳过归档标记。

### 6.5 主机密钥固定（上游 R7 约定 M2）

- `hosts` 加 `ssh_host_key`（OpenSSH SHA256 指纹，格式 `SHA256:<43 位 base64>`）。
- `terminal_open`、`sftp_open`、`command_dispatch` 载荷带 `host_key_fp`；节点连接时比对，不一致返回 `host_key_mismatch` 且不执行。
- 为空时节点回传观察到的指纹：`command_result`、`terminal_opened`、`sftp_ok` 三个回执都带 `observed_host_key`，中心在会话/任务成功后写入（TOFU）。TOFU 写回先写 `host.host_key` 审计（detail 含 `source:"tofu"`），审计失败则跳过写回，不阻断会话/任务结果。
- 管理员可通过 `PUT /api/hosts/{id}/host-key`（`inventory:manage`）清除或设置指纹，用于重装主机场景；格式非法在审计与落库前返回 400，变更写 `host.host_key` 审计。

## 7. 批量执行与发布

### 7.1 数据模型（迁移 0002）

```
tasks (
  id uuid pk,
  kind text not null check (kind in ('command','deploy','rollback','node_upgrade')),
  created_by uuid not null references users(id),
  parent_task_id uuid references tasks(id),   -- 重试/回滚指向原任务
  status text not null check (status in ('pending','running','succeeded','failed','partial','interrupted','canceled')),
  content jsonb not null,   -- {command|script_b64, files:[{path,data_b64,sha256}], backup:bool}
  strategy jsonb not null,  -- {batch_size, concurrency, on_failure, timeout_seconds}
  created_at/started_at/finished_at
)
task_targets (
  task_id uuid references tasks(id) on delete cascade,
  target_type text not null check (target_type in ('host','node')),
  target_id uuid not null,          -- host id
  node_id uuid not null references nodes(id),
  account_alias text not null default '',
  status text not null check (status in ('pending','running','succeeded','failed','unauthorized','skipped','interrupted')),
  exit_code int, stdout text, stderr text, output_truncated bool,
  duration_ms bigint, error_message text,
  backup jsonb,                     -- 备份清单 [{dest, backup, sha256}]，回滚用
  started_at/finished_at,
  primary key (task_id, target_id)
)
```

- 输出上限每台每流 1 MiB，超出截断并置 `output_truncated`（`shortcut:` 需要完整日志时改用节点落盘 + 对象存储）。
- `account_alias` 记录该目标实际使用的系统账户；`unauthorized` 目标也落行并写明原因，便于事后回答"谁批的、用哪个账户"。审计 detail 只记聚合（见 §11）。
- 任务记录保留 180 天（配置 `COREOPS_TASK_RETENTION_DAYS`，正整数，默认 180）；调度器启动时与每日清理过期终态任务与输出（含 `task_targets` 级联），被引用的过期父任务先将其子任务 `parent_task_id` 置空再删除。该清理属系统维护，不写审计，失败只记日志。

### 7.2 流程

1. `POST /api/tasks`：`targets` 可为 `host_ids` / `domain_id` / `tag` / `node_id`（四选一）。中心展开主机（只取未归档），对每台 `rbac.Decide`：
   - `command` 需要 `host:exec`；`deploy` 只需 `deploy:run`（`actionForKind` 按 kind 二选一，不叠加）；账户取该主机的 `account_alias`（任务可指定，缺省取唯一账户，多个账户必须显式指定）。
   - 无权主机写入 `unauthorized` 行，不静默丢弃。
2. 写任务与目标（同一事务），写审计 `task.create`（detail：kind、目标数、命令摘要或文件数与路径列表；不记凭据）。审计失败则拒绝创建。
3. 调度器取 `pending` 任务：按 `node_id` 分组，组内按 `batch_size`（默认 10）分批，批内并发 `concurrency`（默认 10，上限 50）；一批完成后才发下一批。
4. 每台目标：`Peer.Request(command_dispatch, timeout+10s)`；节点执行完回 `command_result`。节点离线→直接 `failed`（`节点离线`）。
5. 汇总状态：有失败且 `on_failure=stop` → 余下 `pending` 改 `skipped`，任务 `partial`；否则跑完按成功/失败置 `succeeded`/`failed`/`partial`。写审计 `task.finish`（detail：各状态计数）。
6. 进程重启：启动时把 `running` 任务及其 `pending`/`running` 目标置 `interrupted`（已有终态目标不变），使中断目标可被重试；不自动续跑。

### 7.3 节点执行语义

- `command`：`sshx.Dial` → `session.Run(cmd)`，stdout/stderr 分流读取，单流 1 MiB 截断；退出码来自 `*ssh.ExitError`，非零退出码仍算执行完成（状态 `failed`，带输出）。
- `script`：内容 base64 在任务里，节点用 `bash -s` 通过 stdin 执行，不落临时文件。
- `deploy`：逐文件 SFTP 写入（复用 `nodeagent/sftp.go` 的写路径），同一任务目标路径不得重复（中心 400、节点写入前拒绝），未提供 sha256 时按内容计算并归一化为小写。写入前若 `backup=true` 且目标存在，复制到 `<DataDir>/backups/<task_id>/<host_id>/<占位序号>-<basename>` 并在回执的 `backup` 清单里写 `{dest, backup, sha256}`（目标绝对路径、备份相对路径、目标原文件校验和）。写入后始终读回校验新文件 sha256 一致才算成功。任一文件失败→该主机失败；已写入的其他文件不动，备份清单照常返回（可据此回滚）。
  - 目标文件原本不存在时清单不记该文件；回滚不会删除"原来不存在"的文件（避免误删），只覆盖有备份的文件。
- 超时：中心给每台目标 context 超时（默认 300s，可配），节点侧同样以该值取消 SSH 会话。
- 节点不重试、不缓存结果：同一 `(task_id, target_id)` 只执行一次。重试在中心生成新任务（`parent_task_id` 指向原任务，只包含 `failed`/`interrupted` 目标）。

### 7.4 回滚

- `POST /api/tasks/{id}/rollback`：仅当原任务 `kind=deploy` 且至少一台目标有非空 `backup` 清单。生成 `kind=rollback` 的新任务，目标为原任务这些主机，内容为 `{task_id, files:[{dest, backup, sha256}]}`（逐台取各自清单）。
- 节点校验 `backup` 必须位于自己的备份根目录内（`filepath.Clean` 前缀比对，不跟随符号链接），校验备份文件 sha256 后覆盖 `dest`。
- 部分文件没备份（原本不存在）时回滚跳过，不删除；回滚报告里标明跳过的文件数。
- 备份保留 7 天（`COREOPS_BACKUP_RETENTION_DAYS`，中心与节点各自读取，默认 7），节点启动与每日扫描清理；中心在回滚请求时以目标 `finished_at`（缺失回退任务 `finished_at`/`created_at`）对比中心保留期，超期返回 400「备份已过期」。
- 节点侧备份已缺失时（已被清理或文件损坏），回滚目标返回通用失败错误，不泄露本地路径细节。

### 7.5 接口与页面

- `POST /api/tasks`、`GET /api/tasks?limit=&offset=`、`GET /api/tasks/{id}`（含逐台结果，输出仅在 `GET /api/tasks/{id}/targets/{hostID}/output` 单独返回）、`POST /api/tasks/{id}/retry`、`POST /api/tasks/{id}/rollback`。
- 查看权限：创建者、平台管理员、对该任务任一目标主机有 `audit:view` 的人；输出同权限（输出可能含敏感内容，README 明示）。
- 前端：任务列表（状态/类型/创建人/时间）、新建任务（目标选择器、命令或脚本上传、文件上传、策略表单）、任务详情（进度、逐台结果展开、重试/回滚按钮）。

## 8. CMDB 资产信息

### 8.1 数据模型（迁移 0002）

```
hosts ADD idc text, rack text, purpose text, owner text, env text,
          cpu_cores int, mem_mb int, disk_gb int, asset_no text, ssh_host_key text, archived_at timestamptz
asset_fields (id uuid pk, key text unique, label text, kind text check (kind in ('text','number','date')), created_at)
host_assets  (host_id uuid pk references hosts(id) on delete cascade, data jsonb not null default '{}', updated_at)
asset_history(id bigserial pk, host_id uuid not null references hosts(id), actor_id uuid, changed_at timestamptz default now(), changes jsonb not null)
```

- `changes` 只存差异：`{field: {old, new}}`，固定字段与自定义字段同一格式（自定义字段用 `custom.<key>`）。
- 资产变更与主机普通字段更新走同一事务：先写 `asset_history` 再更新，审计 `cmdb.update`（detail：主机 ID、变更字段名列表，不含值）。

### 8.2 维护与检索

- `PUT /api/hosts/{id}/assets`（`cmdb:manage`，范围按主机判定）：**这是唯一写资产固定字段与自定义字段的入口**；固定字段 + `{custom:{...}}`，按 `asset_fields.kind` 校验类型。
- 现有 `PUT /api/hosts/{id}` 继续只改基础字段（name/address/port/os/domain_id/tags），请求里出现资产字段、`ssh_host_key` 或 `archived_at` 直接 400，避免两个入口双写。
- `GET /api/hosts/{id}/assets`（`cmdb:read`）返回固定字段、自定义字段与最近 50 条历史；已归档主机 GET 允许。
- `PUT /api/hosts/{id}/assets` 对已归档主机返回 409（与账户写入一致）。
- `GET /api/cmdb/fields` 要求全局 `cmdb:read`；`POST /api/cmdb/fields` / `DELETE /api/cmdb/fields/{key}` 要求全局 `cmdb:manage`（`GET` 亦要求全局授权，范围授权不匹配）。自定义字段定义写 `cmdb.field.create`/`cmdb.field.delete` 审计，先写审计再落库；删除字段只从定义里移除，历史数据保留在 `host_assets.data` 中不展示。
- 检索：`GET /api/hosts?q=&idc=&owner=&env=&purpose=&os=&domain_id=&tag=&include_archived=`。`q` 对 name/address/owner/purpose/asset_no 做 `ILIKE`；其余等值。结果按 `updated_at desc` 排序，默认 100 条、`limit/offset` 分页。不引入 pg_trgm。
- 导入：CSV 表头识别新增固定字段（`idc,rack,purpose,owner,env,cpu_cores,mem_mb,disk_gb,asset_no,ssh_host_key`），可选列；资产字段写 `asset_history`（actor 为导入人），`ssh_host_key` 校验 `SHA256:<43 位 base64>` 格式后直接写主机指纹，不计入资产历史且不改变归档标记。

### 8.3 页面

- 主机列表：新增列与筛选栏（机房、负责人、环境），资产信息不挤占默认列，通过"更多列"展开。
- 主机详情：资产区块（编辑、历史、密钥指纹、归档状态）；自定义字段按定义渲染。

## 9. 节点升级

### 9.1 升级包

- `POST /api/node-packages`（`platform:admin`）：上传二进制（上限 200 MiB），字段 `version`、`arch`；中心存 `<COREOPS_NODE_PACKAGE_DIR>/<id>`（默认 `<DataDir>/node-packages`），记录 `sha256`、大小，先写 `node.package.upload` 审计再落盘落库。列表 `GET /api/node-packages`（仅平台管理员）。
- 节点下载：`GET /api/node/packages/{id}/file`，仅接受已注册节点证书（CN=节点 UUID），流式返回；节点用自身 mTLS 客户端下载。

### 9.2 升级任务

- 复用 `tasks`：`kind` 扩展 `node_upgrade`，`task_targets.target_type='node'`，`node_id=target_id`。
- `POST /api/tasks` 增加 `{"kind":"node_upgrade","package_id":"...","node_ids":["..."]}`；仅平台管理员可发，拒绝不存在或已禁用节点，写 `task.create` 审计（detail：kind、目标数、version）。`retry`/`rollback` 不适用于 `node_upgrade` 任务。
- 调度：默认 `batch_size=1`（灰度）、`concurrency=1`、`on_failure=stop`、单台超时 120s；一批只有该节点重新以新版本注册成功后才发下一批。升级任务内容存 `{package_id, version, sha256, size, download_path}`，`download_path` 必须为以 `/` 开头的中心相对路径（`/api/node/packages/<id>/file`）。
- 流程：`node_upgrade` 帧 → 节点下载包 → 校验大小与 sha256 → 写 `.coreops-node.new` → 执行 `<new> --version` 自检（输出必须等于 `coreops-node <版本>`）→ 当前二进制改名 `coreops-node.prev`，新文件改名就位（失败尽力恢复旧文件）→ 节点退出，systemd 拉起 → 重新注册上报新版本。下载路径缺失或不以 `/` 开头、校验和/大小非法时直接失败。
- 调度器用 `Peer.Request` 下发 `node_upgrade` 帧，请求超时固定 120s（节点下载、校验与自检后才回帧）。
- 成功判定：调度器**轮询 `nodes` 表**（间隔 2s、直到 120s 超时），该目标节点 `version == 包版本` 且 `status='online'` 即成功。不改 Hub 的回调；`register` 本来就会写版本与在线状态。每个节点目标写一条 `node.upgrade` 审计（target_type=node，detail 含 `node_id`、`old_version`、`new_version`、`status`），成功与失败都写；成功结果若审计失败降级为失败（节点已替换无法回滚，仅记日志）。超时未回归 → 目标失败并提示可能需要人工回滚；节点保留 `.prev`，用"对上一版本包再发一次升级任务"人工回退（README 写明）。
- 部署契约（M2 范围）：**只支持 systemd 托管的二进制安装**，单元必须 `Restart=always`；节点进程用户必须对二进制目录可写，否则收到 `node_upgrade` 时先自检目录可写并回失败（`binary dir not writable`）。容器化节点升级不在 M2 范围（README 与升级接口错误信息写明）。
- 版本号：`cmd/coreops-node` 增加 `--version`（打印 `coreops-node <version>`），版本用 `-ldflags "-X github.com/coreops/coreops/internal/nodeagent.Version=<v>"` 注入（`make node VERSION=...` 或 `go build -ldflags`）；`Dockerfile` 通过 `ARG VERSION` 传版本，未注入时为 `dev`。`register` 与 `--version` 用同一个值。
- 失败自检（下载校验失败、`--version` 输出不匹配、目录不可写）→ 不动当前二进制，直接回 `node_upgrade_result` 失败。

## 10. 协议扩展（`internal/tunnel/protocol.go`）

| 帧 | 方向 | 载荷 |
|---|---|---|
| `command_dispatch` | 中心→节点 | `{task_id, host_id, kind, address, port, username, ciphertext_b64, host_key_fp, command?, script_b64?, files?:[{path,data_b64,sha256}], backup, backups:[{dest,backup,sha256}], timeout_sec}`；`backups` 用于 `kind=rollback` |
| `command_result` | 节点→中心 | `{task_id, host_id, status, exit_code, stdout_b64, stderr_b64, truncated, error, backup?:[{dest,backup,sha256}], observed_host_key, duration_ms}` |
| `node_upgrade` | 中心→节点 | `{task_id, node_id, version, package_id, sha256, size, download_path}` |
| `node_upgrade_result` | 节点→中心 | `{task_id, node_id, status, version_before, error}` |

- 结果帧带 `id` 走 `Peer.Request`；大载荷（stdout 1 MiB）在 JSON 里 base64，沿用 M1 取舍并标注 `shortcut:`。
- 节点 `HandleFrame` 处理新帧；中心 Hub 按 `task_id` 关联等待方（沿用 `Request`），不新增会话订阅通道。
- 主机密钥回执：`terminal_opened`、`sftp_ok` 与 `command_result` 载荷各加 `observed_host_key`（为空表示节点未观察或已匹配），中心网关/调度器据此补写 `hosts.ssh_host_key`。

## 11. 审计与安全

- 新增审计动作：`task.create`、`task.finish`、`task.retry`、`task.rollback`、`cmdb.field.create`、`cmdb.field.delete`、`cmdb.update`、`host.restore`、`host.host_key`、`node.package.upload`、`node.upgrade`；主机归档沿用 `host.delete`（detail 含 `archived:true`），节点证书指纹首次写回写 `node.fingerprint_pin`。
- 权限：任务按目标逐台判定（§7.2）；CMDB 按主机范围；节点包与升级仅平台管理员。
- 每台目标的执行账户落在 `task_targets.account_alias`，授权结论落在 `status`/`error_message`；审计只记聚合（`task.create` detail 含目标数与被授权数、使用的账户别名去重列表，节点升级任务为 kind/目标数/version；`task.finish` 含状态计数），不逐台写审计行，避免批量任务把审计表打爆；`node.upgrade` 例外，按设计 §9.2 逐节点记录。
- 任务输出可能含业务敏感数据：仅创建者/管理员/范围内审计可见；不写入审计 detail。
- 节点侧备份目录：`<DataDir>/backups/<task_id>/...`，回滚时校验前缀；不跟随符号链接。
- 审计失败一律中止（创建任务、资产更新、升级任务创建均 fail-closed）；两处已实现例外：①节点升级成功结果写入 `node.upgrade` 审计失败时，因节点二进制已替换无法中止/回滚，将目标结果降级为失败并记日志；②TOFU 写回 `host.host_key` 审计失败时跳过指纹写回，不阻断会话/任务结果。

## 12. 影响面

- 迁移：新增 `0002_m2.sql`（tasks/task_targets/asset_*/hosts 新列/recordings 唯一约束）。
- 新包：`internal/task`（调度、执行、报告）、`internal/cmdb`（资产字段、历史、检索参数）、`internal/nodepkg`（升级包存储与下载）。
- 修改：`tunnel/protocol.go`、`nodeagent/agent.go`（命令/升级帧接入）、`nodeagent/terminal.go`（录制重传与主机密钥回执）、`nodeagent/sftp.go`（文件分发复用）、`cmd/coreops-node/main.go`（`--version`）、`httpapi/*`（任务、CMDB、节点包、归档、HostKey）、`web/`（三个新页面 + 主机详情资产区块）、`Makefile`/`Dockerfile`（版本注入）。
- `tunnel/hub.go` 不需要改动：任务响应用 `Peer.Request`，升级成功用轮询 `nodes` 表判定。
- 配置：`COREOPS_TASK_RETENTION_DAYS`（中心，默认 180）、`COREOPS_BACKUP_RETENTION_DAYS`（默认 7，中心用于回滚过期判定、节点用于本地备份清理，均从环境变量读取）、`COREOPS_NODE_PACKAGE_DIR`（中心升级包目录，默认 `<DataDir>/node-packages`）。

## 13. 交付判定（对应上游 M2）

1. 选一个业务域的 3+ 台主机，做一次文件分发（带备份）→ 报告逐台显示 → 对失败主机重试 → 回滚恢复原文件。
2. 在主机列表用机房 + 负责人 + 模糊词组合检索，能命中任意主机资产；资产变更历史可查。
3. 一个站点的 2 台节点分批升级到新版本，版本回执正确；自检失败时不替换。

## 14. 风险与待定

- **升级回退边界**：只覆盖"新版本自检失败"；运行期崩溃需人工发一次回滚任务。若要求自动 watchdog，需一个外部守护脚本，列入 M4。
- **升级部署契约**：只支持 systemd 二进制安装（`Restart=always`、二进制目录可写）；容器化节点需走镜像更新，不在 M2。
- **批量风暴**：4000 台全量分发会打满节点与网络。M2 用并发上限与分批兜底，不承诺全量秒级。
- **输出敏感数据**：任务输出按权限隔离，但不做内容脱敏（无法可靠识别）。需要脱敏时在 M4 引入规则。
- **TOFU 主机指纹**：首次连接前若已被劫持，固定的是攻击者指纹。需要预置指纹的导入列（`ssh_host_key`），本期支持导入时提供。
- **待确认**：任务与输出保留期是否 180 天合适；升级包由谁构建并按什么命名版本（影响 `--version` 输出）；CMDB 是否需要自定义字段参与检索（本期否）。
