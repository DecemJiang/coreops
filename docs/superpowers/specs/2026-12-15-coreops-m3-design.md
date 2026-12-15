# CoreOps M3 设计：多套 Zabbix 接入、主机映射、统一主机视图与告警列表

日期：2026-12-15
状态：待确认
上游：`docs/superpowers/specs/2026-12-11-coreops-design.md`（M3 条目 §6.5 监控聚合、§7.2 monitor 模块、§7.5 监控聚合流程）

本文件只写上游没展开、但实现必须定的部分。与上游冲突时以上游为准；本文档补充的取舍视为对上游的细化。

---

## 1. 意图与背景

M2 后主机终端、文件传输、批量任务、CMDB、节点升级都已可用，但服务器监控仍散落在多套 Zabbix 里，工程师查一台主机的告警或看一个业务域的告警要来回切多个 Zabbix 页面。M3 要把这些监控源**聚合到 CoreOps 的统一视图**：

- 管理员接入多套 Zabbix（只读 API Token）。
- 自动把 Zabbix 主机映射到 CoreOps 主机，匹配不上或匹配错误的可手工修正。
- 主机详情页看到该主机在各自监控源上的基础指标与最近告警。
- 全局告警列表汇总各监控源的告警，可筛选并跳回 Zabbix 原始页面。
- 某套 Zabbix 不可用时降级为“监控暂不可用”，旧数据仍可看，不影响其他功能。

本期按 **Zabbix 5.4+/6.0/7.0 标准 JSON-RPC API + API Token（`Authorization: Bearer`）** 开发，测试用内置假 Zabbix 服务；真实 Zabbix 地址与 Token 待业务方提供后再联调验收。

## 2. 目标 / 非目标 / 反目标

**目标**

1. 平台管理员可维护多套监控源（名称、API 地址、Web 地址、只读 Token、同步间隔、指标 item key），Token 加密落库且不回显。
2. 中心进程内定时拉取各源的主机、告警与 4 项指标最新值并落快照；失败不覆盖旧快照。
3. 自动映射：先按 Zabbix 主机接口 IP 与 CoreOps 主机 IP 精确匹配，再按 Zabbix 主机技术名/可见名与 CoreOps 主机名精确匹配（大小写不敏感）；歧义不猜。支持手工绑定/解绑（含“手工取消自动映射”），手工优先且同步不覆盖。
4. 主机详情页展示监控区块：各源状态、4 项基础指标、最近告警（含最近恢复）与 Zabbix 跳转。
5. 全局告警列表：按状态/等级/来源/业务域/主机/关键字筛选与分页，权限按 `monitor:view` + 主机范围判定（deny 优先），未映射主机的告警仅全局 `monitor:view` 可见。
6. 某源拉取失败：该源标“监控暂不可用”，保留上次成功快照，其他源与平台其他功能不受影响；下次成功自动恢复。
7. 所有配置与手工映射写操作写 fail-closed 审计；Token 不出现在日志、错误、审计 detail 与接口响应中。

**非目标（M3 不做）**

- 告警静默规则、通知推送（邮件/IM）、值班/升级策略。
- 回写 Zabbix（确认告警、关闭问题、维护窗口、触发手动检查）。
- 自研采集/存储时序指标；指标只保留 4 项最新值快照。
- 告警收敛/去重聚类、自定义映射字段（tag/inventory 字段自动匹配）、自动发现主机。
- Zabbix API 用户名密码登录、客户端证书/自定义 CA/代理配置（仅系统根证书校验证书）。
- 高可用/多副本同步去重（M4）。
- 前端图表趋势（只展示最新值）。

**反目标**

- 任何监控源 Token 明文落库、明文出现在接口响应/日志/审计/错误信息中。
- Zabbix 故障导致主机列表、终端、任务、CMDB 等任何现有功能报错或变慢。
- 拉取失败时清空或覆盖已有监控数据。
- 绕过 `monitor:view` 范围过滤，向无权用户展示主机告警/指标元数据。

## 3. 约束（延续 M1/M2）

- 模块化单体 + PostgreSQL；M3 **不引入 Redis/NATS/MinIO 或新队列**，定时拉取用进程内 goroutine（与 M2 任务调度器一致）。
- 规模约 4000 台主机、30+ 节点、若干套 Zabbix；单源每周期拉取一次，避免对 Zabbix 造成压力。
- 不新引入 Go/前端依赖；AES-GCM 用 Go 标准库 `crypto/aes` + `crypto/cipher`，JSON-RPC 用 `net/http` + `encoding/json`。
- 所有状态变更写审计，审计失败中止；同步快照与过期告警清理属系统维护，不写审计（与录像/任务清理一致），失败只记日志。
- 注释用中文，文件头/结构体/函数注释齐全（按 `AGENTS.md`）。

## 4. 现状与可复用部分

- 授权动作常量已预留 `rbac.ActionMonitorView = "monitor:view"`；权限模型现成（global/domain/host/tag，deny 优先）。
- M2 任务列表的可见性做法（SQL 分页前预过滤 + 平台管理员/全局授权短路 + 有 `monitor:view` deny 时逐主机判定）可复用于告警列表；scoped 主机枚举按 `inventory.Store.ListHosts` 的 `Limit:-1` 全量路径。
- 审计 `audit.Service.Log`/`LogTx` fail-closed；写操作可在同一事务内落库 + 审计。
- 主机列表/详情/CMDB 页面与 `web/src/pages/HostDetailPage.vue` 已存在，监控区块作为主机详情新增区块。
- 配置集中在 `internal/config/config.go`；服务装配在 `internal/server/server.go`。
- 迁移为内嵌 SQL + `schema_migrations`，最新为 `0007_node_packages.sql`，本设计新增 `0008_monitor.sql`。

## 5. 方案取舍

**数据获取方式**

- A（选中）：中心进程内定时拉取 Zabbix 只读 API，主机/告警/指标 upsert 到 PostgreSQL 快照表，HTTP 接口只读本地快照。
  - 理由：全局告警列表可跨源聚合与分页；Zabbix 慢/挂时页面仍可用并明确降级；权限过滤可在本地 SQL 完成；不引新组件。
- B：请求时实时代理 Zabbix API。数据最新但跨源聚合慢且易超时，Zabbix 故障时页面直接失败，无法降级，映射难维护。
- C：独立监控服务 + 消息队列。与“模块化单体、不引队列”约束冲突。

**Token 存储**

- A（选中）：AES-256-GCM 加密后存 PostgreSQL，密钥来自 `COREOPS_SECRET_KEY` 环境变量；接口只返回 `token_set`，日志/审计无明文。
  - 理由：数据库备份泄露不直接暴露 Token；密钥可独立保管。代价是多一个上线必配环境变量。
- B：明文存库、不回显。实现最简但拖库即泄露。
- C：仅环境变量提供 Token。多源管理体验差，无法在界面完成接入。

**自动映射**

- A（选中）：IP 精确 → 主机名精确（技术名或可见名，大小写不敏感），均要求唯一命中；歧义不映射，进入待映射；管理员手工绑定/解绑优先。
- B：再加 Zabbix host tag 自定义匹配。多一层配置与同步字段，待有实际需求再加。
- C：比对 CMDB 自定义字段与 Zabbix inventory 字段。字段对应关系复杂，不划算。

**基础指标**

- A（选中）：每源可配置 4 个 item key（CPU/内存/根分区/运行时长），留空用 Zabbix 官方 Linux 模板默认 key；拉不到显示“—”。
- B：固定标准 key 不可配，非标准模板全空。
- C：不做指标。达不到上游“基础指标”要求。

## 6. 配置

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `COREOPS_SECRET_KEY` | 空 | 32 字节密钥，base64（标准编码，推荐 `openssl rand -base64 32`）或 64 位 hex；设置了但格式非法则启动失败。为空时服务可启动、监控查看可用，但创建/更新监控源返回 503 并提示未配置密钥；已有源拉取失败并标“监控暂不可用”，不退回明文。 |
| `COREOPS_MONITOR_RETENTION_DAYS` | `7` | 已恢复告警保留天数，正整数；启动与每日清理，维护操作不写审计。拉取周期源级配置（默认 60s，范围 15–3600s），无全局周期变量。 |

- 每源 Zabbix HTTP 请求超时 10s，不跟随 HTTP 重定向（防止 Token 被转发到其他主机）；非 2xx 与 JSON-RPC error 均判失败。
- 调度循环每 5s 扫一次 `monitor_sources`，单源拉取不重叠；以 `next_sync_at` 列控制到期：新建源默认 `now()`；更新源配置、调用“立即同步”、手工映射变更均把 `next_sync_at` 置为 `now()`，下一轮 5s 扫描即拉取（无需重启）。每次拉取尝试后写 `next_sync_at = now() + sync_interval_seconds`，失败同样等待下一个周期再试，不做快速重试风暴；若拉取进行期间管理员把 `next_sync_at` 改成新的立即同步请求，则快照成功或失败落地都保留该值不被旧周期覆盖。
- 错误信息截断到 500 字符，写入/记录前把 Token 字符串替换为 `***`；不记录请求体与请求头。

## 7. 数据模型（迁移 `0008_monitor.sql`）

```
monitor_sources (
  id uuid pk default gen_random_uuid(),
  name text not null unique,
  api_url text not null,                 -- JSON-RPC 完整地址，如 http://zabbix/api_jsonrpc.php
  web_url text not null default '',      -- Zabbix Web 根地址，用于原始页面跳转
  token_ciphertext bytea not null,       -- nonce(12B) || AES-256-GCM 密文
  sync_interval_seconds int not null default 60 check (between 15 and 3600),
  metric_keys jsonb not null default '{}'::jsonb, -- {cpu?, memory?, disk?, uptime?}，缺省用默认 key
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_attempt_at timestamptz,
  last_success_at timestamptz,
  last_error text not null default '',
  next_sync_at timestamptz not null default now()
)

monitor_hosts (
  source_id uuid not null references monitor_sources(id) on delete cascade,
  zabbix_hostid text not null,
  name text not null default '',         -- Zabbix 可见名（缺失回退技术名）
  technical_name text not null default '',
  ip text not null default '',           -- 主接口 IP（优先 main/default agent 接口）
  monitored boolean not null default true,
  mapping text not null default 'auto' check (mapping in ('auto','manual')),
  host_id uuid references hosts(id) on delete set null, -- 为空=未映射；manual+空=手工禁止自动映射
  last_seen_at timestamptz not null default now(),
  primary key (source_id, zabbix_hostid)
)

monitor_metrics (
  source_id uuid not null,
  zabbix_hostid text not null,
  metric text not null check (metric in ('cpu','memory','disk','uptime')),
  value text not null,
  units text not null default '',
  clock timestamptz,
  primary key (source_id, zabbix_hostid, metric),
  foreign key (source_id, zabbix_hostid) references monitor_hosts(source_id, zabbix_hostid) on delete cascade
)

monitor_problems (
  source_id uuid not null references monitor_sources(id) on delete cascade,
  eventid text not null,
  triggerid text not null default '',
  name text not null,
  severity smallint not null check (severity between 0 and 5),
  status text not null check (status in ('problem','resolved')),
  started_at timestamptz not null,
  resolved_at timestamptz,
  acknowledged boolean not null default false,
  primary key (source_id, eventid)
)

monitor_problem_hosts (
  source_id uuid not null,
  eventid text not null,
  zabbix_hostid text not null,
  primary key (source_id, eventid, zabbix_hostid),
  foreign key (source_id, eventid) references monitor_problems(source_id, eventid) on delete cascade
)
```

索引：`monitor_hosts(host_id)`（按主机查映射）、`monitor_hosts(source_id, host_id)`、`monitor_problem_hosts(source_id, zabbix_hostid)`、`monitor_problems(status, severity)`、`monitor_problems(resolved_at)`。

- 源状态不单列字段：`last_error == ""` 且 `last_success_at` 非空为 `ok`；`last_error != ""` 为 `degraded`；从未成功且无错误为 `pending`（尚未拉取）。
- 删除源级联删除主机/指标/告警/映射快照；源停止拉取不删除旧快照。

## 8. 拉取与映射

### 8.1 每次拉取的 API 调用（只读）

1. `host.get`：`output: ["hostid","host","name","status","available"]`，`selectInterfaces: ["ip","type","main","default"]`。`status=0` 为监控中，`status=1` 为未监控（`monitored=false`）。主 IP 取 `main=1 default=1` 的 agent 接口（`type=1`），否则第一个有 IP 的接口。
2. `problem.get`：`output: ["eventid","objectid","name","severity","clock","r_eventid","r_clock","acknowledged"]`，`recent: true`。`objectid` 视为 `triggerid`；`r_eventid != "0"` 或 `r_clock > 0` 判 `resolved`，`resolved_at` 取 `r_clock`（否则取本轮拉取时间）。
3. `trigger.get`：对问题涉及的 `triggerid` 分批（每批 ≤ 500）取 `selectHosts: ["hostid"]`，得到 `triggerid → zabbix_hostid[]`，写入 `monitor_problem_hosts`。无主机的结果保留（仅全局可见）。
4. `item.get`：仅对已映射的 Zabbix 主机分批（每批 ≤ 200 hostid）取 `output: ["itemid","hostid","key_","lastvalue","lastclock","units","name"]`，`filter: {key_: [4 个 key]}`；同一主机同一指标多个 item 时取 `lastclock` 最新的。任一批失败视为本轮拉取失败。

默认指标 key：

| 指标 | 默认 item key | 展示标签 |
|---|---|---|
| `cpu` | `system.cpu.load[percpu,avg1]` | CPU 负载 (1m) |
| `memory` | `vm.memory.size[pused]` | 内存使用率 (%) |
| `disk` | `vfs.fs.size[/,pused]` | 根分区使用率 (%) |
| `uptime` | `system.uptime` | 运行时长 (s) |

- 源 `metric_keys` 可覆盖任意单项，值非空、长度 ≤ 200；不提供则用默认。
- 一次拉取的所有网络调用成功后才在**单个事务**内应用快照；任一调用失败回滚，只更新 `last_attempt_at=now()`、`last_error=<脱敏摘要>`、`last_success_at` 不变。
- 成功事务：
  1. 读取所有未归档 CoreOps 主机作为自动映射候选。
  2. 按 8.2 计算映射；`mapping='manual'` 的行原样保留 `host_id` 与 `mapping`（包括手工解绑 `host_id IS NULL`）。若手工映射指向的主机已物理删除（外键置空），`manual` 仍保持“手工解绑”语义。
  3. upsert `monitor_hosts`；删除本轮响应中不存在的 Zabbix 主机（级联指标），并删除这些已消失主机在 `monitor_problem_hosts` 中的关联。
  4. upsert `monitor_problems`：响应中存在的按返回状态写；API 标记 `resolved` 但未返回 `r_clock` 时，若已有 `resolved_at` 则保留原值（不因重复轮询后移），否则取本轮时间；该源已存在但本轮响应中不存在的未恢复问题置 `resolved`、`resolved_at=now()`（兼容不带最近已恢复的 Zabbix API），并**保留其原有主机关联**，使保留期内的已恢复告警仍可从主机详情/业务域筛选查到。
  5. 对响应中出现的每条告警，按 `triggerid → hostid` 替换其 `monitor_problem_hosts` 关联（先删该 `(source_id, eventid)` 旧关联再插入；仅写入本轮 `hosts` 响应中存在的 `zabbix_hostid`，避免悬空关联）；未出现在本轮响应中的已恢复告警关联不动。
  6. upsert `monitor_metrics`（先删该源旧指标再插入，避免残留已删除项；只覆盖本轮有 item 数据的已映射主机）。
  7. 删除 `status='resolved' AND resolved_at < now() - 保留期` 的告警（级联关联）；更新源 `last_success_at=now()`、`last_error=''`。
- 拉取失败与成功都不写审计（只读外部 + 维护快照）；日志只记源 ID/名称与脱敏错误。

### 8.2 主机映射规则（纯函数，可单测）

候选 = 未归档 CoreOps 主机。

1. `mapping='manual'`：保持不变，不参与自动匹配。
2. 自动匹配：
   - 用 Zabbix 主接口 IP 与候选主机 `address` 精确匹配（字符串相等）；唯一命中即绑定。
   - 若 IP 命中多个候选则视为歧义，不绑定（不再回退主机名）。
   - IP 无命中时，用 Zabbix `technical_name` 或 `name`（任一）与候选主机 `name` 做大小写不敏感精确匹配；唯一命中即绑定；多个候选命中则歧义不绑定。
3. 结果写 `mapping='auto'`, `host_id=<命中或 NULL>`。每次成功同步重算自动映射（主机的 IP/主机名/归档变化会自动更新）。
4. 手工映射优先：管理员 `PUT .../mapping` 传 `{host_id: "<uuid>"}` 绑定时要求主机存在且未归档，写 `mapping='manual'`；传 `{host_id: null}` 写 `mapping='manual', host_id=NULL`（明确不再自动映射，直到管理员重新绑定或改回自动）。是否提供“恢复自动匹配”操作：传 `{"mode":"auto"}` 可清手工标记并立即重算（本设计包含，便于修正后恢复）。

### 8.3 降级语义

- 源状态 `degraded` 时接口仍返回旧快照数据，并带 `degraded: true` 与 `last_success_at`；不返回 `last_error` 给普通查看用户（仅管理接口可见脱敏错误摘要）。
- 主机详情监控区块：无任何映射时展示“暂无映射的监控源”；映射源降级时区块顶部提示“部分监控源暂不可用，展示最近一次成功数据”；从未成功过则该项显示“监控暂不可用”。
- 全局告警页对降级源显示提示条。该状态不阻塞任何现有页面的加载（监控请求失败只影响监控区块自身）。

## 9. 接口

所有接口要求登录（`RequireUser`）；权限与审计在 handler/服务层完成。

### 9.1 查看接口（`monitor:view` + 主机范围）

- `GET /api/hosts/{id}/monitor`：要求对该主机 `rbac.Decide(monitor:view, {HostID, DomainID, Tags})` 允许（平台管理员放行；已归档主机允许查看仍返回数据）。响应：
  ```json
  {
    "sources": [{
      "source_id": "...", "source_name": "...", "zabbix_hostid": "...", "zabbix_host_name": "...",
      "status": "ok|degraded", "last_success_at": "...",
      "metrics": [{"key":"cpu","label":"CPU 负载 (1m)","value":"0.42","units":"","clock":"..."}],
      "problems": [{"eventid":"...","triggerid":"...","name":"...","severity":4,"status":"problem","started_at":"...","resolved_at":null,"acknowledged":false,"link":"http://.../tr_events.php?triggerid=...&eventid=..."}]
    }]
  }
  ```
  该主机最近 50 条告警（未恢复在前，按开始时间倒序），指标缺项仍返回 label 和空 `value` 占位（前端显示“—”）。`link` 仅在源配置了 `web_url` 时给出，格式 `<web_url 去尾斜杠>/tr_events.php?triggerid=<triggerid>&eventid=<eventid>`。
- `GET /api/monitor/sources/options`：要求登录且平台管理员或持有任意 `monitor:view` allow 授权，仅返回 `[{id,name}]` 供告警页来源筛选下拉使用，不泄露 Token/api_url/last_error 等字段。
- `GET /api/monitor/problems?status=&severity=&source_id=&domain_id=&host_id=&q=&limit=&offset=`：
  - 默认 `status=problem`，可选 `all`/`resolved`；`severity` 0–5（可选，多值不要求）；`q` 对问题名 `ILIKE`（按字面匹配，转义 `%`/`_`/`\`，长度 ≤ 200）；`limit` 默认 50、上限 200，`offset` 分页；按 `status=problem` 优先、severity 倒序、`started_at DESC` 排序（具体排序固定并在测试锁定）。
  - 响应 `{items:[{source_id, source_name, eventid, triggerid, name, severity, status, started_at, resolved_at, acknowledged, link, hosts:[{host_id?, host_name, domain_id?, zabbix_hostid, zabbix_host_name}]}], total, degraded_sources:[{id,name,last_success_at}]}`。
  - `hosts` 条目：已映射主机带 `host_id/host_name/domain_id`；未映射 Zabbix 主机带 `zabbix_hostid/zabbix_host_name`，`host_id/domain_id` 为 `null`、`host_name` 为空串。
  - 可见性（SQL 分页前预过滤，deny 优先）：
    - 平台管理员：全部。
    - 用户有全局 `monitor:view` allow **且没有任何带 `monitor:view` 的 deny 授权**：全部。
    - 其他用户：按未归档+已归档主机全量逐台 `rbac.Decide(monitor:view, {HostID, DomainID, Tags})` 得到可见主机 ID 集合；只返回至少关联一个可见主机（`monitor_problem_hosts → monitor_hosts.host_id`）的告警。未映射/无关联主机的告警对非全局用户不可见。授权判定只针对 `monitor:view`，不使用其他动作。
    - 非全局用户响应中的 `hosts` 数组**只保留其可见的已映射主机条目**（裁掉无权主机与未映射主机），不泄露无权主机元数据；`host_id`/`domain_id` 筛选也只匹配可见主机。
    - 全局用户看到的 `hosts` 含全部关联条目（包括未映射 Zabbix 主机）；`host_id`/`domain_id` 筛选匹配任一已映射关联主机，未映射条目不命中这两个筛选。
  - 已归档主机映射的告警：按该主机判定（scope 仍匹配则可见），与任务列表“scoped 枚举含归档主机”一致。

### 9.2 管理接口（`platform:admin`）

- `GET /api/monitor/sources`：列表，返回 `id,name,api_url,web_url,sync_interval_seconds,metric_keys,token_set,status,last_attempt_at,last_success_at,last_error,host_count,mapped_count`；**永不返回 Token**。
- `POST /api/monitor/sources`：`{name, api_url, web_url?, token, sync_interval_seconds?, metric_keys?}`。校验：名称非空唯一；url 为 http/https 绝对地址且带 host；`token` 非空；间隔 15–3600；指标 key 仅允许 `cpu/memory/disk/uptime` 且非空、≤200 字符。校验通过后加密 Token、同事务写源并写 `monitor.source.create` 审计（detail：id、name、api_url；不含 Token）；审计失败回滚。未配置 `COREOPS_SECRET_KEY` 返回 503。
- `PUT /api/monitor/sources/{id}`：**全量替换**可编辑字段（`name/api_url` 必填，`api_url`/`web_url` 长度 ≤ 2000；`web_url` 省略即清空；`sync_interval_seconds` 省略取默认 60；`metric_keys` 省略重置为默认 `{}`）；唯一例外是 `token` 留空表示保持原密文（在存储事务内锁定行合并，避免并发更新用旧密文覆盖新 Token）。更新后置 `next_sync_at=now()` 让下一轮 5s 扫描立即拉取（重启/保存后状态很快刷新）；不改写已有快照与 `last_error`，由拉取结果覆盖。写 `monitor.source.update` 审计（detail 只记变更字段名，不记值/Token）。
- `DELETE /api/monitor/sources/{id}`：删除源及级联快照，写 `monitor.source.delete` 审计（fail-closed）。
- `POST /api/monitor/sources/{id}/sync`：置 `next_sync_at=now()` 令该源下一轮 5s 扫描立即拉取，返回 202；不写审计（只读/维护）。
- `GET /api/monitor/sources/{id}/hosts?mapping=all|unmapped|mapped&q=&limit=&offset=`：返回该源 Zabbix 主机列表（zabbix_hostid、name、technical_name、ip、monitored、mapping、host_id、CoreOps 主机名/地址若已映射），供手工映射页面选择；默认 100、上限 500。`q` 对 name/technical_name/ip `ILIKE`。
- `PUT /api/monitor/sources/{id}/hosts/{zhostid}/mapping`：请求 `{"host_id":"<uuid>"}` 或 `{"host_id":null}` 或 `{"mode":"auto"}`（`mode` 仅允许 `auto`/`manual`/省略，未知值或 manual 缺少 `host_id` 键返回 400）。绑定校验主机存在且未归档；映射本身在事务内立即生效，同时置 `next_sync_at=now()` 触发一次拉取以补齐/刷新该主机的指标与告警关联。写 `monitor.mapping.update` 审计（detail：source_id、zabbix_hostid、zabbix_name、old_host_id、new_host_id、mode），审计失败回滚。
- 管理接口仅平台管理员：沿用现有 `requirePlatformAdmin`（只检查 `users.is_platform_admin`，不扩展全局 `platform:admin` 授权判定），与节点包/升级包接口保持一致。

## 10. 实现结构

- 新包 `internal/monitor`：
  - `crypto.go`：`ParseSecretKey`（支持 base64/hex 32 字节）、`SealToken`/`OpenToken`（随机 nonce，AES-256-GCM）。
  - `zabbix.go`：最小 JSON-RPC 客户端接口 `Client`（方法：`Hosts`、`Problems`、`TriggerHosts`、`Items`）+ HTTP 实现（Bearer 头、10s 超时、禁重定向、错误脱敏）。测试用 fake `httptest` 服务。
  - `mapping.go`：纯函数映射规则（IP/主机名/歧义/手工优先）。
  - `store.go`：PG 存储（源 CRUD、主机/问题/指标/映射查询、同步事务 `ApplySnapshot`、过期清理）。Token 密文只在存储层与拉取器之间流转，视图结构不含 token 字段。
  - `service.go`：参数校验、Token 加解密、审计（写操作）、权限可见性查询（告警列表、主机监控视图）。
  - `poller.go`：`Run(ctx)` 循环（5s 扫描、按 `sync_interval_seconds` 与 `last_attempt_at` 判断到期、单源不重叠、立即同步标记）与 `syncOnce(ctx, sourceID)`；调用 fake/真实 Zabbix 客户端并 `ApplySnapshot`。
- `internal/config`：新增 `SecretKey`、`MonitorRetentionDays` 解析校验与单测。
- `internal/httpapi/monitor.go`：路由注册与薄 handler，复用 `RequireUser`、`UserFrom`、审计服务、inventory store（主机查询/全量列表）。
- `internal/server/server.go`：构造 monitor store/service/poller，注册路由并 `go poller.Run(schedCtx)`；未配密钥时仍注册路由（写接口 503），poller 对已有源拉取时解密失败标降级并记日志。
- 数据库迁移 `0008_monitor.sql`。
- 前端：
  - `web/src/api/monitor.ts`：类型化请求封装（列表、主机监控、源 CRUD、映射、管理列表）。
  - `web/src/pages/MonitorPage.vue` + 同目录 `MonitorPage.test.ts`：全局告警列表（筛选栏、分页、降级源提示、Zabbix 跳转链接、主机链接到详情）。
  - `web/src/pages/MonitorSourcesPage.vue` + 同目录测试：平台管理员监控源管理（新增/编辑/删除/立即同步；Token 输入框只写不回显）与主机映射（按源查看 pending/unmapped，搜索 CoreOps 主机绑定、解绑/恢复自动）。
  - `HostDetailPage.vue`：新增监控区块（按源展示状态、指标、最近告警），加载失败只影响该区块；`HostDetailPage.test.ts` 补用例。
  - `router.ts` 增加 `/monitor`、`/monitor/sources`；`AppLayout.vue` 导航增加“监控告警”与“监控源”（管理入口由接口权限兜底，前端可按平台管理探测显示或始终显示链接）。
- README：新增两个环境变量、监控源接入步骤、Zabbix 版本前提（5.4+/6/7 API Token）、已知限制（自签证书需系统信任、跳转链接按标准 `tr_events.php`、不做静默/确认回写）。

## 11. 审计与安全

- 新增审计动作：`monitor.source.create`、`monitor.source.update`、`monitor.source.delete`、`monitor.mapping.update`。detail 不含 Token、不含密文；配置写操作与映射写操作审计失败即回滚并返回 500。
- Token 安全：AES-256-GCM 加密落库；接口响应只给 `token_set`；管理列表不回显；错误信息/日志替换 Token 为 `***`；不跟随重定向；请求只读方法白名单（`host.get`、`problem.get`、`trigger.get`、`item.get`）。
- 权限：查看走 `monitor:view` + 主机范围 deny 优先，SQL 分页前预过滤；管理接口仅平台管理员；未映射告警不向 scoped 用户泄露。
- 输入校验：URL 仅 http/https；名称/URL/间隔/指标 key/搜索长度限制；所有 SQL 参数化；`limit` 上限 500（管理主机列表）/200（告警列表）。

## 12. 测试与验收

**自动化测试（TDD）**

- 单元：密钥解析（base64/hex/非法长度）、AES-GCM 加解密与错密钥失败、映射规则（IP 命中、主机名/可见名大小写不敏感、歧义不映射、手工优先/手工解绑不自动回填）、Token 脱敏、URL/参数校验。
- fake Zabbix `httptest`：验证 Bearer 头、只读方法、JSON-RPC 错误、超时、重定向拒绝、Token 不出现在错误；拉取成功写快照。
- DB 集成（未设 `TEST_DATABASE_URL` 自动 skip，沿用现有模式与 `uuid.NewString()` 防碰撞）：源 CRUD、Token 密文落库与回显掩码、审计 fail-closed、手工映射与恢复自动、同步失败保留旧快照并置 degraded、成功后恢复与缺失告警置 resolved、7 天清理、告警列表可见性（全局、scoped allow、全局 allow + scoped deny、未映射仅全局）与分页过滤在 SQL 前完成。
- 前端（Vitest）：告警列表筛选/分页/降级提示/跳转链接、监控源表单不显示 Token、映射操作、主机详情监控区块降级与空态。

**交付判定（对应上游 M3“一个业务域的主机监控在一个页面看齐”）**

1. 管理员通过 API/页面配置两套 fake Zabbix（不同 Token），两源均同步成功；主机按 IP 与主机名自动映射，歧义/未匹配进入待映射，手工绑定后立即生效且下一次同步不被覆盖。
2. 主机详情能看到映射源的基础指标与最近告警；告警列表同时出现两源告警，可按业务域/状态/等级筛选、分页，并带 Zabbix 原始页面链接。
3. 仅对该业务域有 `monitor:view` 的用户只看到范围内主机的告警与指标；有 deny 的主机被隐藏；无权主机详情监控接口 403。
4. 停掉一套 fake Zabbix 并等一个同步周期：该源标“监控暂不可用”，旧快照仍展示，另一源正常，`/api/hosts`、任务、CMDB 等不受影响；恢复后下一周期自动转正常。
5. Token 不出现在任何接口响应、审计 detail、服务日志中；`COREOPS_SECRET_KEY` 缺失时保存源被拒绝，已有源降级而非明文回退。

## 13. 影响面

- 迁移 `0008_monitor.sql`；新包 `internal/monitor`；`internal/httpapi/monitor.go`；`internal/config` 新配置；`internal/server/server.go` 装配新路由与 poller。
- 前端新 API 模块、两个新页面、主机详情监控区块、路由与导航、README。
- 不修改现有隧道/节点/任务协议；不改控制节点；不新增第三方依赖。

## 14. 风险与待定

- **真实 Zabbix 未联调**：当前按标准 API 与 fake 服务开发；`problem.get` 的 `recent` 语义、`item.get` 的 `lastvalue` 字段、跳转链接 `tr_events.php` 在目标 Zabbix 版本（5.4/6.0/7.0）上需用业务方提供的真实地址与 Token 验收；若链接格式不同，后续把链接模板做成源配置。
- **自签证书**：默认用系统根证书校验 Zabbix HTTPS；内网自签证书需把 CA 加入系统信任或在后续版本增加每源 CA 配置（M3 不做跳过校验）。
- **密钥轮换**：更换 `COREOPS_SECRET_KEY` 会使既有 Token 无法解密；需在界面重新录入 Token（管理页明确提示）；未做多密钥轮换。
- **拉取负载**：4000 台主机每源每周期一次 `host.get`/`problem.get`/`item.get`（分批）；若源很多或指标项多，后续按需调大间隔或增量拉取。
- **告警语义**：依赖每轮全量 `problem.get` + 本地对账；源故障期间发生的告警恢复在恢复后的下一轮才被判定，恢复时间取本轮时间而非真实恢复时间（若 API 未返回 `r_clock`）。
- **已恢复保留**：默认 7 天（`COREOPS_MONITOR_RETENTION_DAYS`），是否需要更长待确认。
