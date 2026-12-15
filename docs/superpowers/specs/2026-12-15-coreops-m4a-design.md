# CoreOps M4a 设计：上线前安全加固（危险命令管控与二次确认、审计导出）

日期：2026-12-15
状态：已确认
上游：`docs/superpowers/specs/2026-12-11-coreops-design.md`（M4 加固条目；本设计**替代**上游 §6.2“敏感操作管控在节点侧”的表述：交互式终端危险命令匹配改在中心终端网关侧完成）

本文件只写 M4 中“先上线”所需的范围；HA 多副本、节点灰度升级编排、200 并发压测属于 M4b，本文档不做。与上游冲突处（匹配位置）以本文档为准，实现后同步修订上游设计文档。

---

## 1. 意图与背景

M1–M3 已具备终端、SFTP、批量任务、CMDB、监控与审计哈希链，中心仅单副本运行。上线前不追求完整 M4，优先补齐上线评审最容易卡住的两项安全能力：

1. **危险命令管控与二次确认**：管理员配置危险命令正则规则；用户在 Web 终端执行命中命令时，按规则阻断或要求浏览器二次确认后放行；命中与决定写 fail-closed 审计。
2. **审计查询与导出**：管理员可按条件检索审计记录，导出 JSONL/CSV 并保留哈希链校验能力；导出动作本身写 fail-closed 审计。
3. **上线检查清单文档**：单副本部署/备份/密钥/公网暴露与已知限制写入 README。

## 2. 目标 / 非目标

**目标**

1. 平台管理员在页面/API 维护危险命令规则（名称、Go RE2 正则、动作 `block`/`confirm`、启用、说明）；非法正则/长度超限/未知动作在信任边界拒绝。
2. 浏览器终端输入在**中心终端网关**按行缓冲匹配规则（best-effort）：命中 `block` 时不向节点转发回车并向 shell 发送 Ctrl-C 清行，向浏览器提示已阻断；命中 `confirm` 时扣住回车，浏览器弹确认框，用户确认且审计成功后才放行回车，取消/超时发送 Ctrl-C 清行。
3. 规则变更对已打开的终端会话的后续输入立即生效，无需重开会话或重启服务；没有启用规则或未命中时终端行为与现状完全一致。
4. 阻断、确认放行、确认拒绝/超时均写审计（不含完整命令文本）；确认放行的审计写失败则不放行（fail-closed）。
5. 新增审计列表/查询/导出/验链接口与 `/audit` 页面；导出支持 JSONL/CSV，含 `prev_hash`/`hash`；导出前先写 `audit.export` 审计，失败则中止导出。
6. 不修改隧道协议、不修改控制节点、不重新发节点二进制；不新增 Redis/NATS/MinIO/新依赖。

**非目标（M4a 不做）**

- 内置审批单流程（提交-审批-执行状态机、审批人/通知）；`confirm` 仅由当前操作用户在浏览器确认。
- 批量任务/脚本/SFTP/节点升级的命令或动作管控（仅交互式终端输入；批量任务仍是结构化命令记录+审计）。
- 命令级精准拦截或防绕过承诺：变量拼接、别名、脚本、base64、heredoc、TUI 程序、非行编辑模式不在保障范围。
- HA 多副本、会话粘性路由、Redis/NATS、后台任务选主。
- 节点按站点灰度升级编排。
- 200 并发终端压测与容量基线。
- 审计日志保留期自动清理（沿用现状；不修改既有保留策略）。

**反目标**

- 规则匹配失败（数据库/规则加载错误）时放行输入。
- 确认放行在审计写库失败后仍下发到节点。
- 把完整命令文本写入审计 detail、日志或错误响应。
- 修改/破坏无命中时的终端输入输出、窗口调整、粘贴与已有会话收尾行为。
- 让无全局审计权限的用户导出其他主机的审计记录。

## 3. 约束

- 延续模块化单体 + PostgreSQL；新增迁移 `0010_m4a_security.sql`（规则表与审计查询索引）。
- 不新增第三方依赖；正则用 Go 标准库 `regexp`（RE2，天然拒绝回溯/后向引用）。
- 中心单副本：待确认状态保存在对应 WebSocket 连接的网关内存中，不落库；断线即丢弃待确认并关闭 shell。
- 注释中文，文件头/结构体/函数注释齐全（AGENTS.md）。
- 审计 fail-closed：规则 CRUD、确认放行、导出均在写库失败时中止操作并返回 500/拒绝放行。

## 4. 现状与可复用部分

- 浏览器输入全部经过 `internal/terminal/gateway.go` 的 `bridge`：当前把 `terminal_data`/`terminal_resize` 帧原样转发节点，节点 `writeTerminal` 直接写 shell。流控/确认逻辑加在网关侧即可，节点无需改动。
- 网关已有登录用户、主机、会话 ID、账户别名与 `Auditor.Log`；主机授权在升级 WebSocket 前完成。
- `audit.Service` 已有 `Log`（fail-closed）与 `Verify`（整链重算）；哈希规范在 `internal/audit/audit.go` 注释中定义，导出直接复用该规范输出的字段。
- RBAC 授权动作与 `inventory.Store.ListGrantsForUser` 可复用于“全局 `audit:view` 且无 deny”判定（与 M3 监控全局判定同模式）。
- 审计表已有 `(ts)`、`(actor_id)` 索引；新增动作/目标索引后支持筛选。
- 前端已有 `web/src/terminal/socket.ts`、`TerminalPage.vue`、`AppLayout.vue` 导航与 Element Plus 页面模式。

## 5. 方案取舍

**危险命令匹配位置**

- A：节点侧匹配（上游 §6.2 字面方案）：中心随 `terminal_open` 下发规则快照，节点按行匹配并新增隧道帧上报命中/确认结果，中心写审计后经浏览器确认再回传节点。
  - 优点：符合上游原文；匹配不占中心 CPU。
  - 代价：改隧道协议、节点二进制、中心网关与前端；上线前需升级全部控制节点；规则变更需额外推送或只对新会话生效；批量任务复用困难。
- B（选中）：中心终端网关匹配。浏览器输入本来就 100% 经网关，网关按会话维护行缓冲与待确认状态；命中时扣住回车，阻断/取消向节点发 `\x03` 清行，确认放行前先写审计再发回车；新增浏览器 WebSocket 事件帧与确认帧。
  - 理由：不动节点与隧道协议，上线风险最小；规则修改即时生效；审计与放行在同一请求链路，fail-closed 直接；后续批量任务可复用匹配器。代价是修订上游 §6.2 的“节点侧”表述；中心需对输入做行缓冲与正则匹配（输入流量 KB/s 级，可忽略）。
- C：只阻断不确认。实现最小但不满足“二次确认”目标。

**审计导出权限**

- A（选中）：平台管理员，或持有全局 `audit:view` allow 且没有任何 `audit:view` deny 的用户可查询/导出全部审计；仅有主机/业务域/tag 范围 `audit:view` 的用户维持现有会话/录像可见性，不能使用全局审计列表与导出（返回 403）。
  - 理由：审计记录包含登录、授权、规则等无主机归属的全局事件，按主机范围过滤无法完整隔离且易泄露其他主机信息。
- B：任何 `audit:view` 持有者均可导出并按目标主机过滤。规则复杂、全局事件无法归属、易越权。

**导出格式**

- A（选中）：JSONL 与 CSV，逐行包含 `id/ts/actor_id/actor_username/action/target_type/target_id/detail/prev_hash/hash`，按 `id ASC` 流式输出；哈希链校验由“验链”接口完成整链校验；过滤后的导出不保证链连续，但每条记录仍可用 `prev_hash`/`hash` 复核内容。
- B：压缩包 + 清单文件 + 离线校验脚本。运维体验更完整但增加打包流式与脚本维护，留给后续。

## 6. 配置

- 不新增环境变量。
- 常量：二次确认超时 30s；规则名称 ≤100 字符、正则 ≤500 字符、说明 ≤500 字符；启用规则上限 200 条（超过创建/更新返回 400）；审计列表/导出搜索参数与时间范围校验失败返回 400；列表 `limit` 默认 50、上限 200。
- 迁移 `0010_m4a_security.sql`（见 §7）。

## 7. 数据模型（迁移 `0010_m4a_security.sql`）

```
danger_rules (
  id uuid pk default gen_random_uuid(),
  name text not null unique,
  pattern text not null,
  action text not null check (action in ('block','confirm')),
  enabled boolean not null default true,
  description text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
)
```

- 审计表只加索引，不改结构：`CREATE INDEX ON audit_logs (action); CREATE INDEX ON audit_logs (target_type, target_id);`。
- 规则不预置启用项（默认空表）；README 提供示例规则（如 `rm -rf /`、`reboot`、`shutdown`、`mkfs`），管理员按需启用。

## 8. 危险命令匹配与确认流程

### 8.1 匹配器（纯函数/状态机，可单测）

- 输入：浏览器 `terminal_data` 解码后的原始字节；正则规则列表（已编译）。
- 按行维护匹配缓冲：
  - 普通可打印 UTF-8 字符追加；`\b`/`\x7f` 删除最后一个字符；`\x03`、`\x15` 清空当前行缓冲。
  - `\r` 或 `\n` 视为回车提交当前行（`\r\n` 按一次回车处理）；把当前行与每条启用规则匹配。
  - ANSI 转义序列（CSI/OSC 等）不进入匹配缓冲，尽力跳过状态（`\x1b[`…终止字节）。
  - 其他控制字符不进入缓冲但仍按原字节转发。
- 命中判定：所有启用规则中，`block` 优先于 `confirm`；同动作多条命中取 `created_at`/`id` 最早的一条作为展示规则（确定性）。
- 行为（尽力而为的前提是不破坏正常交互）：
  - **未命中**：字节（含回车）按原顺序转发节点，与现状一致。
  - **命中 block**：不转发该回车；向节点发送 `\x03`（Ctrl-C）清掉 shell 当前命令行；清空本行缓冲；通过服务端事件通知浏览器规则已阻断。若同一输入帧在回车后还有后续字节（如多行粘贴），丢弃该帧剩余字节，避免被阻断命令的后半段被执行。
  - **命中 confirm**：不转发该回车；将同一输入帧剩余字节暂存；记录待确认请求（随机 request_id + 规则信息 + 超时计时）。进入待确认期间：
    - 收到浏览器确认 `approve=true`：中心先写审计 `terminal.command_confirmed`；审计成功后才向节点转发被扣住的回车，随后按顺序把暂存字节继续喂给匹配器（可能再次命中规则）；审计失败按拒绝处理。
    - 收到匹配当前待确认 request_id 的 `approve=false`、或超时 30s：向节点发送 `\x03`，丢弃暂存字节，清空行缓冲，写审计 `terminal.command_rejected`（失败只记日志，拒绝本身不撤销）。
    - **仅在存在待确认请求且 request_id 与之匹配时**处理 `terminal_confirm`；不存在待确认请求、request_id 不匹配或同一请求的重复确认帧一律忽略（不向节点发 `\x03`、不写审计、不影响当前已输入内容），避免超时后迟到点击误清掉下一行输入。
    - 待确认期间浏览器再发普通 `terminal_data`：丢弃（不转发、不缓存；避免在确认框后偷跑输入），`terminal_resize` 照常转发。
  - 匹配/规则加载失败（SQL 错误或编译异常）：按失败关闭处理——不转发该回车，向节点发 `\x03`，清空本行缓冲；向浏览器发送普通非致命提示帧 `terminal_notice`（不关闭会话、不写 `error` 帧），文案“危险命令规则暂不可用，输入未执行”，记录服务端日志。
- 每个回车/输入帧评估时通过规则查询接口读取当前启用规则（单条索引查询，性能可接受），因此管理员修改/停用规则对已打开会话的下一行立即生效。
- 局限（写入 README 与代码 `shortcut:` 注释）：非行编辑模式、TUI、shell 中粘贴多行被截断、行内快捷键/补全改写缓冲、通过脚本/编码/变量绕过等情形不保证拦截；这是 best-effort 安全提示，不是强制隔离。

### 8.2 审计

- 新增动作（detail 只含 `session_id`、`host_id`、`account_alias`、`rule_id`、`rule_name`、`action`，可选 `reason`，**不含命令文本**）：
  - `terminal.command_blocked`：命中阻断规则时；目标 `terminal_session`。
  - `terminal.command_confirmed`：用户确认放行前 fail-closed 写入；目标 `terminal_session`。
  - `terminal.command_rejected`：用户取消或超时（`reason: canceled|timeout`），或确认放行时审计写入失败按拒绝处理（`reason: audit_failed`）；目标 `terminal_session`。
- 阻断/拒绝本身的审计写失败只记日志，不改变已阻断/拒绝的结果；确认放行的审计写失败必须转为拒绝。
- 审计写入使用中心已有 `audit.Service.Log`。

### 8.3 WebSocket 帧扩展（浏览器 ↔ 中心网关，仅网关层）

- 中心 → 浏览器：
  - `terminal_danger`：`{type:"terminal_danger", payload:{request_id?, action:"block"|"confirm", rule_id, rule_name, description}}`。`block` 无需 `request_id`。
  - `terminal_danger_expired`：`{type:"terminal_danger_expired", payload:{request_id}}`；30s 超时后通知浏览器关闭确认框。
  - `terminal_notice`：`{type:"terminal_notice", payload:{code:"danger_rule_unavailable", message:"危险命令规则暂不可用，输入未执行"}}`；非致命提示，浏览器提示后会话保持可用。
- 浏览器 → 中心：
  - `terminal_confirm`：`{type:"terminal_confirm", payload:{request_id, approve:boolean}}`；网关处理，不转发节点。
- 这些帧只存在于浏览器与中心之间；隧道协议（`internal/tunnel`）与节点（`internal/nodeagent`）不改。

## 9. 接口

所有接口要求登录（`RequireUser`）。

### 9.1 危险命令规则（平台管理员 `requirePlatformAdmin`）

- `GET /api/danger-rules`：返回全部规则列表（含禁用），字段 `id,name,pattern,action,enabled,description,created_at,updated_at`。
- `POST /api/danger-rules`：`{name, pattern, action, enabled?, description?}`；校验名称非空且 ≤100 且唯一、pattern 非空 ≤500 且 `regexp.Compile` 通过、action 为 `block|confirm`、description ≤500、启用规则不超过 200 条。写 `danger_rule.create` 审计（detail：id、name、pattern、action、enabled）fail-closed，失败回滚。
- `PUT /api/danger-rules/{id}`：全量替换可编辑字段（默认 `enabled=true`）；同上校验；写 `danger_rule.update` 审计（detail 只记变更字段名，不记值）fail-closed。
- `DELETE /api/danger-rules/{id}`：不存在 404；写 `danger_rule.delete` 审计（detail：id、name）fail-closed。
- 非管理员一律 403。规则校验失败 400，不泄露其他内部信息。

### 9.2 审计查询、导出与验链

- 权限（查询、导出、验链共用）：平台管理员，或持有全局 `audit:view` allow 且不存在任何带 `audit:view` 的 deny 授权；否则 403。无授权查询失败按 500 处理。
- 过滤参数（查询与导出共用）：
  - `from`、`to`：RFC3339 时间，半开区间 `[from, to)`；缺省不限；解析失败或 `from > to` 返回 400。
  - `action`：精确匹配动作名，≤100 字符。
  - `actor`：用户名精确匹配（关联 `users.username`），≤100 字符。
  - `host_id`：UUID；匹配 `target_type='host' AND target_id=<id>` 或 `detail->>'host_id'=<id>`（覆盖终端/主机类事件）。
  - `target_type`、`target_id`：精确匹配，各 ≤100 字符。
  - 参数做长度限制，SQL 全参数化。
- `GET /api/audit/logs?...&limit=&offset=`：
  - 按 `id DESC` 返回 `{items:[{id,ts,actor_id,actor_username,action,target_type,target_id,detail,prev_hash,hash}], total}`；`prev_hash`/`hash` 为 64 位 hex 字符串；`detail` 为 JSON 对象原样返回；`limit` 默认 50、上限 200，`offset` ≥0。
  - 仅用于页面展示与分页；导出不复用该分页接口。
- `GET /api/audit/export?format=jsonl|csv&<过滤参数>`：
  - `format` 必填，未知值 400。
  - 先查询当前 `MAX(audit_logs.id)` 作为导出快照上界 `up_to_id`（空表为 0），再写审计 `audit.export`（detail：format、过滤参数与 `up_to_id`；fail-closed，写失败返回 500 不导出），然后只查询 `id <= up_to_id` 且满足过滤条件的记录按 `id ASC` 流式输出。这样导出不包含本次 `audit.export` 自身，也不包含导出开始后并发写入的记录（审计只追加，已存在行内容不变），结果可复现；`Content-Disposition: attachment; filename="audit-<时间>.<jsonl|csv>"`。
  - JSONL：每行一个 JSON 对象，字段同列表项（含 `detail` 对象与 hex 哈希）。CSV：UTF-8 带 BOM 可选，首行表头 `id,ts,actor_id,actor_username,action,target_type,target_id,detail,prev_hash,hash`，`detail` 为 JSON 字符串；标准 CSV 引号转义。
  - 过滤不改变记录内容；每条记录保留自身 `prev_hash`/`hash` 供复核。
- `POST /api/audit/verify`：调用 `audit.Service.Verify` 重算整链；返回 200 `{ok:true}` 或 200 `{ok:false, message:"..."}`（消息含第一条损坏记录 id）；验链本身不写审计。

## 10. 实现结构

- `internal/danger`（新包）：
  - `model.go`/`store.go`：规则结构、校验、PostgreSQL CRUD（含名称唯一与启用上限）、`Match(ctx, line)`/`EnabledCompiled` 查询；审计写操作在服务层事务内 `LogTx` 或沿用先审计后写入；确保 CRUD 与审计 fail-closed 一致（优先同事务：store 提供 `Create/Update/Delete` 接收 audit callback 或服务层事务）。
  - `matcher.go`：输入行缓冲状态机与规则匹配纯函数（可单测，不依赖 DB）；输出动作（forward bytes / block / confirm / fail-closed）。
  - `service.go`：参数校验、审计动作组装、规则查询给网关用。
- `internal/terminal/gateway.go`：
  - 注入规则查询接口与 `Auditor`（已有）；`bridge` 的浏览器读循环改为经输入过滤器处理 `terminal_data`，处理 `terminal_confirm`；新增事件下发（`writeBrowser` 加互斥保护）；确认超时用 timer/协调 goroutine，注意与读循环、收尾 `end` 的同步与幂等；待确认状态只在内存。
  - 无规则或匹配器无命中时保持与现状相同的转发顺序与帧内容（测试锁定）。
- `internal/audit`：查询/导出所需的行结构与过滤查询（或放 `internal/httpapi/audit.go` 内直接 SQL；优先复用 `audit.Service` 的规范 JSON/哈希格式一致性）；`Verify` 保持现有签名并按错误信息返回。
- `internal/httpapi/audit.go`（新文件）：审计查询/导出/验链路由与权限判定、CSV/JSONL 流式输出、导出审计 fail-closed。
- `internal/httpapi/danger.go`（新文件）：规则 CRUD 路由（平台管理员）与薄 handler。
- `internal/server/server.go`：构造 danger 服务并注入终端网关；注册审计与规则路由；不新增后台 goroutine、不改节点。
- 迁移 `0010_m4a_security.sql`。
- 前端：
  - `web/src/terminal/socket.ts`：解析 `terminal_danger`、`terminal_danger_expired`，新增 `onDanger`/`onDangerExpired` 回调与 `confirmDanger(requestId, approve)` 发送 `terminal_confirm`；现有数据帧行为不变。
  - `web/src/pages/TerminalPage.vue`：收到 `confirm` 规则命中时显示模态确认框（规则名/说明，按钮“执行/取消”）；`block` 显示警告提示；超时关闭确认框；`TerminalPage` 需避免确认框抢走键盘焦点导致误输入（弹窗期间终端禁用输入或由服务端丢弃输入）。
  - `web/src/pages/DangerRulesPage.vue` + 测试：平台管理员规则列表/新增/编辑/删除/启用开关，展示正则与动作。
  - `web/src/api/audit.ts` + `web/src/pages/AuditPage.vue` + 测试：审计列表（时间范围、动作、用户、主机筛选、分页）、导出 JSONL/CSV、验链按钮与结果提示、权限错误提示。
  - `router.ts`、`AppLayout.vue`：新增 `/settings/danger-rules`（危险命令规则）与 `/audit`（审计日志）路由及导航。
- 文档：README 增加危险命令规则、二次确认、审计查询/导出/验链、上线检查清单（单副本部署、TLS 与反代/WAF、备份恢复、密钥配置、公网暴露清单）与已知限制；同步上游设计 §6.2 匹配位置描述。

## 11. 安全与审计

- 规则 CRUD 仅平台管理员；所有写失败回滚、审计 fail-closed。
- 规则匹配失败 fail closed（不转发回车）；确认放行审计成功才放行。
- 审计导出仅全局审计权限；导出动作先写审计，失败不输出数据；不把查询结果写入日志。
- 规则/审计查询参数长度限制与 SQL 参数化；CSV 标准转义。
- 浏览器确认弹窗是用户提示与留痕机制，不是防恶意用户手段：有终端授权的用户仍可通过脚本/批量任务等方式操作主机（批量任务另有其自身审计与 RBAC）。

## 12. 测试与验收

**自动化测试（TDD）**

- 匹配器单元：普通行未命中原样转发；`\r\n`、`\n`；退格/Ctrl-C/Ctrl-U；ANSI 转义序列不进入缓冲；block 优先于 confirm；多规则确定性选择；命中 block 输出 Ctrl-C 且不发回车；命中 confirm 扣住回车、剩余字节暂存、批准后继续匹配、拒绝丢弃暂存；规则查询失败 fail-closed。
- 网关 WebSocket 集成（fake Peer + httptest）：无规则时行为与现状一致；block 发 `\x03` 不发 `\n` 并推送 `terminal_danger`；confirm 弹窗帧、批准审计后发回车、审计失败转拒绝、取消/超时发 `\x03` 并写审计；无待确认/request_id 不匹配/重复确认帧被忽略且不清行；待确认期间普通输入被丢弃、resize 仍转发；规则加载失败发 `terminal_notice` 不发 `error` 且会话继续可用；会话关闭清理 timer。
- 规则 DB/API：非管理员 403；非法正则/空名/超长/未知 action/重名/超过 200 条返回 400；CRUD 成功写审计；审计失败回滚（nil auditor/失败注入）。
- 审计 API/DB：权限（管理员、全局 allow、全局 allow+主机 deny、仅 scoped `audit:view` 403、无关用户 403）；过滤（时间半开区间、action、actor、host_id 覆盖 host 目标与 detail.host_id、target）；分页与排序；导出 JSONL/CSV 内容与哈希 hex 正确、审计失败返回 500 无数据；`audit.Export` 先于查询写入；不指定过滤条件导出时结果不含本次 `audit.export`，且导出后新增的审计记录不出现在该次导出中；验链接口正常与篡改后 `ok:false`。
- 前端 Vitest：TerminalSocket 危险帧/非致命提示帧/确认帧、TerminalPage 确认框/阻断提示/超时关闭/规则不可用提示且会话不中断、DangerRulesPage CRUD 校验与错误提示、AuditPage 筛选/导出/验链/403。
- 迁移测试更新到 `0010`。

**交付判定**

1. 管理员配置 block 规则 `rm\s+-rf\s+/` 与 confirm 规则 `reboot`；在浏览器终端输入命中 block 命令：命令未执行（shell 回到提示符）、页面出现阻断提示、审计出现 `terminal.command_blocked`；输入 `reboot` 弹确认框，取消/超时不执行并写 `terminal.command_rejected`，确认后执行并写 `terminal.command_confirmed`；停用规则后下一行立即不再拦截。
2. 审计写库失败时，确认不会放行命令；阻断仍生效。
3. 全局审计权限用户在 `/audit` 可按时间/动作/用户/主机筛选、导出 JSONL/CSV，导出动作出现 `audit.export` 记录；改动一条审计记录后点击验链返回 `ok:false` 并指出记录 id。
4. 仅持有主机范围 `audit:view` 的用户访问审计列表/导出返回 403；非管理员访问规则 CRUD 返回 403。
5. 未配置任何启用规则时，终端输入输出、窗口调整、退出与录像行为与改造前一致；`go test ./...`、前端测试与构建通过。

## 13. 影响面

- 新增迁移 `0010_m4a_security.sql`、新包 `internal/danger`、`internal/httpapi/danger.go`、`internal/httpapi/audit.go`。
- 修改 `internal/terminal/gateway.go` 与其测试、`internal/audit`（如导出查询辅助）、`internal/server/server.go`。
- 前端 `socket.ts`/`TerminalPage.vue`、新 `DangerRulesPage.vue`/`AuditPage.vue`/`api/audit.ts`、`router.ts`/`AppLayout.vue`、README。
- 不改 `internal/tunnel`、`internal/nodeagent`、节点升级包与现有监控/任务行为；不新增依赖。

## 14. 风险与待定

- **best-effort 限制**：只做交互式终端按行匹配；无法防变量/别名/脚本/base64/TUI/多行粘贴绕过；上线材料需如实说明。
- **确认时机与 shell 状态**：确认弹窗期间用户键盘输入会被丢弃；若 shell 已收到前导字符，取消通过 Ctrl-C 清行，在个别 TUI/非常规 readline 模式下可能表现异常；按行缓冲对 tab 补全、方向键历史改写后的实际命令可能不准确。
- **单副本约束**：待确认状态在网关内存，中心重启/断线会终止会话；M4a 不做多副本。
- **审计导出规模**：列表分页有上限；导出流式无行数上限，超大区间可能耗时较长；前端下载方式在实现时按浏览器内存选择（GET 下载或 fetch blob），大导出性能后续优化。
- **验链全表重算**：数据量大时同步接口耗时；后续可改后台任务/离线校验工具。
- **审批流/HA/灰度/压测**：明确留给 M4b，不阻塞首期上线。
