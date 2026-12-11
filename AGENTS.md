# AGENTS.md — CoreOps 协作约定

本文件给所有在本仓库工作的 AI/人类工程师：先读它，再读设计与计划。

## 项目是什么

CoreOps 是内部使用的云端运维平台（PaaS 形态），管理散落在各机房/云上的服务器：

- **中心节点**：控制面与汇聚面，不直连、不持有服务器明文凭据。
- **控制节点**：部署在各站点内，主动出向连中心，执行终端、文件传输、批量操作。
- **M1 目标**：浏览器内开终端、传文件、看录像，配套认证授权与审计。

## 必读文档

| 文档 | 路径 |
|---|---|
| 设计（唯一事实源） | `docs/superpowers/specs/2026-12-11-coreops-design.md` |
| M1 实现计划 | `docs/superpowers/plans/2026-12-11-coreops-m1.md` |

设计与计划冲突时以设计为准；实现与两者冲突时，先改文档再改代码。

## 技术栈（M1 固定）

- Go 1.22+，模块 `github.com/coreops/coreops`
- PostgreSQL 16，pgx/v5；迁移为内嵌 SQL + `schema_migrations` 表
- HTTP：chi/v5；WebSocket：gorilla/websocket
- 控制节点：Go 单二进制（systemd 或容器）
- 前端：Vue 3 + Vite + TypeScript（`strict`）+ Element Plus + xterm.js + asciinema-player
- **M1 不引入 Redis、NATS、MinIO**；录像落本地磁盘，经 `Storage` 接口预留 S3

新增依赖前先说明理由；能用标准库解决的不要加包。

## 目录约定

```
cmd/coreops-server/      中心入口
cmd/coreops-node/        控制节点入口
internal/auth/           认证（本地 + LDAP）与会话
internal/rbac/           授权判定（纯函数）
internal/inventory/      站点/节点/主机/业务域/账户元信息
internal/nodes/          CA、注册令牌、证书签发
internal/tunnel/         隧道协议与中心 Hub
internal/nodeagent/      控制节点运行时
internal/sshx/           SSH 连接与交互终端
internal/terminal/       终端网关（中心）
internal/sftp/           SFTP 编排
internal/recording/      asciicast 录制与存储
internal/audit/          审计哈希链
internal/httpapi/        HTTP handler 与中间件
internal/db/             连接与迁移
web/                     前端
docs/superpowers/        设计与计划
```

按职责分文件，不按技术层堆大文件；同一功能改动的代码放在一起。

## 常用命令

```bash
# 全量单元测试（不需要数据库）
go test ./...

# 需要数据库的测试：未设置时自动 skip
$env:TEST_DATABASE_URL="postgres://coreops:coreops@localhost:5432/coreops?sslmode=disable"
go test ./...

# 起本地数据库
docker run -d --name coreops-pg -p 5432:5432 -e POSTGRES_USER=coreops -e POSTGRES_PASSWORD=coreops -e POSTGRES_DB=coreops postgres:16

# 前端
cd web
npm install
npm test
npm run build

# 端到端冒烟（Task 22 之后）
powershell -File scripts/smoke.ps1
```

## 安全红线（不可协商）

1. **中心不接触明文凭据**：只能存浏览器用节点公钥加密后的密文；明文不得出现在日志、错误信息、数据库、测试快照里。
2. **所有发往节点的指令前必须先做服务端权限判定**；前端隐藏按钮不算权限控制。
3. **所有状态变更必须写审计**；审计写库失败时操作必须中止（fail closed），不能"先干再说"。
4. **节点只出向**，双向 mTLS；中心不向节点建入向连接。
5. 日志里禁止出现密码、私钥、会话 token、完整凭据密文。

## 编码规范

- 遵循用户全局规则：**注释用中文**；文件头注释、类/结构体注释、函数/方法注释齐全；必要的行内注释。
- Go：错误用 `fmt.Errorf("...: %w", err)` 包装；不吞错；不改包级可变状态。
- 校验放在信任边界（HTTP 入口、节点帧入口），内部函数不再重复防御。
- 授权判定集中在 `rbac.Decide`，不要在各个 handler 里手写条件。
- 前端：TypeScript 严格模式；不引入状态管理库，用组合式函数；所有请求走 `web/src/api/client.ts`。
- 已知取舍用 `shortcut: <限制>, <何时升级>` 注释标注，例如终端帧 base64。

## 工作流程

1. 开工前读设计文档与当前任务在计划中的条目。
2. **TDD**：先写失败测试，再实现，再跑通，再提交。每个任务一次提交。
3. 只做计划里该任务的范围；发现计划有误先说明，再改计划。
4. 提交信息用 `feat:` / `test:` / `fix:` / `chore:` 前缀，正文写清动机。
5. 完成一个任务后运行受影响包的测试；结束前跑 `go test ./...` 与 `cd web && npm run build`。
6. 对外可见的行为变化同步更新设计文档或计划。

## 不要做的事

- 不要在 M1 引入 Redis/NATS/MinIO 或微服务拆分。
- 不要让中心持有主机 SSH 凭据明文，或让中心直连内网主机。
- 不要为"以后可能用到"加抽象、配置项或空实现。
- 不要删除或覆盖不属于本任务的用户改动。
- 不要跳过审计、权限判定或测试来"先把功能跑通"。
