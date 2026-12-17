# CoreOps

[**English**](README.md) | [**简体中文**](README.zh-CN.md)

CoreOps 是一个自托管、基于浏览器的云端运维平台（PaaS 形态），用于管理散落在各机房与云网络中的服务器。它提供 Web 终端、文件传输、批量执行、资产信息（CMDB）、监控聚合、细粒度 RBAC 与防篡改审计，无需 VPN、远程桌面或现场堡垒机。

## 主要能力

- **Web 终端与会话录像** —— 浏览器内基于 xterm.js 直接打开 SSH 会话；每个会话按 asciicast v2 录制，可随时回放。
- **文件传输** —— 通过控制节点提供浏览器内 SFTP 上传/下载。
- **批量任务** —— 按主机列表、业务域、标签或节点执行命令/脚本与分发文件，支持分批、并发控制、失败重试，以及文件分发的备份回滚。
- **CMDB 资产** —— 集中维护服务器资产记录，支持自定义字段、变更历史、CSV 导入与多条件检索。
- **监控聚合** —— 以只读方式接入多套 Zabbix，支持主机自动/手工映射、主机详情指标与全局告警列表。
- **RBAC 授权** —— 动作 × 资源范围 × 主机账户，默认拒绝、deny 优先，支持受范围约束的委派授权（`grant:manage`）。
- **审计** —— 只追加的审计日志与哈希链，支持筛选、JSONL/CSV 导出与整链校验。
- **危险命令管控** —— 可配置 `block` / `confirm` 规则，由中心终端网关对交互式会话按行匹配。
- **登录认证** —— 支持本地账号与 LDAP，预留 `Authenticator` 接口以便扩展。
- **节点管理** —— 一次性注册令牌、节点主动出向的 mTLS 隧道、基于证书的节点身份与版本化节点升级。

## 架构

```text
                         ┌──────────────────────── 中心节点 (coreops-server) ───────────────────────┐
 浏览器 ──HTTPS/WSS──▶  │ Web 前端 (Vue 3)  │  Go 模块化单体                                     │
                         │ auth │ rbac │ inventory │ cmdb │ task │ terminal gateway │ monitor │ audit │
                         │ PostgreSQL │ 本地磁盘 (CA、录像、备份)                               │
                         └───────────────────────────────▲─────────────────────────────────────────┘
                                                         │ mTLS，节点主动出向
                         ┌───────────────────────────────┴─────────────────────────────────────────┐
                         │ 控制节点 (coreops-node, Go 单二进制)                                    │
                         │ 隧道客户端 │ 凭据库 │ SSH/SFTP │ 任务执行器 │ 录制器                      │
                         └───────────────────────────────┬─────────────────────────────────────────┘
                                                         │ SSH / SFTP
                                                       纳管主机
```

- **中心节点**：控制面与汇聚面，不保存主机凭据明文，也不直连内网主机。
- **控制节点**：部署在各站点内，主动出向连接中心，在本地解密主机凭据并执行终端、文件传输与批量操作。

## 安全模型

- 主机凭据由浏览器使用目标节点公钥加密后提交；中心只保存密文，只有节点能解密。
- 节点只向中心发起出向连接，采用中心内置 CA 签发的证书进行双向 mTLS 认证。
- 所有发往节点的指令都先在服务端完成权限判定。
- 所有状态变更都写入 fail-closed 审计日志；交互式终端会话全程录像。
- 日志中不出现明文凭据、私钥、会话令牌或完整凭据密文。

## 技术栈

| 层 | 技术 |
|---|---|
| 后端 | Go（标准库 + `chi`、`gorilla/websocket`、`pgx/v5`） |
| 前端 | Vue 3、TypeScript（严格模式）、Vite、Element Plus、xterm.js、asciinema-player |
| 数据库 | PostgreSQL 16（内嵌 SQL 迁移） |
| 控制节点 | Go 单二进制（systemd 或容器） |
| 测试 | Go `testing`、Vitest、端到端冒烟测试 |

## 快速开始

### 前置条件

- Go 1.27.5+（以 `go.mod` 为准）
- Node.js 20+ 与 npm
- PostgreSQL 16
- Docker Desktop（仅 `docker compose` 冒烟测试需要）

### 一条命令冒烟

以下命令会完成构建、启动依赖并运行端到端流程（登录 → 建节点 → 节点上线 → 建主机 → 终端执行 → 录像回放）：

```powershell
powershell -File scripts/smoke.ps1
```

### 本地手动运行

1. 启动 PostgreSQL（或执行 `docker compose up -d postgres`）。
2. 生成本地 TLS 证书：`go run ./scripts/gencert -dir data/tls`。
3. 构建前端：`cd web && npm install && npm run build`。
4. 设置必要环境变量（见下表）并启动中心：`go run ./cmd/coreops-server`。
5. 打开 `https://localhost:8443`，使用初始管理员登录。

创建节点、主机、账户，任务示例，节点升级以及完整环境变量说明见 [使用说明](docs/operations-zh.md)。

### 核心环境变量

**中心（coreops-server）**

| 变量 | 说明 |
|---|---|
| `COREOPS_DATABASE_URL` | PostgreSQL 连接串（必填） |
| `COREOPS_LISTEN` | 监听地址，默认 `:8080` |
| `COREOPS_DATA_DIR` | 本地数据目录（CA、录像等），默认 `./data` |
| `COREOPS_TLS_CERT` / `COREOPS_TLS_KEY` | HTTPS 证书与私钥，必须成对配置 |
| `COREOPS_WEB_DIR` | 前端构建产物目录，默认 `./web/dist` |
| `COREOPS_BOOTSTRAP_ADMIN_USER` / `COREOPS_BOOTSTRAP_ADMIN_PASSWORD` | `users` 表为空时创建的初始管理员 |
| `COREOPS_SECRET_KEY` | 监控源 Token 加密密钥：32 字节 base64 或 64 位 hex |

**控制节点（coreops-node）**

| 变量 | 说明 |
|---|---|
| `COREOPS_NODE_SERVER_URL` | 中心地址（必填），如 `https://center.example.com:8443` |
| `COREOPS_NODE_TOKEN` | 一次性注册令牌；首次注册成功后可不设 |
| `COREOPS_NODE_CA_FILE` | 校验中心服务端证书的 CA 文件 |
| `COREOPS_DATA_DIR` | 节点数据目录（证书、录像、备份等） |

## 项目结构

```text
cmd/coreops-server/   中心入口
cmd/coreops-node/     控制节点入口
internal/auth/        认证（本地 + LDAP）与会话
internal/rbac/        授权判定引擎
internal/inventory/   站点、节点、主机、业务域、账户
internal/cmdb/        资产记录与自定义字段
internal/nodes/       中心 CA、注册令牌、证书签发
internal/tunnel/      隧道协议与中心 Hub
internal/nodeagent/   控制节点运行时
internal/sshx/        SSH 连接与交互终端
internal/terminal/    中心终端网关
internal/sftp/        SFTP 编排
internal/recording/   asciicast 录制与存储
internal/task/        批量任务调度与执行
internal/monitor/     Zabbix 接入与告警聚合
internal/danger/      危险命令规则匹配
internal/audit/       审计哈希链与查询
internal/httpapi/     HTTP handler 与中间件
internal/db/          数据库连接与迁移
web/                  Vue 3 + TypeScript 前端
docs/                 设计文档、实现计划与使用说明
```

## 文档

- [整体设计文档](docs/superpowers/specs/2026-12-11-coreops-design.md)
- [详细使用说明](docs/operations-zh.md)
- [未来开发路线图与目标清单](docs/future-development-zh.md)
- 阶段设计：[M2](docs/superpowers/specs/2026-12-14-coreops-m2-design.md) · [M3](docs/superpowers/specs/2026-12-15-coreops-m3-design.md) · [M4a](docs/superpowers/specs/2026-12-15-coreops-m4a-design.md) · [RBAC 管理](docs/superpowers/specs/2026-12-15-rbac-admin-design.md) · [站点管理](docs/superpowers/specs/2026-12-15-site-management-design.md)

## 开发

```bash
go test ./...                                  # 单元测试（未设置 TEST_DATABASE_URL 时数据库测试自动跳过）
go vet ./...
cd web && npm test && npm run build            # 前端测试与构建
powershell -File scripts/smoke.ps1             # 端到端冒烟测试
```

## 许可证

[MIT](LICENSE)
