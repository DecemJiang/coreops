# 开发测试环境

> ⚠️ 本文件含明文凭据，仅限内部使用：不要发到公开仓库、群聊或工单附件；对外分享前先脱敏。

## 服务器

| 项 | 值 |
|---|---|
| 地址 | `192.168.30.52` |
| 用途 | 开发与集成测试（PG、Redis、端到端冒烟） |
| 接入方式 | 通过 uniterm MCP 连接（无需额外跳板/VPN 配置） |

## PostgreSQL

| 项 | 值 |
|---|---|
| 地址 | `192.168.30.52:5432` |
| 用户 | `coreops-dev` |
| 密码 | `mdfjaeYFHw486ZHb` |
| 用途 | 开发库与 `TEST_DATABASE_URL` 指向的集成测试库 |

连接串示例：

```
postgres://coreops-dev:mdfjaeYFHw486ZHb@192.168.30.52:5432/coreops?sslmode=disable
```

跑需要数据库的测试：

```powershell
$env:TEST_DATABASE_URL="postgres://coreops-dev:mdfjaeYFHw486ZHb@192.168.30.52:5432/coreops?sslmode=disable"
go test ./...
```

## Redis

| 项 | 值 |
|---|---|
| 地址 | `192.168.30.52:6379` |
| 密码 | `q1w2e3r4` |

M1 不依赖 Redis；M4 引入多副本会话时使用。

## 使用约定

- 这是共享测试环境，测试数据可以随时清空；不要在此存放需要长期保留的数据。
- 集成测试应自己创建/清理测试数据，避免影响他人。
- 数据库与 Redis 仅在内网可达，不要在公网暴露。
