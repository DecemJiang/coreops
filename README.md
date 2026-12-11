# CoreOps

CoreOps 是内部使用的云端运维平台（PaaS 形态），用于管理散落在各机房与云上的服务器。

- **中心节点**：控制面与汇聚面，不直连内网主机，也不持有主机 SSH 凭据明文。
- **控制节点**：部署在站点内，主动出向连接中心，执行终端、文件传输与批量操作。
- **M1 能力**：浏览器内开终端、传文件、看录像，配套登录认证、RBAC 授权与审计哈希链。

更完整的设计见 `docs/superpowers/specs/2026-12-11-coreops-design.md`。

## 前置条件

- Go 1.22+（本仓库 `go.mod` 要求更高补丁版本时以 `go.mod` 为准）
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

- **删除有会话历史的主机返回 409**：`terminal_sessions.host_id` 外键没有 `ON DELETE` 级联，删除主机时若存在终端会话会被拒绝并返回 409 与“主机存在会话历史，无法删除”，以免丢失审计关联。需要后续任务定义归档或级联策略；当前冒烟测试会保留这类主机并打印 `cleanup skipped: host has session history (known FK limitation)`。
- 冒烟测试每次运行会创建新节点与主机，重复运行会在数据库中累积资源。
- M1 的录像落本地磁盘；隧道断开时未上传完的录像保留在节点本地，由节点在 M1.1 中重试上传，磁带/对象存储等长期存储不在 M1 范围内。

## 常用命令

```powershell
go test ./...                 # 单元测试（数据库测试自动跳过）
cd web; npm test; npm run build
go run ./scripts/gencert -dir data/tls
powershell -File scripts/smoke.ps1
```
