# CoreOps

[**English**](README.md) | [**简体中文**](README.zh-CN.md)

CoreOps is a self-hosted, browser-based server operations platform for managing servers spread across data centers and cloud networks. It provides terminal access, file transfer, batch execution, asset inventory, monitoring aggregation, fine-grained RBAC, and tamper-evident auditing — without requiring VPNs, remote desktops, or an on-site bastion host.

## Features

- **Web terminal & session recording** — Open SSH sessions directly in the browser with xterm.js; every session is recorded as asciicast v2 and can be replayed.
- **File transfer** — Browser-based SFTP upload/download through the control node.
- **Batch tasks** — Run commands or scripts and deploy files across hosts by host list, business domain, tag, or node, with batching, concurrency limits, retries, and backup-based rollback for file deployments.
- **CMDB** — Centralized server asset records with custom fields, change history, CSV import, and multi-condition search.
- **Monitoring aggregation** — Read-only integration with multiple Zabbix instances, automatic/manual host mapping, host metrics, and a unified alert list.
- **RBAC** — Action × resource scope × host account authorization with default-deny, deny-overrides-allow, and scope-constrained delegation (`grant:manage`).
- **Audit** — Append-only audit log with hash chaining, filtering, JSONL/CSV export, and chain verification.
- **Danger command controls** — Configurable `block` / `confirm` rules evaluated at the central terminal gateway for interactive sessions.
- **Authentication** — Local accounts and LDAP, with an `Authenticator` interface for future providers.
- **Node management** — One-time registration tokens, mTLS outbound tunnels, certificate-based node identity, and versioned node upgrades.

## Architecture

```text
                         ┌──────────────────────── Center (coreops-server) ────────────────────────┐
  Browser ──HTTPS/WSS──▶ │ Web UI (Vue 3)  │  Go modular monolith                                    │
                         │ auth │ rbac │ inventory │ cmdb │ task │ terminal gateway │ monitor │ audit │
                         │ PostgreSQL │ local disk (CA, recordings, backups)                       │
                         └───────────────────────────────▲─────────────────────────────────────────┘
                                                         │ mTLS, outbound-only from nodes
                         ┌───────────────────────────────┴─────────────────────────────────────────┐
                         │ Control node (coreops-node, Go binary)                                  │
                         │ tunnel client │ credential store │ SSH/SFTP │ task runner │ recorder      │
                         └───────────────────────────────┬─────────────────────────────────────────┘
                                                         │ SSH / SFTP
                                                   Managed hosts
```

- **Center**: control plane and aggregation point. It never stores plaintext host credentials and never connects directly to managed hosts.
- **Control node**: deployed inside each site. It connects outbound to the center, decrypts host credentials locally, and executes terminal, file transfer, and batch operations.

## Security Model

- Host credentials are encrypted in the browser with the target node's public key; the center only stores ciphertext, and only the node can decrypt it.
- Nodes only make outbound connections to the center; communication uses mutual TLS with certificates issued by the center's built-in CA.
- All operations are authorized server-side before any instruction is sent to a node.
- All state changes are written to a fail-closed audit log; interactive sessions are recorded.
- Plaintext credentials, private keys, session tokens, and full credential ciphertext never appear in logs.

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Go (standard library + `chi`, `gorilla/websocket`, `pgx/v5`) |
| Frontend | Vue 3, TypeScript (strict), Vite, Element Plus, xterm.js, asciinema-player |
| Database | PostgreSQL 16 (embedded SQL migrations) |
| Control node | Single Go binary (systemd or container) |
| Tests | Go `testing`, Vitest, end-to-end smoke test |

## Getting Started

### Prerequisites

- Go 1.27.5+ (see `go.mod`)
- Node.js 20+ and npm
- PostgreSQL 16
- Docker Desktop (only for the `docker compose` smoke test)

### Quick smoke test

One command builds everything, starts dependencies, and runs the end-to-end flow (login → create node → node online → add host → terminal → recording replay):

```powershell
powershell -File scripts/smoke.ps1
```

### Manual local run

1. Start PostgreSQL (or use `docker compose up -d postgres`).
2. Generate local TLS certificates: `go run ./scripts/gencert -dir data/tls`.
3. Build the frontend: `cd web && npm install && npm run build`.
4. Set the required environment variables (see below) and start the center: `go run ./cmd/coreops-server`.
5. Open `https://localhost:8443` and log in with the bootstrap admin.

For step-by-step instructions on creating nodes, hosts, accounts, task examples, node upgrades, and all environment variables, see the [Operations Guide (Chinese)](docs/operations-zh.md).

### Essential environment variables

**Center (`coreops-server`)**

| Variable | Description |
|---|---|
| `COREOPS_DATABASE_URL` | PostgreSQL connection string (required) |
| `COREOPS_LISTEN` | Listen address, default `:8080` |
| `COREOPS_DATA_DIR` | Data directory for CA, recordings, etc., default `./data` |
| `COREOPS_TLS_CERT` / `COREOPS_TLS_KEY` | HTTPS certificate and key (must be set as a pair) |
| `COREOPS_WEB_DIR` | Built frontend directory, default `./web/dist` |
| `COREOPS_BOOTSTRAP_ADMIN_USER` / `COREOPS_BOOTSTRAP_ADMIN_PASSWORD` | Initial admin account created when `users` is empty |
| `COREOPS_SECRET_KEY` | 32-byte key (base64 or 64-char hex) for encrypting monitoring source tokens |

**Control node (`coreops-node`)**

| Variable | Description |
|---|---|
| `COREOPS_NODE_SERVER_URL` | Center URL (required), e.g. `https://center.example.com:8443` |
| `COREOPS_NODE_TOKEN` | One-time registration token; not needed after first registration |
| `COREOPS_NODE_CA_FILE` | CA file used to verify the center's server certificate |
| `COREOPS_DATA_DIR` | Node data directory for certificates, recordings, backups |

## Project Structure

```text
cmd/coreops-server/   Center entrypoint
cmd/coreops-node/     Control node entrypoint
internal/auth/        Authentication (local + LDAP) and sessions
internal/rbac/        Authorization decision engine
internal/inventory/   Sites, nodes, hosts, business domains, accounts
internal/cmdb/        Asset records and custom fields
internal/nodes/       Center CA, registration tokens, certificate issuance
internal/tunnel/      Tunnel protocol and center hub
internal/nodeagent/   Control node runtime
internal/sshx/        SSH connections and interactive shell
internal/terminal/    Center terminal gateway
internal/sftp/        SFTP orchestration
internal/recording/   asciicast recording and storage
internal/task/        Batch task scheduling and execution
internal/monitor/     Zabbix integration and alert aggregation
internal/danger/      Dangerous command rule matching
internal/audit/       Audit hash chain and queries
internal/httpapi/     HTTP handlers and middleware
internal/db/          Database connection and migrations
web/                  Vue 3 + TypeScript frontend
docs/                 Design documents, plans, and operations guide
```

## Documentation

- [Design Document (Chinese)](docs/superpowers/specs/2026-12-11-coreops-design.md)
- [Operations Guide (Chinese)](docs/operations-zh.md)
- [Future Development Roadmap & Checklist (Chinese)](docs/future-development-zh.md)
- Milestone designs: [M2](docs/superpowers/specs/2026-12-14-coreops-m2-design.md) · [M3](docs/superpowers/specs/2026-12-15-coreops-m3-design.md) · [M4a](docs/superpowers/specs/2026-12-15-coreops-m4a-design.md) · [RBAC Admin](docs/superpowers/specs/2026-12-15-rbac-admin-design.md) · [Site Management](docs/superpowers/specs/2026-12-15-site-management-design.md)

## Development

```bash
go test ./...                                  # Unit tests (DB tests skip if TEST_DATABASE_URL is unset)
go vet ./...
cd web && npm test && npm run build            # Frontend tests and build
powershell -File scripts/smoke.ps1             # End-to-end smoke test
```

## License

[MIT](LICENSE)
