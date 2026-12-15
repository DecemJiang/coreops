# 站点管理页面 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在页面中完成站点新建、查看站点节点、新建节点并复制一次性注册令牌。

**Architecture:** 复用现有 `GET/POST /api/sites`、`GET /api/nodes?site_id=`、`POST /api/nodes`；仅给站点创建补输入校验。前端新增 API 封装与 `/sites` 页面，沿用 Element Plus 与现有权限探测模式。

**Tech Stack:** Go 1.22+（net/http、pgx/v5）、Vue 3 + TypeScript strict + Element Plus、Vitest。

**Spec:** `docs/superpowers/specs/2026-12-15-site-management-design.md`

## Global Constraints

- 注释用中文，文件头、结构体/类、函数/方法注释齐全（AGENTS.md）。
- 不新增第三方依赖。
- 写操作后端按 `rbac.Decide`（平台管理员短路）判定，审计 fail-closed。
- 注册令牌只存在页面组件内存中，不写入日志、URL、localStorage。
- 前端请求统一走 `web/src/api/client.ts`。

## Review Focus

- 站点名称为空或纯空格 / 超过 100 字符 / 描述超过 500 字符：返回 400，不写 `site.create` 审计、不落库。
- 名称前后带空格：落库与审计使用去除首尾空白后的名称，避免重复站点。
- 无 `inventory:manage` 权限、或权限探测请求失败：页面不显示新建站点/新建节点按钮，但列表仍可见。
- 关闭令牌弹窗后，令牌文本不得再出现在页面 DOM 或组件状态中。
- 新建节点失败（如重名 409）：保留对话框并显示错误，不展示令牌。

---

### Task 1: 站点创建校验（后端）

**Files:**
- Modify: `internal/inventory/service.go`
- Modify: `internal/httpapi/inventory.go`（`createSite`）
- Test: `internal/inventory/service_test.go`
- Test: `internal/httpapi/inventory_test.go`

**Interfaces:**
- Produces: `func ValidateSite(s Site) error`（`internal/inventory`），合法返回 nil，否则包装 `ErrInvalid`；供 `POST /api/sites` 在写审计前调用。

- [ ] **Step 1: 写失败测试**

在 `internal/inventory/service_test.go` 新增纯单测：

```go
func TestValidateSite(t *testing.T) {
	// ""、纯空格、"a"+101 个字符 → errors.Is(err, ErrInvalid)
	// 100 个字符名称、501 个字符描述 → ErrInvalid
	// 合法名称与描述 → nil
}
```

在 `internal/httpapi/inventory_test.go` 新增集成测试 `TestCreateSiteValidatesInputBeforeAudit`：使用 `integrationPool`、平台管理员会话；先统计该 actor 的 `site.create` 审计数，提交空名称、纯空格名称、101 字符名称、501 字符描述各一次，断言均返回 400 且审计数不变；再提交 `{"name":"  站点名  ","description":"d"}`，断言返回 201、响应 `name` 为 `"站点名"`，`t.Cleanup` 删除该站点。

- [ ] **Step 2: 运行确认失败**

Run: `go test ./internal/inventory -run TestValidateSite` 与 `$env:TEST_DATABASE_URL="..."; go test ./internal/httpapi -run TestCreateSiteValidatesInputBeforeAudit`
Expected: FAIL（`ValidateSite` 未定义 / 空名称返回 201）

- [ ] **Step 3: 实现**

在 `internal/inventory/service.go` 增加 `unicode/utf8` 导入，实现：

```go
// ValidateSite 校验站点入参：名称去空白后非空且 ≤100 字符，描述 ≤500 字符
func ValidateSite(s Site) error
```

在 `internal/httpapi/inventory.go` 的 `createSite` 中，`decodeJSON` 后先 `req.Name = strings.TrimSpace(req.Name)`，调用 `inventory.ValidateSite(inventory.Site{Name: req.Name, Description: req.Description})`，失败走 `writeInventoryErr` 返回；之后才写审计与调用 `CreateSite`。

- [ ] **Step 4: 运行确认通过**

Run: `go test ./internal/inventory` 与带 `TEST_DATABASE_URL` 的 `go test ./internal/httpapi -run TestCreateSite`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/inventory/service.go internal/inventory/service_test.go internal/httpapi/inventory.go internal/httpapi/inventory_test.go
git commit -m "feat: validate site input before audit"
```

---

### Task 2: 站点管理页面（前端）

**Files:**
- Create: `web/src/api/sites.ts`
- Modify: `web/src/api/nodes.ts`
- Create: `web/src/pages/SitesPage.vue`
- Create: `web/src/pages/SitesPage.test.ts`
- Modify: `web/src/router.ts`
- Modify: `web/src/layouts/AppLayout.vue`

**Interfaces:**
- `web/src/api/sites.ts` 导出：
  - `interface Site { id: string; name: string; description: string }`
  - `listSites(): Promise<Site[]>`
  - `createSite(input: { name: string; description: string }): Promise<Site>`
  - `canManageInventory(): Promise<boolean>`（`/api/me` 的 `is_platform_admin` 或 `/api/grants` 中存在 `effect === "allow"` 且 `actions` 含 `inventory:manage`）
- `web/src/api/nodes.ts` 导出：
  - `NodeInfo` 增加 `last_seen_at?: string | null`
  - `listNodes(siteId?: string): Promise<NodeInfo[]>`（无参保持 `/api/nodes`，有参拼 `?site_id=`）
  - `createNode(siteId: string, name: string): Promise<{ node_id: string; registration_token: string }>`

- [ ] **Step 1: 写失败测试**

创建 `web/src/pages/SitesPage.test.ts`，参照 `MonitorSourcesPage.test.ts` mock `../api/client` 并 stub `ResizeObserver`。覆盖：
1. 渲染站点列表名称与描述；点击 `.view-nodes` 后按 `GET /api/nodes?site_id=s-1` 渲染节点名称/状态/版本/最近心跳。
2. 点击 `.add-site`，填写 `.site-name`、`.site-desc`，点击 `.submit-site`，断言 `POST /api/sites` 收到 `{name, description}`（名称去首尾空格）并刷新列表。
3. 点击 `.add-node`，填写 `.node-name`，提交后断言 `POST /api/nodes` 收到 `{site_id, name}`；令牌弹窗 `.token-value` 显示 `registration_token` 与 `node_id`；点击 `.close-token` 后页面 HTML 不再包含该令牌。
4. 权限返回非管理员且无 `inventory:manage` 时，不渲染 `.add-site` 与 `.add-node`；`/api/grants` 失败时同样隐藏。
5. 新建节点请求 reject `ApiError(409)` 时显示错误且不出现 `.token-value`。

- [ ] **Step 2: 运行确认失败**

Run: `cd web && npm test -- SitesPage`
Expected: FAIL（页面不存在）

- [ ] **Step 3: 实现**

- `web/src/api/sites.ts`：按 Interfaces 实现 `listSites`、`createSite`、`canManageInventory`（权限探测失败返回 false，与 `canManageCmdb` 模式一致但按接口约定 catch）。
- `web/src/api/nodes.ts`：按 Interfaces 扩展，保持 `TasksPage.vue` 现有 `listNodes()` 调用兼容。
- `web/src/pages/SitesPage.vue`：
  - 挂载时并行加载站点列表与 `canManageInventory()`。
  - 顶部“新建站点”按钮（有权限时显示，`class="add-site"`）；对话框含名称/描述输入与 `.submit-site`，前端要求名称非空，失败显示提示。
  - 站点表格列：名称、描述、操作（`.view-nodes`“查看节点”；有权限时 `.add-node`“新建节点”）。选中站点记录在 `selectedSite`，下方卡片显示标题与节点表格（名称、状态、版本、最近心跳，格式化为本地时间或 `-`）。
  - 新建节点对话框（`class="node-name"`、`.submit-node`）：提交成功后关闭输入框，打开令牌对话框，显示 `node_id` 与 `.token-value`（只读输入框或文本）与复制按钮（`navigator.clipboard.writeText`，失败提示），以及“令牌仅显示一次，关闭后无法再次查看”提示；关闭令牌对话框（`.close-token`）时清空令牌响应并刷新当前站点节点列表。
  - 加载/提交错误用 `ElMessage.error` 或对话框内错误文本，不泄露令牌。
- `web/src/router.ts`：新增 `{ path: "sites", component: SitesPage }` 与 import。
- `web/src/layouts/AppLayout.vue`：导航增加 `<router-link to="/sites">站点管理</router-link>`。

- [ ] **Step 4: 运行确认通过**

Run: `cd web && npm test` 与 `cd web && npm run build`
Expected: 全部 PASS，类型检查与构建通过

- [ ] **Step 5: 提交**

```bash
git add web/src/api/sites.ts web/src/api/nodes.ts web/src/pages/SitesPage.vue web/src/pages/SitesPage.test.ts web/src/router.ts web/src/layouts/AppLayout.vue
git commit -m "feat: add site management page"
```

---

## 最终验证

- `go test ./...`
- `cd web && npm test && npm run build`
