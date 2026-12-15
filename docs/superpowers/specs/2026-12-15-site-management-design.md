# CoreOps 站点管理页面设计

日期：2026-12-15
状态：待确认

## 1. 意图与背景

目前新建站点、创建控制节点并获取一次性注册令牌只能直接调用接口，上线新机房时操作繁琐。需要一个页面让有权限的用户完成“建站点 → 在站点下建节点 → 复制注册令牌”的流程。

## 2. 目标 / 非目标

**目标**

1. 页面列出全部站点（名称、描述）。
2. 页面新建站点（名称、描述）。
3. 选中站点后展示该站点的节点列表（名称、状态、版本、最近心跳），可新建节点。
4. 新建节点成功后展示 `node_id` 与一次性 `registration_token`，支持复制，并明确提示仅展示一次、关闭后不再显示。
5. 写操作按钮仅对平台管理员或持有 `inventory:manage` 授权的用户显示；后端仍按 `rbac.Decide` 最终判定。
6. 后端 `POST /api/sites` 补齐站点入参校验（名称非空、长度上限），校验失败不写审计、不落库。

**非目标**

- 不做站点编辑、删除（当前无接口，删除还需处理节点依赖，后续需要再加）。
- 不做节点重发令牌、节点删除/吊销、节点升级页面。
- 不改节点注册/换证流程、隧道协议或控制节点二进制。
- 不做主机列表与站点的联动。

## 3. 现状与可复用部分

- 后端已有 `GET /api/sites`、`POST /api/sites`、`GET /api/nodes?site_id=`、`POST /api/nodes`（返回 `{node_id, registration_token}`），均要求登录，写操作要求 `inventory:manage`（平台管理员短路放行）。
- 前端已有 `web/src/api/client.ts`、导航 `AppLayout.vue`、路由 `router.ts` 与 Element Plus 页面模式；`web/src/api/nodes.ts` 已有 `listNodes`。
- 权限按钮判定沿用 `web/src/api/cmdb.ts` 的 `canManage...` 模式。

## 4. 方案取舍

- **A（选中）**：站点与节点在同一页面管理，站点列表 + 选中站点后的节点区域 + 新建节点后令牌弹窗。
  - 理由：覆盖上线新机房的完整流程，直接消除接口操作。
- **B**：只做站点列表与新建，节点仍走接口。
  - 理由不足：不能解决拿注册令牌的麻烦。

## 5. 设计

- 新增 `web/src/api/sites.ts`：`listSites`、`createSite`；`web/src/api/nodes.ts` 增加 `listNodes(siteId)`、`createNode(siteId, name)` 与类型。
- 新增页面 `web/src/pages/SitesPage.vue`，路由 `/sites`，导航增加“站点管理”：
  - 顶部“新建站点”按钮（有权限时显示），对话框输入名称（必填）与描述，提交调用 `POST /api/sites`，成功后刷新列表。
  - 站点表格：名称、描述、操作（查看节点 / 新建节点）。
  - 选中站点后在下方卡片显示节点表格：名称、状态、版本、最近心跳时间；加载 `GET /api/nodes?site_id=<id>`。
  - 新建节点对话框输入节点名称，提交 `POST /api/nodes`；成功后弹出令牌对话框，展示 `node_id` 与 `registration_token`，提供复制按钮与“仅显示一次”提示；关闭后清空页面状态中的令牌并刷新节点列表。
  - 写按钮基于 `canManageInventory()`（`/api/me` 平台管理员或 `/api/grants` 存在 allow 的 `inventory:manage`）显示；403 等错误给出提示。
- 后端：`inventory/service.go` 增加站点校验（名称去空白非空、≤100 字符；描述 ≤500 字符），`POST /api/sites` 在写审计前调用；错误映射沿用 `ErrInvalid` → 400。
- 令牌只存在于当前页面组件内存中，不写入日志、URL 或 localStorage。

## 6. 测试与验收

- 前端 Vitest（`SitesPage.test.ts`）：站点列表渲染；新建站点提交载荷与刷新；选中站点加载节点；新建节点后展示令牌、关闭后消失；无 `inventory:manage` 时不显示新建按钮；失败提示。
- 后端测试：`POST /api/sites` 空名称/超长名称返回 400 且不写审计，合法请求 201。
- 验收：有权限用户在页面创建站点、选中站点创建节点、复制注册令牌；`cd web && npm test && npm run build` 与 `go test ./...` 通过。
