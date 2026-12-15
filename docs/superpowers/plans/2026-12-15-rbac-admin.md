# 用户、用户组、角色与授权管理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 CoreOps 补齐用户、用户组、角色与授权管理（后端接口 + 前端系统管理页），并让组/角色权限在现有 `rbac.Decide` 判定中生效。

**Architecture:** 新增 `internal/admin` 包承载用户/组/角色/授权管理存储与校验；`inventory` 只扩展有效授权查询与授权创建字段；`auth` 增加停用用户拒绝；HTTP 新增 `internal/httpapi/admin.go` 管理接口；前端新增 `/admin` 页面与 `web/src/api/admin.ts`。核心判定引擎 `internal/rbac` 规则不变。

**Tech Stack:** Go 1.27（net/http、pgx/v5、bcrypt）、PostgreSQL 内嵌 SQL 迁移、Vue 3 + TypeScript strict + Element Plus、Vitest。

**Spec:** `docs/superpowers/specs/2026-12-15-rbac-admin-design.md`

## Global Constraints

- 注释用中文，文件头、结构体/类、函数/方法注释齐全（AGENTS.md）。
- 不新增第三方依赖；不引状态管理库。
- 所有状态变更先写审计、失败中止（fail closed）；密码哈希/明文不得出现在响应、日志、审计 detail。
- 平台管理员唯一来源是 `users.is_platform_admin`；`platform:admin` 不允许写入角色或授权（400）。
- 管理接口未登录 401、非管理员 403；前端隐藏按钮不算权限控制。
- 前端所有请求走 `web/src/api/client.ts`。

## Review Focus

- 已登录用户被停用后，携带旧 Cookie 访问任何需登录接口应立刻 401，且不能重新登录。
- 修改或删除角色/删除用户组/移除成员后，下一次请求的有效权限立即变化；被授权引用的角色删除返回 409，不留悬空引用。
- 非管理员持 `grant:manage` 尝试创建组授权、引用角色或授予 `platform:admin` 必须 403/400，不能绕过防提权。
- 管理员停用或取消自己的平台管理员标记返回 400，原账号与现有会话保持有效。
- LDAP 用户重置密码或修改显示名返回 400，不修改其密码哈希/显示名。

---

### Task 1: 迁移与有效授权解析

**Files:**
- Create: `internal/db/migrations/0009_rbac_admin.sql`
- Modify: `internal/rbac/rbac.go`
- Modify: `internal/inventory/model.go`
- Modify: `internal/inventory/repo.go`
- Modify: `internal/inventory/service.go`
- Test: `internal/rbac/rbac_test.go`
- Test: `internal/inventory/service_test.go`
- Test: `internal/inventory/repo_test.go`（新建，数据库集成，无 `TEST_DATABASE_URL` 时 skip）

**Interfaces:**
- `rbac.Grant` 增加 `SubjectType string`（空视为 `"user"`）与 `RoleID *uuid.UUID`。
- `rbac.IsAssignableAction(a Action) bool`：除 `ActionPlatformAdmin` 外的已定义动作常量返回 true。
- `rbac.KnownActions() []Action`：返回允许分配的全部动作常量。
- `inventory.Store` 增加：
  - `SubjectExists(ctx context.Context, subjectType string, id uuid.UUID) (bool, error)`
  - `RoleExists(ctx context.Context, id uuid.UUID) (bool, error)`
- `inventory.PGStore.ListGrantsForUser` 返回有效授权：直接授权 ∪ 组成员授权，动作为 `g.actions || coalesce(r.actions,'{}')`，`SubjectID` 改写为入参用户。

- [ ] **Step 1: 写迁移**

`0009_rbac_admin.sql` 包含：`alter table users add column is_active boolean not null default true;`、`user_groups`、`user_group_members`、`roles`；对 `grants` 执行：
`ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_type_check;`
`ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_id_fkey;`
`ALTER TABLE grants ADD CONSTRAINT grants_subject_type_check CHECK (subject_type IN ('user','group'));`
`ALTER TABLE grants ADD COLUMN role_id uuid REFERENCES roles(id);`
（迁移前检查库中实际约束名，若不同用对应名称删除。）

- [ ] **Step 2: 写失败测试**

`internal/rbac/rbac_test.go` 增加 `TestIsAssignableAction`（`host:terminal` true，`platform:admin` false，未知动作 false）。
`internal/inventory/service_test.go` 增加 `TestValidateGrantRejectsUnknownAction`（未知动作、`platform:admin` 均 `errors.Is(err, ErrInvalid)`）。
`internal/inventory/repo_test.go` 用 `TEST_DATABASE_URL` 建连接并 `db.Migrate`，测试 `TestListGrantsForUserExpandsGroupsAndRoles`：
- 建用户 U、组 G 并加 U 到 G、角色 R（`actions=['monitor:view']`）；
- 直接给 U 授权 `host:terminal`，给 G 授权 `actions=[]` 且 `role_id=R`（或 G 授权 `host:sftp` + G 另一个 role 授权）；
- 调 `PGStore.ListGrantsForUser(ctx,U)`，断言返回的每条 `SubjectID == U`，动作并集包含 `host:terminal`、`monitor:view`，删除成员关系后再次查询不再含组授权。

- [ ] **Step 3: 运行确认失败**

Run: `go test ./internal/rbac -run TestIsAssignableAction`；`go test ./internal/inventory -run TestValidateGrantRejectsUnknownAction`
Expected: 编译失败（方法/字段未定义）。

- [ ] **Step 4: 实现**

- `internal/rbac/rbac.go`：增加 `Grant.SubjectType`/`RoleID`、`IsAssignableAction`、`KnownActions`。
- `internal/inventory/service.go`：`ValidateGrant` 校验 `SubjectType` 为空或 `user`/`group`，每个 action 必须 `rbac.IsAssignableAction`，`actions` 与 `RoleID` 不能同时为空；tag/scope/effect 原校验保留。
- `internal/inventory/repo.go`：
  - `ListGrantsForUser` 查询用 `UNION ALL` 合并直接授权与 `user_group_members` 关联授权，`LEFT JOIN roles r ON r.id = g.role_id`，`select g.id, $1::uuid as subject_id, g.actions || coalesce(r.actions,'{}') as actions, ...`；空数组保持非 nil。
  - `CreateGrant` 插入 `subject_type`（空转 `user`）与 `role_id`。
  - 新增 `SubjectExists`（`user` 查 `users`，`group` 查 `user_groups`，未知类型返回 false,nil）与 `RoleExists`。
- `internal/inventory/model.go` 接口补两个方法；`internal/inventory/service_test.go`、`internal/httpapi/inventory_test.go` 的 `stubStore`/`stubInventoryStore` 补桩实现（返回 false,nil）。

- [ ] **Step 5: 运行确认通过**

Run: `go test ./internal/rbac ./internal/inventory`（带 `TEST_DATABASE_URL` 时含 repo 集成测试）
Expected: PASS

- [ ] **Step 6: 提交**

```bash
git add internal/db/migrations/0009_rbac_admin.sql internal/rbac internal/inventory
git commit -m "feat: expand effective grants with groups and roles"
```

---

### Task 2: 停用用户生效与用户管理接口

**Files:**
- Modify: `internal/auth/local.go`
- Modify: `internal/auth/sessions.go`
- Modify: `internal/auth/users.go`
- Create: `internal/admin/store.go`（`PGStore`、`Service`、错误定义与错误映射）
- Create: `internal/admin/user.go`（`User`、校验、服务方法）
- Create: `internal/httpapi/admin.go`（`Admin` handler、`Register`、`writeAdminErr`、用户路由）
- Modify: `internal/server/server.go`（构造并注册 `httpapi.NewAdmin`）
- Test: `internal/admin/user_test.go`
- Test: `internal/httpapi/admin_test.go`（数据库集成）

**Interfaces:**
- `admin` 错误：`ErrInvalid`、`ErrNotFound`、`ErrConflict`。
- `admin.User{ID uuid.UUID; Username, DisplayName, Source string; IsPlatformAdmin, IsActive bool; CreatedAt time.Time}` JSON 字段小写下划线。
- `admin.NewPGStore(pool *pgxpool.Pool) *PGStore`；`admin.NewService(store *PGStore) *Service`。
- `admin.Service`：
  - `ListUsers(ctx) ([]User, error)`
  - `CreateUser(ctx, username, displayName, password string, isAdmin bool) (User, error)`
  - `UpdateUser(ctx, actorID, targetID uuid.UUID, displayName string, isAdmin, isActive bool) (User, error)`
  - `ResetPassword(ctx, id uuid.UUID, password string) error`
- `admin.ValidatePassword(password string) error`（长度 8–72 字节）。
- `httpapi.NewAdmin(svc *admin.Service, inv inventory.Store, invSvc *inventory.Service, auditor *audit.Service) *Admin`；`Register(mux, sessions)`。
- `httpapi.Admin` 用户路由：`GET/POST /api/users`、`PUT /api/users/{id}`、`PUT /api/users/{id}/password`。

- [ ] **Step 1: 写失败测试**

`internal/admin/user_test.go`：`ValidatePassword` 7/73 字节失败、8/72 通过；`ValidateUsername` 去空格、空/含空格/超 64 字符失败。
`internal/httpapi/admin_test.go` 使用 `integrationPool`：
1. `TestAdminRoutesRequirePlatformAdmin`：未登录 401；普通用户 `GET/POST /api/users` 等 403。
2. `TestAdminCreatesUserAndPasswordNotLeaked`：管理员 `POST /api/users` 返回 201 且响应不含 `password`/`password_hash`；新用户用创建密码走 `Login` 成功；`audit_logs` 该 `user.create` detail 不含密码字符串；重复用户名 409，非法密码 400 且审计数不变。
3. `TestDisableUserRevokesSessionsAndLogin`：管理员创建用户并建会话，`PUT /api/users/{id}` `is_active:false` 后旧 Cookie 调 `/api/me` 返回 401，本地登录返回 401；重新启用后可登录。
4. `TestAdminCannotDisableOrDemoteSelf`：管理员对自己 `is_active:false` 或 `is_platform_admin:false` 均返回 400，自己会话仍可访问 `/api/me`。
5. `TestResetPasswordLocalOnly`：本地用户重置后旧密码 401、新密码可登录、旧会话失效；LDAP 用户（SQL 插入 `source='ldap'`）返回 400；审计 `user.password_reset` detail 不含密码。
6. `TestDisabledLDAPUserCannotProvision`：停用 LDAP 用户后调用 `auth.NewLDAPUserStore(pool).Upsert` 返回 `auth.ErrInvalidCredentials`。

- [ ] **Step 2: 运行确认失败**

Run: `$env:TEST_DATABASE_URL="..."; go test ./internal/admin ./internal/httpapi -run "TestAdmin|TestDisable|TestReset|TestDisabledLDAP|TestValidate"`
Expected: FAIL（包/接口不存在）。

- [ ] **Step 3: 实现**

- `internal/auth/local.go`：`FindLocal` SQL 增加 `and is_active`。
- `internal/auth/sessions.go`：`Lookup` SQL 增加 `and u.is_active`。
- `internal/auth/users.go`：`Upsert` 的 `on conflict ... do update ... where users.source='ldap' and users.is_active`（冲突但条件不满足返回 `ErrNoRows` → `ErrInvalidCredentials`）。
- `internal/admin/store.go`：`PGStore{pool}`、`Service{store}`、`mapErr`（23505→ErrConflict，23503/23514/22P02→ErrInvalid）。
- `internal/admin/user.go`：校验与 bcrypt cost 12；`CreateUser` 写 `source='local'`；`UpdateUser` 事务内更新，`is_active=false` 时同时 `delete from sessions where user_id=$1`，并实现禁止自我停用/降权（返回 `ErrInvalid`），LDAP 用户改显示名返回 `ErrInvalid`；`ResetPassword` 仅 `source='local'` 更新哈希并删该用户会话（非本地返回 `ErrInvalid`，不存在 `ErrNotFound`）。
- `internal/httpapi/admin.go`：`requireAdmin` 检查 `user.IsPlatformAdmin`，否则 403；`writeAdminErr` 映射 `ErrInvalid`→400（返回错误文本）、`ErrNotFound`→404、`ErrConflict`→409、其他 500；用户 handler 在调用服务前校验入参并在写库前写审计（`user.create`、`user.update`、`user.password_reset`，detail 不含密码）。
- `internal/server/server.go`：创建 `adminStore := admin.NewPGStore(deps.Pool)`、`adminSvc := admin.NewService(adminStore)`，调用 `httpapi.NewAdmin(adminSvc, invStore, inventory.NewService(invStore), auditor).Register(mux, sessions)`（与 inventory 路由不冲突；Task 4 再扩展授权路由注册）。

- [ ] **Step 4: 运行确认通过**

Run: 带 `TEST_DATABASE_URL` 运行 `go test ./internal/admin ./internal/httpapi ./internal/auth`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/auth internal/admin internal/httpapi/admin.go internal/httpapi/admin_test.go internal/server/server.go
git commit -m "feat: add user management and inactive enforcement"
```

---

### Task 3: 用户组与角色管理

**Files:**
- Create: `internal/admin/group.go`
- Create: `internal/admin/role.go`
- Modify: `internal/httpapi/admin.go`（组/角色路由与 handler）
- Test: `internal/admin/role_test.go`
- Test: `internal/httpapi/admin_test.go`

**Interfaces:**
- `admin.Group{ID uuid.UUID; Name, Description string; Members []GroupMember}`；`GroupMember{ID uuid.UUID; Username, DisplayName string}`。
- `admin.Role{ID uuid.UUID; Name, Description string; Actions []rbac.Action; CreatedAt, UpdatedAt time.Time}`。
- `admin.Service`：
  - `ListGroups(ctx) ([]Group, error)`、`CreateGroup(ctx, name, description string, memberIDs []uuid.UUID) (Group, error)`、`UpdateGroup(ctx, id uuid.UUID, name, description string, memberIDs []uuid.UUID) (Group, error)`、`DeleteGroup(ctx, id uuid.UUID) error`
  - `ListRoles(ctx) ([]Role, error)`、`CreateRole(ctx, name, description string, actions []rbac.Action) (Role, error)`、`UpdateRole(ctx, id uuid.UUID, name, description string, actions []rbac.Action) (Role, error)`、`DeleteRole(ctx, id uuid.UUID) error`
- 路由：`GET/POST /api/groups`、`PUT/DELETE /api/groups/{id}`、`GET/POST /api/roles`、`PUT/DELETE /api/roles/{id}`。

- [ ] **Step 1: 写失败测试**

`internal/admin/role_test.go`：`NormalizeActions` 去重、拒绝空/未知/`platform:admin`。
`internal/httpapi/admin_test.go` 增加：
1. `TestGroupCRUDAndMembership`：创建组带成员 201，`GET /api/groups` 返回成员信息；`PUT` 整体替换成员；重名 409；成员不存在 400；删除组 204 后成员与组授权被清理（先插入一条 `subject_type='group'` 授权断言删除后消失）；写 `group.create/update/delete` 审计。
2. `TestRoleCRUDAndValidation`：创建/更新/列表/删除角色；未知动作与 `platform:admin` 400 且不写审计；重名 409；授权引用角色时 `DELETE` 返回 409，撤销授权后可删除；写 `role.create/update/delete` 审计。
3. `TestGroupRoleRoutesRequireAdmin`：普通用户访问组/角色接口均 403、未登录 401。

- [ ] **Step 2: 运行确认失败**

Run: `$env:TEST_DATABASE_URL="..."; go test ./internal/admin ./internal/httpapi -run "TestGroup|TestRole|Normalize"`
Expected: FAIL。

- [ ] **Step 3: 实现**

- `internal/admin/group.go`：名称去空白非空 ≤100、描述 ≤500；创建/更新事务内先 upsert 组再 `delete from user_group_members where group_id=$1` 并批量插入去重后的成员 ID；成员不存在 FK 错误映射 `ErrInvalid`；`DeleteGroup` 事务内先删除 `grants where subject_type='group' and subject_id=$1`，再删组（不存在 `ErrNotFound`）。
- `internal/admin/role.go`：`NormalizeActions(actions []rbac.Action) ([]rbac.Action, error)` 去重、非空、逐个 `rbac.IsAssignableAction`；创建/更新写 `roles`，更新 `updated_at=now()`；`DeleteRole` 先查 `grants where role_id=$1`，存在返回 `ErrConflict`。
- `internal/httpapi/admin.go`：注册路由与 handler；`GET /api/groups` 返回带成员列表；写操作先校验再审计（`group.create`、`group.update`、`group.delete`、`role.create`、`role.update`、`role.delete`）再调用服务；`DELETE` 成功返回 204。

- [ ] **Step 4: 运行确认通过**

Run: 带 `TEST_DATABASE_URL` 运行 `go test ./internal/admin ./internal/httpapi`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/admin internal/httpapi/admin.go internal/httpapi/admin_test.go
git commit -m "feat: add user group and role management"
```

---

### Task 4: 授权管理扩展（组授权、角色引用、查看与撤销）

**Files:**
- Modify: `internal/inventory/model.go`（若 `grantView` 需扩展则在 httpapi/inventory.go）
- Modify: `internal/httpapi/inventory.go`（`grantRequest`/`grantView`、`createGrant`、`listGrants`）
- Create: `internal/admin/grant.go`
- Modify: `internal/httpapi/admin.go`（`GET /api/grants/all`、`DELETE /api/grants/{id}`）
- Modify: `internal/server/server.go`（确认 Admin 已拿到 inv store/svc）
- Test: `internal/httpapi/inventory_test.go`
- Test: `internal/httpapi/admin_test.go`

**Interfaces:**
- `grantRequest` 增加 `SubjectType string`、`RoleID *uuid.UUID`；`grantView` 增加 `SubjectType string`、`RoleID *uuid.UUID`。
- `admin.AdminGrant{ID uuid.UUID; SubjectType string; SubjectID uuid.UUID; SubjectName string; Actions []rbac.Action; RoleID *uuid.UUID; RoleName string; ScopeType string; ScopeIDs []uuid.UUID; ScopeTags map[string]string; AccountAlias string; Effect string; CreatedAt time.Time}`（JSON 字段小写下划线）。
- `admin.Service`：`ListGrants(ctx, subjectType string, subjectID *uuid.UUID) ([]AdminGrant, error)`、`GetGrant(ctx, id uuid.UUID) (AdminGrant, error)`、`DeleteGrant(ctx, id uuid.UUID) error`。
- 路由：`GET /api/grants/all?subject_type=&subject_id=`、`DELETE /api/grants/{id}`（仅平台管理员，注册在 Admin）。

- [ ] **Step 1: 写失败测试**

`internal/httpapi/inventory_test.go` 增加：
1. `TestCreateGrantValidatesSubjectRoleAndActions`：未知动作、`platform:admin`、空 actions 且无 role、不存在 subject/role 均 400 且不写审计（管理员发起）。
2. `TestNonAdminCannotCreateGroupOrRoleGrant`：持 `grant:manage` 的普通用户提交 `subject_type:"group"` 或 `role_id` 返回 403；正常用户授权仍 201。
3. `TestGetGrantsReturnsInheritedEffectiveGrants`：给用户所属组授权 `inventory:manage` global，普通用户 `GET /api/grants` 返回包含该动作且 `subject_type:"user"`/`subject_id` 为本人。
`internal/httpapi/admin_test.go` 增加：
4. `TestAdminCreatesAndDeletesGrants`：管理员创建组授权引用角色 201；`GET /api/grants/all?subject_type=group&subject_id=...` 返回该授权及角色名/组名；`DELETE /api/grants/{id}` 204 并写 `grant.delete` 审计；重复删除 404；普通用户访问两接口 403。
5. `TestRoleUpdateTakesEffectImmediately`：用户经组+角色获得 `monitor:view`，管理员更新角色动作移除后下一次 `GET /api/grants` 不再含该动作。

- [ ] **Step 2: 运行确认失败**

Run: `$env:TEST_DATABASE_URL="..."; go test ./internal/httpapi -run "TestCreateGrantValidates|TestNonAdminCannotCreateGroup|TestGetGrantsReturns|TestAdminCreatesAndDeletesGrants|TestRoleUpdate"`
Expected: FAIL。

- [ ] **Step 3: 实现**

- `internal/httpapi/inventory.go`：
  - `createGrant`：平台管理员之外若 `SubjectType` 非空且非 `user` 或 `RoleID != nil` 返回 403；校验 `SubjectType` 默认 `user`、主体存在（`h.store.SubjectExists`）、角色存在（`h.store.RoleExists`），不存在返回 400；正常 `ValidateGrant` 后按现有 `CanDelegate` 判定（对非管理员），审计 `grant.create` detail 增加 `subject_type`/`role_id`；调用 `h.svc.CreateGrant`。
  - `listGrants`：返回 `ListGrantsForUser` 结果，`SubjectType` 填 `"user"`、`SubjectID` 保持返回的用户 ID。
- `internal/admin/grant.go`：`ListGrants` SQL 左连接 `users`/`user_groups` 按 subject_type 取名称、左连接 `roles` 取角色名，按 `created_at` 排序；`GetGrant` 单条同查询不存在返回 `ErrNotFound`；`DeleteGrant` 删除不存在返回 `ErrNotFound`。
- `internal/httpapi/admin.go`：注册 `GET /api/grants/all`（解析可选 `subject_type`/`subject_id`，非法 400）与 `DELETE /api/grants/{id}`（先 `GetGrant`，写 `grant.delete` 审计后再删除；`grant.delete` detail 含 subject/actions/scope）。
- 确保 `inventory.Register` 的 `GET/POST /api/grants` 与 Admin 的 `/api/grants/all`、`/api/grants/{id}` 不冲突（Go 1.22 ServeMux 方法+具体路径区分）。

- [ ] **Step 4: 运行确认通过**

Run: 带 `TEST_DATABASE_URL` 运行 `go test ./internal/httpapi ./internal/admin ./internal/inventory`
Expected: PASS

- [ ] **Step 5: 提交**

```bash
git add internal/httpapi/inventory.go internal/httpapi/admin.go internal/httpapi/*_test.go internal/admin internal/server/server.go
git commit -m "feat: support group and role grants with admin revoke"
```

---

### Task 5: 前端系统管理页

**Files:**
- Create: `web/src/api/admin.ts`
- Create: `web/src/pages/AdminPage.vue`
- Create: `web/src/pages/AdminPage.test.ts`
- Create: `web/src/layouts/AppLayout.test.ts`
- Modify: `web/src/layouts/AppLayout.vue`
- Modify: `web/src/router.ts`

**Interfaces:**
- `web/src/api/admin.ts` 导出类型与函数：
  - `UserInfo`、`GroupInfo`、`RoleInfo`、`AdminGrant`、`GrantInput`
  - `listUsers()`、`createUser(input)`、`updateUser(id, input)`、`resetUserPassword(id, password)`
  - `listGroups()`、`createGroup(input)`、`updateGroup(id, input)`、`deleteGroup(id)`
  - `listRoles()`、`createRole(input)`、`updateRole(id, input)`、`deleteRole(id)`
  - `listAllGrants(filter?)`、`createGrant(input)`（`POST /api/grants`）、`deleteGrant(id)`
- 路由 `/admin`；`AppLayout` 对 `is_platform_admin` 为 true 显示 `<router-link to="/admin">系统管理</router-link>`。

- [ ] **Step 1: 写失败测试**

`web/src/layouts/AppLayout.test.ts`：mock `../api/client`，`/api/me` 返回 `is_platform_admin:true` 时渲染 `a[href="/admin"]`；`false` 时不渲染。
`web/src/pages/AdminPage.test.ts` mock `../api/client` 并 stub `ResizeObserver`，覆盖：
1. 管理员挂载后加载 `GET /api/users`、`/api/groups`、`/api/roles`、`/api/grants/all`，四个页签可切换并渲染数据。
2. 用户页签点击 `.add-user` 填 `.user-username`/`.user-display-name`/`.user-password` 提交 `.submit-user`，断言 `POST /api/users` 载荷并刷新列表。
3. 组页签创建组（`.group-name`、`.submit-group`）调用 `POST /api/groups`；角色页签创建角色（`.role-name`、勾选动作、`.submit-role`）调用 `POST /api/roles`。
4. 授权页签创建组授权（主体类型、主体、角色、范围、`.submit-grant`）调用 `POST /api/grants`；点击 `.revoke-grant` 确认后调用 `DELETE /api/grants/{id}`。
5. 任一初始化请求 reject `ApiError(403)` 时页面不崩溃并显示无权限/错误提示。

- [ ] **Step 2: 运行确认失败**

Run: `cd web && npm test -- AdminPage AppLayout`
Expected: FAIL（文件不存在）。

- [ ] **Step 3: 实现**

- `web/src/api/admin.ts`：按 Interfaces 用 `api.get/post/put/del` 实现全部请求。
- `web/src/pages/AdminPage.vue`：
  - 挂载并行加载四类数据，失败用 `ElMessage.error` 提示。
  - `el-tabs`：“用户”（表格+新建/编辑/重置密码对话框+启用切换）、“用户组”（表格+新建/编辑含成员多选+删除确认）、“角色”（表格+新建/编辑含动作多选+删除确认）、“授权”（主体类型与主体筛选+表格+新建对话框+撤销确认）；动作选项常量与后端 `KnownActions` 一致（不含 `platform:admin`），范围类型 `global/domain/host/tag`，domain/host 用多选 ID 输入或加载已有列表，tag 用键值输入，账户别名与效果可选。
  - 用户编辑时自身停用/降权按钮禁用；错误提示使用 `ElMessage.error`，不展示密码。
- `web/src/layouts/AppLayout.vue`：`MeResponse` 增加 `is_platform_admin?: boolean`，管理员显示导航链接。
- `web/src/router.ts`：注册 `{ path: "admin", component: AdminPage }`。

- [ ] **Step 4: 运行确认通过**

Run: `cd web && npm test` 与 `cd web && npm run build`
Expected: 全部 PASS，构建通过。

- [ ] **Step 5: 提交**

```bash
git add web/src/api/admin.ts web/src/pages/AdminPage.vue web/src/pages/AdminPage.test.ts web/src/layouts/AppLayout.vue web/src/layouts/AppLayout.test.ts web/src/router.ts
git commit -m "feat: add admin page for users groups roles and grants"
```

---

## 最终验证

- `go test ./...`
- 带 `TEST_DATABASE_URL` 运行 `go test ./internal/admin ./internal/httpapi ./internal/inventory ./internal/auth`
- `cd web && npm test && npm run build`
- 手工验收：管理员创建角色与用户组、给组授权、组内用户获得权限；撤销授权与停用用户生效；非管理员无法访问管理接口与页面操作。
