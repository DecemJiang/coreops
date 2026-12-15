# CoreOps 用户、用户组、角色与授权管理设计

日期：2026-12-15
状态：待确认

## 1. 意图与背景

当前系统只有认证、`users`/`grants` 表和 `rbac.Decide` 判定，缺少管理入口：没有用户列表与本地账号维护，没有用户组和角色，授权只能由管理员直接调用 `POST /api/grants` 给单个用户创建，且只能查看自己的授权、无法撤销。需要补齐一套可用的系统管理能力，并保持现有判定模型（动作 × 范围 × 账户，默认拒绝、deny 优先、防提权委派）不变。

## 2. 目标 / 非目标

**目标**

1. 平台管理员可管理用户：列表、创建本地用户、修改显示名/启用状态/平台管理员标记、重置本地用户密码；停用用户立即无法登录且现有会话失效。
2. 平台管理员可管理用户组：增删改、维护成员；用户与组多对多。
3. 平台管理员可管理角色：角色是命名动作集合（`roles.actions`），增删改；修改角色立即对引用它的授权生效。
4. 授权项支持主体为用户组、并可选引用角色；用户的有效权限 = 本人直接授权 ∪ 所属用户组的授权，动作集合 = 授权自带动作 ∪ 引用角色的动作。
5. 平台管理员可查看全部授权（按主体筛选）并撤销授权；授权变更写审计。
6. 非管理员仍可通过 `grant:manage` 防提权委派，但只能给用户创建不带角色的直接授权。
7. 前端新增系统管理页（仅平台管理员导航可见），含用户、用户组、角色、授权四个页签。
8. 平台管理员身份的唯一来源是 `users.is_platform_admin`；`platform:admin` 仅保留动作常量，不作为运行时提权依据，创建/修改角色与授权时拒绝该动作（400），避免产生看似赋权实际不生效的配置。

**非目标**

- 不实现删除用户（用停用代替，保护审计/历史引用）。
- 不修改 LDAP 认证流程与同步，LDAP 用户不可重置密码，显示名以 LDAP 覆盖为准。
- 不做角色带资源范围（方案 B），不做权限模板/条件编辑。
- 不做用户自助改密、用户组负责人委派。
- 不修改 `rbac.Decide` 判定规则与 `grant:manage` 防提权逻辑，只改变授权加载来源。

## 3. 方案取舍

- **A（选中）**：角色只打包动作集合；资源范围、账户、allow/deny 保存在授权记录（`grants`）；`grants` 的 `subject_type` 增加 `group`、可选 `role_id`；有效授权在加载用户授权时展开组与角色，`rbac.Decide` 输入仍以用户自身为主体。
  - 理由：符合设计文档“角色只是动作集合的打包”的定义；核心判定、范围、deny 优先、防提权与审计均无需重写，改动集中在授权加载与管理接口。
- **B**：角色包含动作与资源范围模板，直接分配给用户/组。
  - 未选原因：同角色跨业务域难复用，角色内 deny/范围调整影响面大，与现有 `Grant` 模型冲突。
- **C**：只做用户组（组持有授权），角色只作建授权模板。
  - 未选原因：角色运行时不生效，不满足角色诉求。

## 4. 数据模型（迁移 `0009_rbac_admin.sql`）

- `users` 增加 `is_active boolean NOT NULL DEFAULT true`。
- `user_groups(id uuid PK, name text UNIQUE NOT NULL, description text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now())`。
- `user_group_members(group_id uuid REFERENCES user_groups ON DELETE CASCADE, user_id uuid REFERENCES users ON DELETE CASCADE, PRIMARY KEY(group_id, user_id))`。
- `roles(id uuid PK, name text UNIQUE NOT NULL, description text NOT NULL DEFAULT '', actions text[] NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())`。
- `grants`：
  - 删除 `subject_type` 的 `CHECK (subject_type IN ('user'))` 与 `subject_id` 对 `users` 的外键；
  - 新约束 `subject_type IN ('user','group')`；
  - 新增 `role_id uuid REFERENCES roles(id)`（默认 NULL）；角色被授权引用时禁止删除（服务层返回 409）。
  - 现有数据 `subject_type='user'`、`role_id IS NULL` 不变。
  - `subject_id` 为多态引用，由服务层校验目标用户/用户组存在；删除用户组时在同一事务内删除其授权。

## 5. 权限解析

`inventory.PGStore.ListGrantsForUser(userID)` 改为返回该用户的有效授权：

- 用户直接授权：`subject_type='user' AND subject_id=userID`
- 用户组授权：`subject_type='group' AND subject_id IN (SELECT group_id FROM user_group_members WHERE user_id=userID)`
- 每条记录的动作合并引用角色的动作：`g.actions || coalesce(r.actions,'{}')`（无角色则原样返回），去重不强制。
- 返回的 `rbac.Grant.SubjectID` 统一改写为用户自己 `userID`，使 `rbac.Decide` 与 `CanDelegate` 的主体匹配逻辑不变。
- 角色修改、成员变更、组授权变化在下一次请求加载授权时立即生效，无需清理缓存（当前无缓存）。
- 管理员接口返回“原始授权”（不展开组/角色，便于管理），响应带 `subject_type`、`subject_id`、`subject_name`、`role_id`、`role_name`。

`GET /api/grants` 保持“当前用户授权”语义，但返回展开后的有效授权（组继承与角色动作可见），使前端 `canManageCmdb` / `canManageInventory` 等权限探测对通过组/角色获得权限的用户同样有效。

## 6. 接口

所有管理接口要求平台管理员；未登录 401、非管理员 403。审计在写库前完成，审计失败则中止（fail closed）。密码只以 bcrypt cost 12 存储，不出现在响应、日志、审计 `detail` 中。

### 6.1 用户

- `GET /api/users`：返回 `[{id, username, display_name, source, is_platform_admin, is_active, created_at}]`。
- `POST /api/users`：`{username, display_name, password, is_platform_admin?}`，创建 `source='local'` 用户。
  - 校验：用户名去空白非空、≤64 字符、不含空白；密码长度 ≥8 且 ≤72 字节（bcrypt 上限）；用户名重复 409。
  - 审计 `user.create`（detail 不含密码）。
- `PUT /api/users/{id}`：`{display_name, is_platform_admin, is_active}`。
  - 禁止停用自己或取消自己的平台管理员（400），避免唯一管理员锁死。
  - LDAP 用户忽略/拒绝修改 `display_name`（返回 400“LDAP 用户显示名由 LDAP 管理”）；可改启用状态与平台管理员。
  - 停用时在同一操作中删除该用户所有会话；`auth.Sessions.Lookup` 查询追加 `u.is_active` 条件，确保即时失效。
  - 审计 `user.update`，detail 记录变更字段（不记录密码）。
- `PUT /api/users/{id}/password`：`{password}`，仅本地用户，格式校验同上；更新密码哈希并删除该用户现有会话；审计 `user.password_reset`。
- 登录路径：`FindLocal` 过滤 `is_active`；LDAP `Upsert` 对已停用的 LDAP 用户返回 `ErrInvalidCredentials`（不恢复启用）。停用用户的登录统一按凭据错误处理，避免泄露账号状态。

### 6.2 用户组

- `GET /api/groups`：`[{id, name, description, members: [{id, username, display_name}]}]`。
- `POST /api/groups`：`{name, description, member_ids?}`；名称非空 ≤100、唯一冲突 409；成员 ID 必须存在。
- `PUT /api/groups/{id}`：`{name, description, member_ids}`，成员列表整体替换，事务内完成；审计 `group.update`（记录成员变更摘要）。
- `DELETE /api/groups/{id}`：事务内删除该组授权、成员关系与组本身；审计 `group.delete`。

### 6.3 角色

- `GET /api/roles`：`[{id, name, description, actions, created_at, updated_at}]`。
- `POST /api/roles`：`{name, description, actions}`；名称非空 ≤100、唯一；`actions` 非空、去重、每个动作必须是 `rbac` 已定义常量且不得为 `platform:admin`，否则 400。
- `PUT /api/roles/{id}`：同创建校验；更新 `updated_at`；审计 `role.update`。
- `DELETE /api/roles/{id}`：存在 `grants.role_id = id` 时返回 409；否则删除并审计 `role.delete`。

### 6.4 授权

- `POST /api/grants` 扩展请求体：`subject_type`（默认 `"user"`，允许 `user`/`group`）、`role_id`（可选 UUID）。
  - 校验：主体存在且类型匹配；`role_id` 存在；`actions` 与 `role_id` 至少一个非空；`actions` 每项必须是已知动作且不得为 `platform:admin`；范围校验沿用现有 `ValidateGrant`。
  - 平台管理员可创建任意用户/用户组授权并引用角色。
  - 非管理员：必须 `subject_type='user'` 且 `role_id` 为空；仍需在目标范围持有 `grant:manage` 且 `rbac.CanDelegate` 判定目标动作与范围不超出自身（使用有效授权，因此通过组/角色获得的权限也可委派）。
- `GET /api/grants/all`：仅平台管理员；可选 `subject_type`、`subject_id` 过滤；返回所有原始授权，含主体名称与角色名称。
- `DELETE /api/grants/{id}`：仅平台管理员；不存在 404；先查询授权写审计 `grant.delete`（detail 含 subject/actions/scope），再删除，返回 204。

## 7. 前端

- `web/src/api/client.ts` 的 `MeResponse` 补 `is_platform_admin`，`AppLayout.vue` 对平台管理员显示“系统管理”导航。
- 新增 `/admin` 页面 `AdminPage.vue`（仅管理员导航可见；直接访问时页面接口返回 403 按错误显示），使用 `el-tabs` 四个页签：
  1. **用户**：表格（用户名、显示名、来源、平台管理员、状态）、新建用户对话框、编辑对话框（显示名、平台管理员、启用）、重置密码对话框、停用/启用操作；自身禁用/降权按钮不显示或提示；错误提示后端信息。
  2. **用户组**：表格（名称、描述、成员数、操作）、新建/编辑对话框（名称、描述、成员多选）、删除确认。
  3. **角色**：表格（名称、描述、动作标签、操作）、新建/编辑对话框（名称、描述、动作多选框，动作列表与后端常量一致）、删除确认；409 提示被授权引用。
  4. **授权**：主体筛选（全部/用户/用户组 + 选择主体）、授权表格（主体、角色、动作、范围、效果、操作）、新建授权对话框（主体类型与主体、可选角色、动作多选、范围类型与范围参数、账户别名、效果）、撤销确认。
- 新增 `web/src/api/admin.ts` 封装上述接口，全部走 `client.ts`；范围输入复用现有主机/业务域 API 加载选项，tag 范围用键值输入，host/domain 范围用多选。
- 不引入状态管理库或新依赖；沿用 Element Plus 现有页面与测试模式。

## 8. 测试与验收

- `internal/auth`：停用本地用户登录失败；停用用户会话查询失败；停用 LDAP 用户映射失败。
- `internal/inventory`：有效授权合并直接授权、用户组授权与角色动作且 `SubjectID` 为用户；无组/角色时行为与现状一致；删除组清理授权；删除被引用角色返回冲突。
- `internal/httpapi`：管理接口未登录 401/非管理员 403；用户创建/改密校验与审计不含密码；停用用户删除会话且禁止停用/降权自己；用户组与角色 CRUD、唯一冲突、成员替换；管理员创建组授权/角色授权并生效；非管理员不能建组授权/带角色授权但仍可防提权委派；`GET /api/grants` 返回组继承权限；`DELETE /api/grants/{id}` 写审计；`GET /api/grants/all` 过滤。
- 前端 Vitest：`AppLayout` 管理员显示导航、非管理员不显示；`AdminPage.test.ts` 覆盖用户/用户组/角色/授权页签渲染与主要提交、错误提示、权限失败处理。
- 验收：平台管理员可在页面创建用户、用户组、角色，给用户组/用户授权并撤销；组内用户获得角色/授权对应能力；停用用户后其会话失效；`go test ./...`、`cd web && npm test && npm run build` 通过。
