// 文件名: admin.go
// 描述: 系统管理 HTTP 接口，仅平台管理员可访问，写操作先审计后落库
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/admin"
	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// Admin 管理接口集合，持有管理服务、inventory 存储与服务及审计器
type Admin struct {
	svc     *admin.Service
	inv     inventory.Store
	invSvc  *inventory.Service
	auditor *audit.Service
}

// NewAdmin 构造管理接口；inv 与 invSvc 供后续授权管理复用
func NewAdmin(svc *admin.Service, inv inventory.Store, invSvc *inventory.Service, auditor *audit.Service) *Admin {
	return &Admin{svc: svc, inv: inv, invSvc: invSvc, auditor: auditor}
}

// Register 注册管理路由，全部要求登录且为平台管理员
func (h *Admin) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(requireAdmin(fn))
	}
	mux.Handle("GET /api/users", require(h.listUsers))
	mux.Handle("POST /api/users", require(h.createUser))
	mux.Handle("PUT /api/users/{id}", require(h.updateUser))
	mux.Handle("PUT /api/users/{id}/password", require(h.resetPassword))
	mux.Handle("GET /api/groups", require(h.listGroups))
	mux.Handle("POST /api/groups", require(h.createGroup))
	mux.Handle("PUT /api/groups/{id}", require(h.updateGroup))
	mux.Handle("DELETE /api/groups/{id}", require(h.deleteGroup))
	mux.Handle("GET /api/roles", require(h.listRoles))
	mux.Handle("POST /api/roles", require(h.createRole))
	mux.Handle("PUT /api/roles/{id}", require(h.updateRole))
	mux.Handle("DELETE /api/roles/{id}", require(h.deleteRole))
	mux.Handle("GET /api/grants/all", require(h.listGrants))
	mux.Handle("DELETE /api/grants/{id}", require(h.deleteGrant))
}

// requireAdmin 校验当前用户为平台管理员，未登录 401，非管理员 403
func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := UserFrom(r.Context())
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !user.IsPlatformAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// createUserRequest 创建用户请求体
type createUserRequest struct {
	Username        string `json:"username"`
	DisplayName     string `json:"display_name"`
	Password        string `json:"password"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
}

// updateUserRequest 更新用户请求体
type updateUserRequest struct {
	DisplayName     string `json:"display_name"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
	IsActive        bool   `json:"is_active"`
}

// resetPasswordRequest 重置密码请求体
type resetPasswordRequest struct {
	Password string `json:"password"`
}

// listUsers 处理 GET /api/users
func (h *Admin) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.ListUsers(r.Context())
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

// createUser 处理 POST /api/users；校验入参后先写审计再创建
func (h *Admin) createUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// 纯校验先于审计：非法请求不留下 user.create 记录
	username, err := admin.ValidateUsername(req.Username)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	if err := admin.ValidatePassword(req.Password); err != nil {
		writeAdminErr(w, err)
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	// 数据库相关预检先于审计：重复用户名不留下 user.create 记录
	if err := h.svc.CheckCreateUser(r.Context(), username); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "user.create",
		TargetType: "user",
		TargetID:   username,
		Detail: map[string]any{
			"username":          username,
			"display_name":      displayName,
			"is_platform_admin": req.IsPlatformAdmin,
		},
	}) {
		return
	}
	user, err := h.svc.CreateUser(r.Context(), username, displayName, req.Password, req.IsPlatformAdmin)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

// updateUser 处理 PUT /api/users/{id}；校验自我停用/降权后先写审计再更新
func (h *Admin) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req updateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	actor, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	// 存在性、自我停用/降权与 LDAP 显示名规则先于审计，被拒请求不留下 user.update 记录
	if err := h.svc.CheckUpdateUser(r.Context(), actor.ID, id, displayName,
		req.IsPlatformAdmin, req.IsActive); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "user.update",
		TargetType: "user",
		TargetID:   id.String(),
		Detail: map[string]any{
			"display_name":      displayName,
			"is_platform_admin": req.IsPlatformAdmin,
			"is_active":         req.IsActive,
		},
	}) {
		return
	}
	user, err := h.svc.UpdateUser(r.Context(), actor.ID, id, displayName,
		req.IsPlatformAdmin, req.IsActive)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

// resetPassword 处理 PUT /api/users/{id}/password；校验密码后先写审计再更新
func (h *Admin) resetPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req resetPasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := admin.ValidatePassword(req.Password); err != nil {
		writeAdminErr(w, err)
		return
	}
	// 存在性与本地用户来源先于审计，非本地用户不留下 user.password_reset 记录
	if err := h.svc.CheckResetPassword(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "user.password_reset",
		TargetType: "user",
		TargetID:   id.String(),
		Detail:     map[string]any{},
	}) {
		return
	}
	if err := h.svc.ResetPassword(r.Context(), id, req.Password); err != nil {
		writeAdminErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// groupRequest 创建或更新用户组请求体
type groupRequest struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	MemberIDs   []uuid.UUID `json:"member_ids"`
}

// roleRequest 创建或更新角色请求体
type roleRequest struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Actions     []rbac.Action `json:"actions"`
}

// listGroups 处理 GET /api/groups
func (h *Admin) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.svc.ListGroups(r.Context())
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, groups)
}

// createGroup 处理 POST /api/groups；校验入参与成员后先写审计再创建
func (h *Admin) createGroup(w http.ResponseWriter, r *http.Request) {
	var req groupRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	description := strings.TrimSpace(req.Description)
	// 纯校验与冲突/成员存在性预检先于审计，被拒请求不留下 group.create 记录
	if err := h.svc.CheckCreateGroup(r.Context(), req.Name, req.Description, req.MemberIDs); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "group.create",
		TargetType: "group",
		TargetID:   name,
		Detail: map[string]any{
			"name":        name,
			"description": description,
			"member_ids":  req.MemberIDs,
		},
	}) {
		return
	}
	group, err := h.svc.CreateGroup(r.Context(), req.Name, req.Description, req.MemberIDs)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, group)
}

// updateGroup 处理 PUT /api/groups/{id}；校验存在性与成员后先写审计再更新
func (h *Admin) updateGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req groupRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	description := strings.TrimSpace(req.Description)
	// 存在性、重名与成员预检先于审计，被拒请求不留下 group.update 记录
	if err := h.svc.CheckUpdateGroup(r.Context(), id, req.Name, req.Description, req.MemberIDs); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "group.update",
		TargetType: "group",
		TargetID:   id.String(),
		Detail: map[string]any{
			"name":        name,
			"description": description,
			"member_ids":  req.MemberIDs,
		},
	}) {
		return
	}
	group, err := h.svc.UpdateGroup(r.Context(), id, req.Name, req.Description, req.MemberIDs)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, group)
}

// deleteGroup 处理 DELETE /api/groups/{id}；确认存在后先写审计再删除
func (h *Admin) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	// 不存在先返回 404，不写 group.delete 审计
	if err := h.svc.CheckDeleteGroup(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "group.delete",
		TargetType: "group",
		TargetID:   id.String(),
		Detail:     map[string]any{},
	}) {
		return
	}
	if err := h.svc.DeleteGroup(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// listRoles 处理 GET /api/roles
func (h *Admin) listRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.svc.ListRoles(r.Context())
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, roles)
}

// createRole 处理 POST /api/roles；校验动作与重名后先写审计再创建
func (h *Admin) createRole(w http.ResponseWriter, r *http.Request) {
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	actions, err := admin.NormalizeActions(req.Actions)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	description := strings.TrimSpace(req.Description)
	// 冲突预检先于审计，被拒请求不留下 role.create 记录
	if err := h.svc.CheckCreateRole(r.Context(), req.Name, req.Description, actions); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "role.create",
		TargetType: "role",
		TargetID:   name,
		Detail: map[string]any{
			"name":        name,
			"description": description,
			"actions":     actions,
		},
	}) {
		return
	}
	role, err := h.svc.CreateRole(r.Context(), req.Name, req.Description, actions)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, role)
}

// updateRole 处理 PUT /api/roles/{id}；校验动作、存在性与重名后先写审计再更新
func (h *Admin) updateRole(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	actions, err := admin.NormalizeActions(req.Actions)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	description := strings.TrimSpace(req.Description)
	// 存在性与重名预检先于审计，被拒请求不留下 role.update 记录
	if err := h.svc.CheckUpdateRole(r.Context(), id, req.Name, req.Description, actions); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "role.update",
		TargetType: "role",
		TargetID:   id.String(),
		Detail: map[string]any{
			"name":        name,
			"description": description,
			"actions":     actions,
		},
	}) {
		return
	}
	role, err := h.svc.UpdateRole(r.Context(), id, req.Name, req.Description, actions)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, role)
}

// deleteRole 处理 DELETE /api/roles/{id}；校验存在性与无授权引用后先写审计再删除
func (h *Admin) deleteRole(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	// 不存在或被引用先返回 404/409，不写 role.delete 审计
	if err := h.svc.CheckDeleteRole(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "role.delete",
		TargetType: "role",
		TargetID:   id.String(),
		Detail:     map[string]any{},
	}) {
		return
	}
	if err := h.svc.DeleteRole(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// listGrants 处理 GET /api/grants/all，支持按可选 subject_type/subject_id 过滤
func (h *Admin) listGrants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	subjectType := q.Get("subject_type")
	if subjectType != "" && subjectType != "user" && subjectType != "group" {
		http.Error(w, "invalid subject_type", http.StatusBadRequest)
		return
	}
	var subjectID *uuid.UUID
	if raw := q.Get("subject_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			http.Error(w, "invalid subject_id", http.StatusBadRequest)
			return
		}
		subjectID = &id
	}
	grants, err := h.svc.ListGrants(r.Context(), subjectType, subjectID)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grants)
}

// deleteGrant 处理 DELETE /api/grants/{id}；确认存在后先写审计再删除
func (h *Admin) deleteGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	// 先取授权：不存在返回 404，不写 grant.delete 审计
	grant, err := h.svc.GetGrant(r.Context(), id)
	if err != nil {
		writeAdminErr(w, err)
		return
	}
	actionNames := make([]string, 0, len(grant.Actions))
	for _, a := range grant.Actions {
		actionNames = append(actionNames, string(a))
	}
	detail := map[string]any{
		"subject_type": grant.SubjectType,
		"subject_id":   grant.SubjectID.String(),
		"actions":      actionNames,
		"scope_type":   grant.ScopeType,
		"scope_ids":    grant.ScopeIDs,
		"scope_tags":   grant.ScopeTags,
	}
	if grant.RoleID != nil {
		detail["role_id"] = grant.RoleID.String()
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "grant.delete",
		TargetType: "grant",
		TargetID:   id.String(),
		Detail:     detail,
	}) {
		return
	}
	if err := h.svc.DeleteGrant(r.Context(), id); err != nil {
		writeAdminErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeAdminErr 把领域错误映射为 HTTP 状态码
func writeAdminErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, admin.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, admin.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, admin.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
