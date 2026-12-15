// 文件名: admin.go
// 描述: 系统管理 HTTP 接口，仅平台管理员可访问，写操作先审计后落库
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/coreops/coreops/internal/admin"
	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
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
