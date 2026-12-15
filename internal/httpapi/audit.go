// 文件名: audit.go
// 描述: 审计日志查询、导出与哈希链校验 HTTP 接口
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/rbac"
)

// Audit 审计查询、导出与验链接口
type Audit struct {
	svc    *audit.Service
	grants recordGrants
}

// NewAudit 构造审计接口；grants 提供用户授权查询
func NewAudit(svc *audit.Service, grants recordGrants) *Audit {
	return &Audit{svc: svc, grants: grants}
}

// Register 注册审计路由，全部要求登录
func (h *Audit) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/audit/logs", require(h.listLogs))
	mux.Handle("GET /api/audit/export", require(h.exportLogs))
	mux.Handle("POST /api/audit/verify", require(h.verify))
}

// canViewAll 判断用户是否可查询/导出/校验全部审计：
// 平台管理员，或持有全局 audit:view allow 且不存在任何带 audit:view 的 deny 授权
func (h *Audit) canViewAll(ctx context.Context, user auth.User) (bool, error) {
	if user.IsPlatformAdmin {
		return true, nil
	}
	grants, err := h.grants.ListGrantsForUser(ctx, user.ID)
	if err != nil {
		return false, err
	}
	hasGlobalAllow := false
	for _, g := range grants {
		hasAction := false
		for _, action := range g.Actions {
			if action == rbac.ActionAuditView {
				hasAction = true
				break
			}
		}
		if !hasAction {
			continue
		}
		if g.Effect == "deny" {
			return false, nil
		}
		if g.Effect == "allow" && g.ScopeType == "global" {
			hasGlobalAllow = true
		}
	}
	return hasGlobalAllow, nil
}

// requireAuditView 校验当前用户具备全局审计权限，失败时写出 401/403/500 并返回 false
func (h *Audit) requireAuditView(w http.ResponseWriter, r *http.Request) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	allowed, err := h.canViewAll(r.Context(), user)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return auth.User{}, false
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// parseAuditFilter 解析查询/导出共用的过滤与分页参数；非法时写出 400 并返回 false
func parseAuditFilter(w http.ResponseWriter, r *http.Request) (audit.QueryFilter, bool) {
	q := r.URL.Query()
	var f audit.QueryFilter

	if s := q.Get("from"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			http.Error(w, "invalid from", http.StatusBadRequest)
			return f, false
		}
		f.From = &t
	}
	if s := q.Get("to"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			http.Error(w, "invalid to", http.StatusBadRequest)
			return f, false
		}
		f.To = &t
	}
	if f.From != nil && f.To != nil && f.From.After(*f.To) {
		http.Error(w, "invalid time range", http.StatusBadRequest)
		return f, false
	}

	textFields := []struct {
		value string
		dst   *string
	}{
		{q.Get("action"), &f.Action},
		{q.Get("actor"), &f.Actor},
		{q.Get("target_type"), &f.TargetType},
		{q.Get("target_id"), &f.TargetID},
	}
	for _, field := range textFields {
		if utf8.RuneCountInString(field.value) > 100 {
			http.Error(w, "parameter too long", http.StatusBadRequest)
			return f, false
		}
		*field.dst = field.value
	}

	if s := q.Get("host_id"); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			http.Error(w, "invalid host_id", http.StatusBadRequest)
			return f, false
		}
		f.HostID = &id
	}

	f.Limit = 50
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return f, false
		}
		f.Limit = n
	}
	if s := q.Get("offset"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			http.Error(w, "invalid offset", http.StatusBadRequest)
			return f, false
		}
		f.Offset = n
	}
	return f, true
}

// listLogs 处理 GET /api/audit/logs，返回筛选后的审计分页列表
func (h *Audit) listLogs(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAuditView(w, r); !ok {
		return
	}
	filter, ok := parseAuditFilter(w, r)
	if !ok {
		return
	}
	page, err := h.svc.Query(r.Context(), filter)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// exportLogs 处理 GET /api/audit/export；先写 audit.export 审计，成功后才输出导出响应
func (h *Audit) exportLogs(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAuditView(w, r); !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format != "jsonl" && format != "csv" {
		http.Error(w, "invalid format", http.StatusBadRequest)
		return
	}
	filter, ok := parseAuditFilter(w, r)
	if !ok {
		return
	}
	upToID, err := h.svc.StartExport(r.Context(), auditActor(r), filter, format)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	contentType := "application/x-ndjson; charset=utf-8"
	if format == "csv" {
		contentType = "text/csv; charset=utf-8"
	}
	filename := fmt.Sprintf("audit-%s.%s", time.Now().UTC().Format("20060102150405"), format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	if err := h.svc.WriteExport(r.Context(), filter, format, upToID, w); err != nil {
		// 响应头已写出，只能记录错误
		log.Printf("审计导出写出失败: %v", err)
	}
}

// verifyResponse 验链接口响应体
type verifyResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// verify 处理 POST /api/audit/verify，重算整链并返回校验结果
func (h *Audit) verify(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireAuditView(w, r); !ok {
		return
	}
	if err := h.svc.Verify(r.Context()); err != nil {
		writeJSON(w, http.StatusOK, verifyResponse{OK: false, Message: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, verifyResponse{OK: true})
}
