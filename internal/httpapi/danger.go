// 文件名: danger.go
// 描述: 危险命令规则管理 HTTP 接口：平台管理员 CRUD、请求体限制与错误状态映射
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"errors"
	"net/http"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/danger"
)

// maxDangerRuleBodyBytes 危险规则请求体上限 64 KiB
const maxDangerRuleBodyBytes = 64 << 10

// Danger 危险命令规则管理接口
type Danger struct {
	svc *danger.Service
}

// NewDanger 构造危险命令规则管理接口
func NewDanger(svc *danger.Service) *Danger {
	return &Danger{svc: svc}
}

// Register 注册危险规则路由，全部要求登录，写操作仅平台管理员
func (h *Danger) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/danger-rules", require(h.list))
	mux.Handle("POST /api/danger-rules", require(h.create))
	mux.Handle("PUT /api/danger-rules/{id}", require(h.update))
	mux.Handle("DELETE /api/danger-rules/{id}", require(h.delete))
}

// dangerRuleRequest 危险规则创建/更新请求体；Enabled 省略时默认启用
type dangerRuleRequest struct {
	Name        string        `json:"name"`
	Pattern     string        `json:"pattern"`
	Action      danger.Action `json:"action"`
	Enabled     *bool         `json:"enabled"`
	Description string        `json:"description"`
}

// input 转换为服务层规则输入，未传 enabled 时默认 true
func (req dangerRuleRequest) input() danger.RuleInput {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return danger.RuleInput{
		Name:        req.Name,
		Pattern:     req.Pattern,
		Action:      req.Action,
		Enabled:     enabled,
		Description: req.Description,
	}
}

// list 处理 GET /api/danger-rules，返回全部规则（含禁用）
func (h *Danger) list(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	rules, err := h.svc.List(r.Context())
	if err != nil {
		writeDangerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

// create 处理 POST /api/danger-rules，校验并落库规则后返回 201
func (h *Danger) create(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDangerRuleBodyBytes)
	var req dangerRuleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	rule, err := h.svc.Create(r.Context(), &user.ID, req.input())
	if err != nil {
		writeDangerErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

// update 处理 PUT /api/danger-rules/{id}，全量替换可编辑字段并返回 200
func (h *Danger) update(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDangerRuleBodyBytes)
	var req dangerRuleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	rule, err := h.svc.Update(r.Context(), &user.ID, id, req.input())
	if err != nil {
		writeDangerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

// delete 处理 DELETE /api/danger-rules/{id}，成功返回 204
func (h *Danger) delete(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), &user.ID, id); err != nil {
		writeDangerErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeDangerErr 把危险规则领域错误映射为 HTTP 状态码，未知错误统一返回通用 500
func writeDangerErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, danger.ErrInvalid):
		// 返回固定文案，避免回显内部校验前缀或正则解析细节
		http.Error(w, "invalid rule", http.StatusBadRequest)
	case errors.Is(err, danger.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
