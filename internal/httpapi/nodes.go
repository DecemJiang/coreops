// 文件名: nodes.go
// 描述: 节点管理 HTTP 接口：签发注册令牌与无登录的节点注册换证
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"errors"
	"log"
	"net/http"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodes"
	"github.com/coreops/coreops/internal/rbac"
)

// Nodes 节点注册接口集合
type Nodes struct {
	registry *nodes.Registry
	ca       *nodes.CA
	grants   inventory.Store
	auditor  *audit.Service
}

// NewNodes 构造节点接口；grants 仅用于创建节点时的 inventory:manage 判定
func NewNodes(registry *nodes.Registry, ca *nodes.CA, grants inventory.Store, auditor *audit.Service) *Nodes {
	return &Nodes{registry: registry, ca: ca, grants: grants, auditor: auditor}
}

// Register 注册节点路由；创建需登录，注册换证以一次性令牌作为凭据
func (h *Nodes) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	mux.Handle("POST /api/nodes", RequireUser(sessions)(http.HandlerFunc(h.createNode)))
	mux.HandleFunc("POST /api/node/enroll", h.enroll)
}

// nodeCreateRequest 创建节点请求体
type nodeCreateRequest struct {
	SiteID uuid.UUID `json:"site_id"`
	Name   string    `json:"name"`
}

// nodeCreateResponse 创建节点响应；registration_token 仅返回一次
type nodeCreateResponse struct {
	NodeID            uuid.UUID `json:"node_id"`
	RegistrationToken string    `json:"registration_token"`
}

// enrollRequest 节点注册请求体
type enrollRequest struct {
	Token           string `json:"token"`
	CSRPEM          string `json:"csr_pem"`
	EncPublicKeyPEM string `json:"enc_public_key_pem"`
	Version         string `json:"version"`
}

// enrollResponse 节点注册响应，含节点证书与 CA 证书
type enrollResponse struct {
	NodeID  uuid.UUID `json:"node_id"`
	CertPEM string    `json:"cert_pem"`
	CAPEM   string    `json:"ca_pem"`
}

// createNode 处理 POST /api/nodes；先写审计再创建节点并签发一次性令牌
func (h *Nodes) createNode(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.grants, rbac.ActionInventoryManage); !ok {
		return
	}
	var req nodeCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "node.create",
		TargetType: "node",
		TargetID:   req.Name,
		Detail:     map[string]any{"name": req.Name, "site_id": req.SiteID.String()},
	}) {
		return
	}
	nodeID, token, err := h.registry.CreateNodeWithToken(r.Context(), req.SiteID, req.Name)
	if err != nil {
		// 冲突等可预期错误交由共享错误映射；其余异常记录服务端日志后仍走同一映射（默认 500）
		if !errors.Is(err, inventory.ErrConflict) && !errors.Is(err, inventory.ErrInvalid) {
			log.Printf("创建节点失败: %v", err)
		}
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, nodeCreateResponse{NodeID: nodeID, RegistrationToken: token})
}

// enroll 处理 POST /api/node/enroll；令牌无效、过期或已使用统一返回 401，不泄露具体原因
func (h *Nodes) enroll(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req enrollRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	nodeID, certPEM, err := h.registry.Enroll(r.Context(), req.Token, []byte(req.CSRPEM), req.EncPublicKeyPEM)
	if errors.Is(err, nodes.ErrTokenUsed) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if errors.Is(err, nodes.ErrInvalidCSR) {
		http.Error(w, "invalid csr", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, enrollResponse{
		NodeID:  nodeID,
		CertPEM: string(certPEM),
		CAPEM:   string(h.ca.PEM()),
	})
}
