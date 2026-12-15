// 文件名: credentials.go
// 描述: 凭据链路 HTTP 接口：下发节点加密公钥、按别名写入浏览器加密后的凭据密文
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"encoding/base64"
	"net/http"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// getNodePublicKey 处理 GET /api/hosts/{id}/node-public-key
// 返回主机所属节点的凭据加密公钥 PEM；节点尚未注册公钥时 404
func (h *Inventory) getNodePublicKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.store, rbac.ActionInventoryManage); !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	host, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	pem, err := h.store.NodePublicKey(r.Context(), host.NodeID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if pem == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"pem": pem})
}

// maxAccountBody 账户写入请求体上限；RSA-3072 密文 base64 仅约 512 字节
const maxAccountBody = 64 << 10

// putHostAccount 处理 PUT /api/hosts/{id}/accounts/{alias}
// 与 POST 共用写入逻辑，别名取自路径；审计动作沿用 host_account.create
func (h *Inventory) putHostAccount(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.store, rbac.ActionInventoryManage); !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAccountBody)
	var req accountRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	h.storeHostAccount(w, r, id, r.PathValue("alias"), req)
}

// storeHostAccount 解码 base64 密文并写入账户；中心只存字节，不解析明文
// 校验通过后先写审计，审计失败则中止（fail closed）
func (h *Inventory) storeHostAccount(w http.ResponseWriter, r *http.Request, hostID uuid.UUID, alias string, req accountRequest) {
	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		http.Error(w, "invalid base64 ciphertext", http.StatusBadRequest)
		return
	}
	account := inventory.HostAccount{
		HostID:               hostID,
		Alias:                alias,
		Username:             req.Username,
		AuthType:             req.AuthType,
		CredentialCiphertext: ciphertext,
	}
	// 只记录账户元信息，绝不写入凭据密文
	if err := inventory.ValidateHostAccount(account); err != nil {
		writeInventoryErr(w, err)
		return
	}
	host, err := h.store.GetHost(r.Context(), hostID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if host.ArchivedAt != nil {
		writeInventoryErr(w, inventory.ErrHostArchived)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host_account.create",
		TargetType: "host",
		TargetID:   hostID.String(),
		Detail:     map[string]any{"alias": alias, "username": req.Username, "auth_type": req.AuthType},
	}) {
		return
	}
	if err := h.svc.UpsertHostAccount(r.Context(), account); err != nil {
		writeInventoryErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
