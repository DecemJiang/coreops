// 文件名: inventory.go
// 描述: inventory HTTP 接口，薄 handler：解析入参、经 rbac 判定、调用服务层
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// Inventory inventory 接口集合
type Inventory struct {
	store   inventory.Store
	svc     *inventory.Service
	auditor *audit.Service
}

// NewInventory 构造 inventory 接口，auditor 用于所有写操作的 fail-closed 审计
func NewInventory(store inventory.Store, auditor *audit.Service) *Inventory {
	return &Inventory{store: store, svc: inventory.NewService(store), auditor: auditor}
}

// Register 在 mux 上注册 inventory 路由，全部要求登录；写操作在 handler 内经 rbac 判定
func (h *Inventory) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/sites", require(h.listSites))
	mux.Handle("POST /api/sites", require(h.createSite))
	mux.Handle("GET /api/nodes", require(h.listNodes))
	mux.Handle("GET /api/nodes/{id}/public-key", require(h.getNodeEncryptionKey))
	mux.Handle("GET /api/hosts", require(h.listHosts))
	mux.Handle("POST /api/hosts", require(h.createHost))
	mux.Handle("POST /api/hosts/import", require(h.importHosts))
	mux.Handle("GET /api/hosts/{id}", require(h.getHost))
	mux.Handle("PUT /api/hosts/{id}", require(h.updateHost))
	mux.Handle("PUT /api/hosts/{id}/host-key", require(h.putHostKey))
	mux.Handle("DELETE /api/hosts/{id}", require(h.deleteHost))
	mux.Handle("POST /api/hosts/{id}/restore", require(h.restoreHost))
	mux.Handle("GET /api/hosts/{id}/accounts", require(h.listHostAccounts))
	mux.Handle("POST /api/hosts/{id}/accounts", require(h.upsertHostAccount))
	mux.Handle("PUT /api/hosts/{id}/accounts/{alias}", require(h.putHostAccount))
	mux.Handle("GET /api/hosts/{id}/node-public-key", require(h.getNodePublicKey))
	mux.Handle("GET /api/domains", require(h.listDomains))
	mux.Handle("POST /api/domains", require(h.createDomain))
	mux.Handle("GET /api/grants", require(h.listGrants))
	mux.Handle("POST /api/grants", require(h.createGrant))
}

// siteRequest 站点请求体
type siteRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// domainRequest 业务域请求体
type domainRequest struct {
	Name   string     `json:"name"`
	SiteID *uuid.UUID `json:"site_id"`
}

// accountRequest 主机账户请求体，凭据为浏览器用节点公钥加密后的 base64 密文
type accountRequest struct {
	Alias         string `json:"alias"`
	Username      string `json:"username"`
	AuthType      string `json:"auth_type"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

// grantRequest 授权请求体
type grantRequest struct {
	SubjectType  string            `json:"subject_type"`
	SubjectID    uuid.UUID         `json:"subject_id"`
	Actions      []rbac.Action     `json:"actions"`
	RoleID       *uuid.UUID        `json:"role_id"`
	ScopeType    string            `json:"scope_type"`
	ScopeIDs     []uuid.UUID       `json:"scope_ids"`
	ScopeTags    map[string]string `json:"scope_tags"`
	AccountAlias string            `json:"account_alias"`
	Effect       string            `json:"effect"`
}

// grantView 授权响应体
type grantView struct {
	ID           uuid.UUID         `json:"id"`
	SubjectType  string            `json:"subject_type"`
	SubjectID    uuid.UUID         `json:"subject_id"`
	Actions      []rbac.Action     `json:"actions"`
	RoleID       *uuid.UUID        `json:"role_id,omitempty"`
	ScopeType    string            `json:"scope_type"`
	ScopeIDs     []uuid.UUID       `json:"scope_ids"`
	ScopeTags    map[string]string `json:"scope_tags"`
	AccountAlias string            `json:"account_alias"`
	Effect       string            `json:"effect"`
}

// listSites 处理 GET /api/sites
func (h *Inventory) listSites(w http.ResponseWriter, r *http.Request) {
	sites, err := h.store.ListSites(r.Context())
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

// createSite 处理 POST /api/sites；先写审计再落库
func (h *Inventory) createSite(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.store, rbac.ActionInventoryManage); !ok {
		return
	}
	var req siteRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if err := inventory.ValidateSite(inventory.Site{Name: req.Name, Description: req.Description}); err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "site.create",
		TargetType: "site",
		TargetID:   req.Name,
		Detail:     map[string]any{"name": req.Name},
	}) {
		return
	}
	site, err := h.store.CreateSite(r.Context(), req.Name, req.Description)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, site)
}

// listNodes 处理 GET /api/nodes
func (h *Inventory) listNodes(w http.ResponseWriter, r *http.Request) {
	siteID, ok := queryUUID(w, r, "site_id")
	if !ok {
		return
	}
	nodes, err := h.store.ListNodes(r.Context(), siteID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

// getNodeEncryptionKey 处理 GET /api/nodes/{id}/public-key
// 返回节点凭据加密公钥 PEM；要求平台管理员或全局 inventory:manage，节点不存在或未注册公钥时 404
func (h *Inventory) getNodeEncryptionKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.store, rbac.ActionInventoryManage); !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	pem, err := h.store.NodePublicKey(r.Context(), id)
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

// listHosts 处理 GET /api/hosts，支持资产字段筛选与 limit/offset 分页（上限 500）
func (h *Inventory) listHosts(w http.ResponseWriter, r *http.Request) {
	nodeID, ok := queryUUID(w, r, "node_id")
	if !ok {
		return
	}
	domainID, ok := queryUUID(w, r, "domain_id")
	if !ok {
		return
	}
	limit, ok := queryNonNegativeInt(w, r, "limit")
	if !ok {
		return
	}
	if limit > 500 {
		limit = 500
	}
	offset, ok := queryNonNegativeInt(w, r, "offset")
	if !ok {
		return
	}
	q := r.URL.Query()
	filter := inventory.HostFilter{
		NodeID:          nodeID,
		DomainID:        domainID,
		Tag:             q.Get("tag"),
		Query:           q.Get("q"),
		IDC:             q.Get("idc"),
		Owner:           q.Get("owner"),
		Env:             q.Get("env"),
		Purpose:         q.Get("purpose"),
		OS:              q.Get("os"),
		IncludeArchived: q.Get("include_archived") == "1",
		Limit:           limit,
		Offset:          offset,
	}
	hosts, err := h.svc.ListHosts(r.Context(), filter)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, hosts)
}

// createHost 处理 POST /api/hosts
func (h *Inventory) createHost(w http.ResponseWriter, r *http.Request) {
	var host inventory.Host
	if !decodeJSON(w, r, &host) {
		return
	}
	// 预生成主键，先写审计再落库，审计失败则不创建
	host.ID = uuid.New()
	// 按目标主机的业务域与标签判定，域/标签级管理员可在自身范围内建主机
	if !h.requireHostManager(w, r, rbac.ActionInventoryManage, host) {
		return
	}
	// 纯校验先于审计：非法请求不留下 host.create 记录
	if err := inventory.ValidateHost(host); err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.create",
		TargetType: "host",
		TargetID:   host.ID.String(),
		Detail:     map[string]any{"name": host.Name, "address": host.Address, "port": host.Port},
	}) {
		return
	}
	created, err := h.svc.CreateHost(r.Context(), host)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// importResult 主机导入结果，errors 始终为数组
type importResult struct {
	Created int                     `json:"created"`
	Errors  []inventory.ImportError `json:"errors"`
}

// importHosts 处理 POST /api/hosts/import
// 逐行按业务域与标签判定 inventory:manage，越权、无效或未知资源的行记入 errors 而不落库
func (h *Inventory) importHosts(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// 入口门禁：非平台管理员必须至少持有一条 inventory:manage 授权，空文件也不能绕过
	var (
		grants []rbac.Grant
		err    error
	)
	if !user.IsPlatformAdmin {
		grants, err = h.store.ListGrantsForUser(r.Context(), user.ID)
		if err != nil {
			writeInventoryErr(w, err)
			return
		}
		if !rbac.HasGrantAction(grants, rbac.ActionInventoryManage) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		http.Error(w, "invalid multipart form", http.StatusBadRequest)
		return
	}
	file, filename, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing file field", http.StatusBadRequest)
		return
	}
	defer file.Close()

	nodes, err := h.store.ListNodes(r.Context(), uuid.Nil)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	domains, err := h.store.ListDomains(r.Context())
	if err != nil {
		writeInventoryErr(w, err)
		return
	}

	rows, err := inventory.ParseHostCSV(file)
	result := importResult{Errors: make([]inventory.ImportError, 0)}
	if err != nil {
		var perrs inventory.ImportErrors
		if !errors.As(err, &perrs) {
			writeInventoryErr(w, err)
			return
		}
		result.Errors = append(result.Errors, perrs...)
	}

	// CSV 解析通过后才写汇总审计，解析失败不留下 host.import 记录
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.import",
		TargetType: "host",
		TargetID:   filename.Filename,
		Detail:     map[string]any{"filename": filename.Filename},
	}) {
		return
	}

	nodeByName := make(map[string]uuid.UUID, len(nodes))
	for _, n := range nodes {
		nodeByName[n.Name] = n.ID
	}
	domainByName := make(map[string]uuid.UUID, len(domains))
	for _, d := range domains {
		domainByName[d.Name] = d.ID
	}

	for _, row := range rows {
		nodeID, ok := nodeByName[row.NodeName]
		if !ok {
			result.Errors = append(result.Errors, inventory.ImportError{
				Line: row.Line, Message: "节点不存在: " + row.NodeName,
			})
			continue
		}
		var domainID *uuid.UUID
		if row.DomainName != "" {
			id, ok := domainByName[row.DomainName]
			if !ok {
				result.Errors = append(result.Errors, inventory.ImportError{
					Line: row.Line, Message: "业务域不存在: " + row.DomainName,
				})
				continue
			}
			domainID = &id
		}
		existing, err := h.store.GetHostByEndpoint(r.Context(), nodeID, row.Address, row.Port)
		if err != nil && !errors.Is(err, inventory.ErrNotFound) {
			writeInventoryErr(w, err)
			return
		}
		// 与单台主机写入一致：改已有主机时，原主机与目标范围都必须可管理，防止跨域接管
		if !user.IsPlatformAdmin {
			if !hostAllowed(grants, user.ID, domainID, row.Tags) {
				result.Errors = append(result.Errors, inventory.ImportError{
					Line: row.Line, Message: "无权限导入该主机",
				})
				continue
			}
			if existing.ID != uuid.Nil && !hostAllowed(grants, user.ID, existing.DomainID, existing.Tags) {
				result.Errors = append(result.Errors, inventory.ImportError{
					Line: row.Line, Message: "无权限修改该主机",
				})
				continue
			}
		}
		if _, err := h.svc.UpsertHost(r.Context(), inventory.Host{
			NodeID:     nodeID,
			Name:       row.Name,
			Address:    row.Address,
			Port:       row.Port,
			OS:         row.OS,
			DomainID:   domainID,
			Tags:       row.Tags,
			IDC:        row.IDC,
			Rack:       row.Rack,
			Purpose:    row.Purpose,
			Owner:      row.Owner,
			Env:        row.Env,
			AssetNo:    row.AssetNo,
			CPUCores:   row.CPUCores,
			MemMB:      row.MemMB,
			DiskGB:     row.DiskGB,
			SSHHostKey: row.SSHHostKey,
		}, user.ID); err != nil {
			// 只向调用方暴露校验错误，避免泄露数据库内部细节
			msg := "导入失败"
			if errors.Is(err, inventory.ErrInvalid) {
				msg = err.Error()
			}
			result.Errors = append(result.Errors, inventory.ImportError{Line: row.Line, Message: msg})
			continue
		}
		result.Created++
	}
	writeJSON(w, http.StatusOK, result)
}

// getHost 处理 GET /api/hosts/{id}
func (h *Inventory) getHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	host, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, host)
}

// updateHost 处理 PUT /api/hosts/{id}
// 要求原主机与更新后的目标都在当前管理员的范围内，防止把范围外主机改入自己的域
func (h *Inventory) updateHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	// 先按原始键检测资产等保留字段，再解码为主机结构体
	var raw map[string]json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	if err := inventory.ValidateHostUpdateKeys(raw); err != nil {
		writeInventoryErr(w, err)
		return
	}
	body, err := json.Marshal(raw)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	var host inventory.Host
	if err := json.Unmarshal(body, &host); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	host.ID = id
	existing, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !h.requireHostManager(w, r, rbac.ActionInventoryManage, existing) ||
		!h.requireHostManager(w, r, rbac.ActionInventoryManage, host) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.update",
		TargetType: "host",
		TargetID:   id.String(),
		Detail:     map[string]any{"name": host.Name, "address": host.Address, "port": host.Port},
	}) {
		return
	}
	updated, err := h.svc.UpdateHost(r.Context(), host)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// hostKeyRequest 主机密钥指纹请求体；空串表示清除固定
type hostKeyRequest struct {
	Fingerprint string `json:"fingerprint"`
}

// putHostKey 处理 PUT /api/hosts/{id}/host-key，设置或清除主机指纹并写审计
func (h *Inventory) putHostKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req hostKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// 格式错误在审计与落库前返回 400
	if err := inventory.ValidateHostKeyFingerprint(req.Fingerprint); err != nil {
		writeInventoryErr(w, err)
		return
	}
	existing, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !h.requireHostManager(w, r, rbac.ActionInventoryManage, existing) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.host_key",
		TargetType: "host",
		TargetID:   id.String(),
		Detail:     map[string]any{"fingerprint": req.Fingerprint},
	}) {
		return
	}
	if err := h.svc.SetHostKey(r.Context(), id, req.Fingerprint); err != nil {
		writeInventoryErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteHost 处理 DELETE /api/hosts/{id}，改为归档（写 archived_at）并保留会话历史
func (h *Inventory) deleteHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	existing, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !h.requireHostManager(w, r, rbac.ActionInventoryManage, existing) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.delete",
		TargetType: "host",
		TargetID:   id.String(),
		Detail:     map[string]any{"name": existing.Name, "address": existing.Address, "archived": true},
	}) {
		return
	}
	if err := h.store.ArchiveHost(r.Context(), id); err != nil {
		writeInventoryErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// restoreHost 处理 POST /api/hosts/{id}/restore，清空 archived_at 并写审计
func (h *Inventory) restoreHost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	existing, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !h.requireHostManager(w, r, rbac.ActionInventoryManage, existing) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.restore",
		TargetType: "host",
		TargetID:   id.String(),
		Detail:     map[string]any{"name": existing.Name, "address": existing.Address},
	}) {
		return
	}
	if err := h.store.RestoreHost(r.Context(), id); err != nil {
		writeInventoryErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// listHostAccounts 处理 GET /api/hosts/{id}/accounts
func (h *Inventory) listHostAccounts(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	accounts, err := h.store.ListHostAccounts(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, accounts)
}

// upsertHostAccount 处理 POST /api/hosts/{id}/accounts，别名取自请求体
func (h *Inventory) upsertHostAccount(w http.ResponseWriter, r *http.Request) {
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
	h.storeHostAccount(w, r, id, req.Alias, req)
}

// listDomains 处理 GET /api/domains
func (h *Inventory) listDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := h.store.ListDomains(r.Context())
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, domains)
}

// createDomain 处理 POST /api/domains
func (h *Inventory) createDomain(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireManager(w, r, h.store, rbac.ActionInventoryManage); !ok {
		return
	}
	var req domainRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "domain.create",
		TargetType: "domain",
		TargetID:   req.Name,
		Detail:     map[string]any{"name": req.Name},
	}) {
		return
	}
	domain, err := h.store.CreateDomain(r.Context(), req.Name, req.SiteID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, domain)
}

// listGrants 处理 GET /api/grants，只返回当前用户自己的授权
func (h *Inventory) listGrants(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	grants, err := h.store.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	views := make([]grantView, 0, len(grants))
	for _, g := range grants {
		// 有效授权已按当前用户展开，主体统一呈现为当前用户，便于前端权限探测
		g.SubjectType = "user"
		views = append(views, toGrantView(g))
	}
	writeJSON(w, http.StatusOK, views)
}

// createGrant 处理 POST /api/grants
// 非平台管理员只能授出普通用户授权且不得超出自己拥有的动作与范围，判定复用 rbac.CanDelegate
func (h *Inventory) createGrant(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req grantRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// 组授权与角色引用仅平台管理员可创建，非管理员先于校验返回 403
	if !user.IsPlatformAdmin &&
		((req.SubjectType != "" && req.SubjectType != "user") || req.RoleID != nil) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	target := grantOf(req)
	if target.SubjectType == "" {
		target.SubjectType = "user"
	}
	// 先校验入参，保证任何调用者拿到的格式错误都是 400，而不是被授权判定掩盖成 403
	if err := h.svc.ValidateGrant(target); err != nil {
		writeInventoryErr(w, err)
		return
	}
	// 主体与角色存在性预检先于审计，不存在返回 400 且不留下 grant.create 记录
	exists, err := h.store.SubjectExists(r.Context(), target.SubjectType, target.SubjectID)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !exists {
		writeInventoryErr(w, fmt.Errorf("%w: 授权主体不存在", inventory.ErrInvalid))
		return
	}
	if target.RoleID != nil {
		roleExists, err := h.store.RoleExists(r.Context(), *target.RoleID)
		if err != nil {
			writeInventoryErr(w, err)
			return
		}
		if !roleExists {
			writeInventoryErr(w, fmt.Errorf("%w: 引用角色不存在", inventory.ErrInvalid))
			return
		}
	}

	if !user.IsPlatformAdmin {
		grants, err := h.store.ListGrantsForUser(r.Context(), user.ID)
		if err != nil {
			writeInventoryErr(w, err)
			return
		}
		// 先确认自己在目标范围持有 grant:manage，再确认能授出目标动作
		manage := target
		manage.Actions = []rbac.Action{rbac.ActionGrantManage}
		manage.AccountAlias = ""
		if !rbac.CanDelegate(grants, manage) || !rbac.CanDelegate(grants, target) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	// 预生成主键并在授权判定通过后先写审计
	target.ID = uuid.New()
	actionNames := make([]string, 0, len(target.Actions))
	for _, a := range target.Actions {
		actionNames = append(actionNames, string(a))
	}
	var roleID any
	if target.RoleID != nil {
		roleID = target.RoleID.String()
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "grant.create",
		TargetType: "grant",
		TargetID:   target.ID.String(),
		Detail: map[string]any{
			"subject_type": target.SubjectType,
			"subject_id":   target.SubjectID.String(),
			"actions":      actionNames,
			"role_id":      roleID,
			"scope_type":   target.ScopeType,
		},
	}) {
		return
	}
	grant, err := h.svc.CreateGrant(r.Context(), target)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toGrantView(grant))
}

// requireManager 校验当前用户对指定动作的授权，失败时写回响应
func requireManager(w http.ResponseWriter, r *http.Request, grants inventory.Store, action rbac.Action) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	// 平台管理员短路放行，其余一律走判定引擎
	if user.IsPlatformAdmin {
		return user, true
	}
	userGrants, err := grants.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		writeInventoryErr(w, err)
		return auth.User{}, false
	}
	if !rbac.Decide(userGrants, rbac.Request{UserID: user.ID, Action: action}).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// requireHostManager 以目标主机的业务域与标签判定动作，平台管理员短路放行
// 域级与标签级 inventory:manage 只有在主机的 DomainID/Tags 命中时才放行
func (h *Inventory) requireHostManager(w http.ResponseWriter, r *http.Request, action rbac.Action, host inventory.Host) bool {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if user.IsPlatformAdmin {
		return true
	}
	grants, err := h.store.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		writeInventoryErr(w, err)
		return false
	}
	req := rbac.Request{UserID: user.ID, Action: action, Tags: host.Tags}
	if host.DomainID != nil {
		req.DomainID = *host.DomainID
	}
	if !rbac.Decide(grants, req).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

// hostAllowed 以业务域与标签判定用户能否管理该主机，供导入逐行复用
func hostAllowed(grants []rbac.Grant, userID uuid.UUID, domainID *uuid.UUID, tags map[string]string) bool {
	req := rbac.Request{UserID: userID, Action: rbac.ActionInventoryManage, Tags: tags}
	if domainID != nil {
		req.DomainID = *domainID
	}
	return rbac.Decide(grants, req).Allowed
}

// grantOf 把请求体转换为授权模型
func grantOf(req grantRequest) rbac.Grant {
	return rbac.Grant{
		SubjectType:  req.SubjectType,
		SubjectID:    req.SubjectID,
		Actions:      req.Actions,
		RoleID:       req.RoleID,
		ScopeType:    req.ScopeType,
		ScopeIDs:     req.ScopeIDs,
		ScopeTags:    req.ScopeTags,
		AccountAlias: req.AccountAlias,
		Effect:       req.Effect,
	}
}

// toGrantView 把授权模型转换为响应体
func toGrantView(g rbac.Grant) grantView {
	scopeIDs := g.ScopeIDs
	if scopeIDs == nil {
		scopeIDs = []uuid.UUID{}
	}
	scopeTags := g.ScopeTags
	if scopeTags == nil {
		scopeTags = map[string]string{}
	}
	subjectType := g.SubjectType
	if subjectType == "" {
		subjectType = "user"
	}
	return grantView{
		ID:           g.ID,
		SubjectType:  subjectType,
		SubjectID:    g.SubjectID,
		Actions:      g.Actions,
		RoleID:       g.RoleID,
		ScopeType:    g.ScopeType,
		ScopeIDs:     scopeIDs,
		ScopeTags:    scopeTags,
		AccountAlias: g.AccountAlias,
		Effect:       g.Effect,
	}
}

// decodeJSON 解析请求体，超过 MaxBytesReader 限制时返回 413，其余解析失败返回 400
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return false
	}
	return true
}

// pathUUID 解析路径参数 id，失败时写回 400
func pathUUID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return uuid.Nil, false
	}
	return id, true
}

// queryNonNegativeInt 解析可选非负整数查询参数，缺失返回 0，非法时写回 400
func queryNonNegativeInt(w http.ResponseWriter, r *http.Request, key string) (int, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return 0, false
	}
	return n, true
}

// queryUUID 解析可选查询参数，缺失时返回 uuid.Nil
func queryUUID(w http.ResponseWriter, r *http.Request, key string) (uuid.UUID, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return uuid.Nil, true
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return uuid.Nil, false
	}
	return id, true
}

// writeInventoryErr 把领域错误映射为 HTTP 状态码
func writeInventoryErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, inventory.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, inventory.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, inventory.ErrHostArchived):
		http.Error(w, "主机已归档", http.StatusConflict)
	case errors.Is(err, inventory.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
