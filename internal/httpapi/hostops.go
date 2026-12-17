// 文件名: hostops.go
// 描述: 主机扫描与相关运维接口：隧道帧请求转发、全局授权门禁、参数校验与审计
// 作者: 江超欢
// 创建日期: 2026-12-17
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/cmdb"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// hostScanRequestMaxBytes 扫描请求体大小上限（64 KiB）
const hostScanRequestMaxBytes = 64 << 10

// hostScanWaitTimeout 中心等待节点扫描结果的时长上限
const hostScanWaitTimeout = 120 * time.Second

// hostBatchRequestMaxBytes 批量创建主机请求体大小上限（128 KiB）
const hostBatchRequestMaxBytes = 128 << 10

// hostCollectWaitTimeout 中心等待节点采集结果的时长上限
const hostCollectWaitTimeout = 20 * time.Second

// hostBatchCollectMaxHosts 批量采集单次请求主机数量上限
const hostBatchCollectMaxHosts = 100

// hostBatchCollectConcurrency 批量采集并发 worker 数量
const hostBatchCollectConcurrency = 8

// hostBatchCollectRequestMaxBytes 批量采集请求体大小上限（64 KiB）
const hostBatchCollectRequestMaxBytes = 64 << 10

// HostOpsPeer 单个控制节点的隧道请求能力，*tunnel.Peer 直接满足
type HostOpsPeer interface {
	Request(ctx context.Context, env tunnel.Envelope, timeout time.Duration) (tunnel.Envelope, error)
}

// HostOpsPeers 按节点 ID 查询当前在线隧道连接
type HostOpsPeers interface {
	Peer(nodeID uuid.UUID) (HostOpsPeer, bool)
}

// HostOpsAuditor 审计写入能力，*audit.Service 直接满足
type HostOpsAuditor interface {
	Log(ctx context.Context, e audit.Entry) error
	LogTx(ctx context.Context, tx pgx.Tx, e audit.Entry) error
}

// HostOpsStore 主机运维接口所需存储能力，inventory.PGStore 直接满足
type HostOpsStore interface {
	ListNodes(ctx context.Context, siteID uuid.UUID) ([]inventory.Node, error)
	NodePublicKey(ctx context.Context, nodeID uuid.UUID) (string, error)
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
	ListHostAccounts(ctx context.Context, hostID uuid.UUID) ([]inventory.HostAccount, error)
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
	CreateHostWithAccount(ctx context.Context, h inventory.Host, a inventory.HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error)
}

// HostOpsAssetStore CMDB 资产写入能力，*cmdb.Store 直接满足
type HostOpsAssetStore interface {
	ApplyAssetPatch(ctx context.Context, hostID uuid.UUID, patch cmdb.AssetPatch, actor *uuid.UUID, auditFn cmdb.AssetAuditFunc) error
}

// HostOps 主机扫描与采集等运维接口集合
type HostOps struct {
	store     HostOpsStore
	cmdbStore HostOpsAssetStore
	peers     HostOpsPeers
	auditor   HostOpsAuditor
}

// NewHostOps 构造主机运维接口
func NewHostOps(store HostOpsStore, cmdbStore HostOpsAssetStore, peers HostOpsPeers, auditor HostOpsAuditor) *HostOps {
	return &HostOps{store: store, cmdbStore: cmdbStore, peers: peers, auditor: auditor}
}

// hostOpsHubPeers 把 *tunnel.Hub 适配为 HostOpsPeers，避免 httpapi 直接依赖具体 Peer 指针
type hostOpsHubPeers struct {
	hub *tunnel.Hub
}

// Peer 查询节点当前连接并转换为 HostOpsPeer
func (p hostOpsHubPeers) Peer(nodeID uuid.UUID) (HostOpsPeer, bool) {
	if p.hub == nil {
		return nil, false
	}
	peer, ok := p.hub.Peer(nodeID)
	if !ok || peer == nil {
		return nil, false
	}
	return peer, true
}

// HostOpsHubPeers 返回基于隧道 Hub 的节点连接查询适配器
func HostOpsHubPeers(hub *tunnel.Hub) HostOpsPeers {
	return hostOpsHubPeers{hub: hub}
}

// Register 注册主机运维路由，全部要求登录
func (h *HostOps) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("POST /api/hosts/scan", require(h.scanHosts))
	mux.Handle("POST /api/hosts/batch", require(h.batchCreateHosts))
	mux.Handle("POST /api/hosts/batch-collect-info", require(h.batchCollectHostInfo))
	mux.Handle("POST /api/hosts/{id}/collect-info", require(h.collectHostInfo))
}

// requireGlobal 校验当前用户对动作的全局授权；判定请求无资源上下文，因此范围授权不通过
func (h *HostOps) requireGlobal(w http.ResponseWriter, r *http.Request, action rbac.Action) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	if user.IsPlatformAdmin {
		return user, true
	}
	grants, err := h.store.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return auth.User{}, false
	}
	if !rbac.Decide(grants, rbac.Request{UserID: user.ID, Action: action}).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// requireHostCMDBManage 校验当前用户对主机的 cmdb:manage 授权；平台管理员短路，否则按主机范围判定
func (h *HostOps) requireHostCMDBManage(w http.ResponseWriter, r *http.Request, host inventory.Host) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	if user.IsPlatformAdmin {
		return user, true
	}
	grants, err := h.store.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return auth.User{}, false
	}
	req := rbac.Request{
		UserID: user.ID,
		Action: rbac.ActionCMDBManage,
		HostID: host.ID,
		Tags:   host.Tags,
	}
	if host.DomainID != nil {
		req.DomainID = *host.DomainID
	}
	if !rbac.Decide(grants, req).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// hostCollectSafeErrors 节点采集失败的固定安全文案白名单，避免透传可能含敏感信息的任意错误
var hostCollectSafeErrors = map[string]struct{}{
	"采集载荷非法":      {},
	"采集参数不完整":     {},
	"凭据密文非法":      {},
	"凭据解密失败":      {},
	"主机密钥指纹不匹配":   {},
	"采集超时":        {},
	"连接主机失败":      {},
	"创建 SSH 会话失败": {},
	"采集失败":        {},
	"未采集到主机信息":    {},
	"编码采集结果失败":    {},
}

// hostCollectResponse 采集响应体：五字段固定输出，缺失字段为 null
type hostCollectResponse struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	CPUCores *int   `json:"cpu_cores"`
	MemMB    *int   `json:"mem_mb"`
	DiskGB   *int   `json:"disk_gb"`
}

// collectHostInfo 处理 POST /api/hosts/{id}/collect-info：校验主机范围权限与指纹后先写审计再发 host_collect 帧
func (h *HostOps) collectHostInfo(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	host, err := h.store.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if _, ok := h.requireHostCMDBManage(w, r, host); !ok {
		return
	}
	if host.ArchivedAt != nil {
		writeInventoryErr(w, inventory.ErrHostArchived)
		return
	}
	alias := strings.TrimSpace(r.URL.Query().Get("account"))
	if alias == "" {
		http.Error(w, "invalid account", http.StatusBadRequest)
		return
	}
	account, err := h.store.GetHostAccount(r.Context(), host.ID, alias)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if strings.TrimSpace(host.SSHHostKey) == "" {
		http.Error(w, "主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机", http.StatusConflict)
		return
	}
	peer, ok := h.peers.Peer(host.NodeID)
	if !ok || peer == nil {
		http.Error(w, "节点不在线", http.StatusServiceUnavailable)
		return
	}

	// 先写审计后发帧：审计失败直接中止；detail 不含凭据密文与采集输出
	if err := h.auditor.Log(r.Context(), audit.Entry{
		ActorID:    auditActor(r),
		Action:     "cmdb.collect",
		TargetType: "host",
		TargetID:   host.ID.String(),
		Detail: map[string]any{
			"host_id":       host.ID.String(),
			"account_alias": alias,
		},
	}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	payload, err := json.Marshal(tunnel.HostCollectRequest{
		Address:       host.Address,
		Port:          host.Port,
		Username:      account.Username,
		CiphertextB64: base64.StdEncoding.EncodeToString(account.CredentialCiphertext),
		HostKeyFP:     host.SSHHostKey,
		TimeoutMS:     tunnel.HostCollectTimeoutMS,
	})
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	resp, err := peer.Request(r.Context(), tunnel.Envelope{Type: tunnel.TypeHostCollect, Payload: payload}, hostCollectWaitTimeout)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			http.Error(w, "采集超时", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "节点返回错误", http.StatusBadGateway)
		return
	}
	var result tunnel.HostCollectResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		http.Error(w, "节点返回错误", http.StatusBadGateway)
		return
	}
	if result.Status != "ok" {
		msg := "节点返回错误"
		if _, safe := hostCollectSafeErrors[result.Error]; safe {
			msg = result.Error
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, hostCollectResponse{
		Hostname: result.Hostname,
		OS:       result.OS,
		CPUCores: result.CPUCores,
		MemMB:    result.MemMB,
		DiskGB:   result.DiskGB,
	})
}

// hostScanRequest 扫描请求体：凭据只接受浏览器加密后的密文
type hostScanRequest struct {
	NodeID        string `json:"node_id"`
	Range         string `json:"range"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

// hostScanResponse 扫描响应体；results 始终输出为数组
type hostScanResponse struct {
	Results []tunnel.HostScanItem `json:"results"`
}

// scanHosts 处理 POST /api/hosts/scan：校验入参、确认节点在线、先写审计再发 host_scan 帧
func (h *HostOps) scanHosts(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireGlobal(w, r, rbac.ActionInventoryManage); !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, hostScanRequestMaxBytes)
	var req hostScanRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	nodeID, err := uuid.Parse(strings.TrimSpace(req.NodeID))
	if err != nil {
		http.Error(w, "invalid node_id", http.StatusBadRequest)
		return
	}
	rangeSpec := strings.TrimSpace(req.Range)
	targets, err := inventory.ExpandIPv4Range(rangeSpec)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		http.Error(w, "invalid username", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.CiphertextB64) == "" {
		http.Error(w, "invalid ciphertext", http.StatusBadRequest)
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil || len(decoded) == 0 {
		http.Error(w, "invalid ciphertext", http.StatusBadRequest)
		return
	}

	// 节点必须存在且隧道在线，查找节点时不缓存任何凭据信息
	nodes, err := h.store.ListNodes(r.Context(), uuid.Nil)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	found := false
	for _, n := range nodes {
		if n.ID == nodeID {
			found = true
			break
		}
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	peer, ok := h.peers.Peer(nodeID)
	if !ok || peer == nil {
		http.Error(w, "节点不在线", http.StatusServiceUnavailable)
		return
	}
	// 节点缺少凭据公钥时前端无法加密，提前 404 且不写审计不发帧
	pem, err := h.store.NodePublicKey(r.Context(), nodeID)
	if err != nil || strings.TrimSpace(pem) == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	// 先写审计后发帧：审计失败直接中止；detail 不含用户名与凭据密文
	if err := h.auditor.Log(r.Context(), audit.Entry{
		ActorID:    auditActor(r),
		Action:     "host.scan",
		TargetType: "node",
		TargetID:   nodeID.String(),
		Detail: map[string]any{
			"node_id": nodeID.String(),
			"range":   rangeSpec,
			"port":    req.Port,
			"targets": len(targets),
		},
	}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	payload, err := json.Marshal(tunnel.HostScanRequest{
		Targets:       targets,
		Port:          req.Port,
		Username:      username,
		CiphertextB64: req.CiphertextB64,
		TimeoutMS:     tunnel.HostScanDefaultTimeoutMS,
	})
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	resp, err := peer.Request(r.Context(), tunnel.Envelope{Type: tunnel.TypeHostScan, Payload: payload}, hostScanWaitTimeout)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			http.Error(w, "扫描超时", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "节点返回错误", http.StatusBadGateway)
		return
	}
	var result tunnel.HostScanResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil || result.Error != "" {
		http.Error(w, "节点返回错误", http.StatusBadGateway)
		return
	}
	if result.Results == nil {
		result.Results = []tunnel.HostScanItem{}
	}
	writeJSON(w, http.StatusOK, hostScanResponse{Results: result.Results})
}

// hostBatchCreateItem 批量创建中的单台主机条目
type hostBatchCreateItem struct {
	Address    string `json:"address"`
	SSHHostKey string `json:"ssh_host_key"`
}

// hostBatchCreateRequest 批量创建主机请求体；凭据只接受浏览器加密后的密文
type hostBatchCreateRequest struct {
	NodeID        string                `json:"node_id"`
	Port          int                   `json:"port"`
	Username      string                `json:"username"`
	AuthType      string                `json:"auth_type"`
	CiphertextB64 string                `json:"ciphertext_b64"`
	Hosts         []hostBatchCreateItem `json:"hosts"`
}

// hostBatchCreateError 单台主机创建失败信息，仅含地址与固定错误描述
type hostBatchCreateError struct {
	Address string `json:"address"`
	Error   string `json:"error"`
}

// hostBatchCreateResponse 批量创建响应体；created 与 errors 始终输出为数组
type hostBatchCreateResponse struct {
	Created []inventory.Host       `json:"created"`
	Errors  []hostBatchCreateError `json:"errors"`
}

// preparedBatchHost 预校验并预生成 ID 后的主机与账户组合
type preparedBatchHost struct {
	host    inventory.Host
	account inventory.HostAccount
}

// batchCreateHosts 处理 POST /api/hosts/batch：全部入参预校验后逐台事务创建主机与账户
func (h *HostOps) batchCreateHosts(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.requireGlobal(w, r, rbac.ActionInventoryManage); !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, hostBatchRequestMaxBytes)
	var req hostBatchCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	nodeID, err := uuid.Parse(strings.TrimSpace(req.NodeID))
	if err != nil {
		http.Error(w, "invalid node_id", http.StatusBadRequest)
		return
	}
	if len(req.Hosts) == 0 || len(req.Hosts) > tunnel.HostScanMaxTargets {
		http.Error(w, "invalid hosts", http.StatusBadRequest)
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		http.Error(w, "invalid username", http.StatusBadRequest)
		return
	}
	if req.AuthType != "password" {
		http.Error(w, "invalid auth_type", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.CiphertextB64) == "" {
		http.Error(w, "invalid ciphertext", http.StatusBadRequest)
		return
	}
	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil || len(ciphertext) == 0 {
		http.Error(w, "invalid ciphertext", http.StatusBadRequest)
		return
	}

	// 先完成地址、指纹与领域模型全部校验并预生成 ID，任何一项非法都不创建任何主机
	seen := make(map[string]struct{}, len(req.Hosts))
	prepared := make([]preparedBatchHost, 0, len(req.Hosts))
	for _, item := range req.Hosts {
		address := strings.TrimSpace(item.Address)
		addr, err := netip.ParseAddr(address)
		if err != nil || !addr.Is4() {
			http.Error(w, "invalid address", http.StatusBadRequest)
			return
		}
		if _, dup := seen[address]; dup {
			http.Error(w, "duplicate address", http.StatusBadRequest)
			return
		}
		seen[address] = struct{}{}
		if strings.TrimSpace(item.SSHHostKey) == "" {
			http.Error(w, "invalid ssh_host_key", http.StatusBadRequest)
			return
		}
		if err := inventory.ValidateHostKeyFingerprint(item.SSHHostKey); err != nil {
			http.Error(w, "invalid ssh_host_key", http.StatusBadRequest)
			return
		}
		hostID := uuid.New()
		host := inventory.Host{
			ID:         hostID,
			NodeID:     nodeID,
			Name:       address,
			Address:    address,
			Port:       req.Port,
			OS:         "linux",
			SSHHostKey: item.SSHHostKey,
		}
		account := inventory.HostAccount{
			HostID:               hostID,
			Alias:                username,
			Username:             username,
			AuthType:             "password",
			CredentialCiphertext: ciphertext,
		}
		if err := inventory.ValidateHost(host); err != nil {
			writeInventoryErr(w, err)
			return
		}
		if err := inventory.ValidateHostAccount(account); err != nil {
			writeInventoryErr(w, err)
			return
		}
		prepared = append(prepared, preparedBatchHost{host: host, account: account})
	}

	// 节点必须存在，校验失败时不落库
	nodes, err := h.store.ListNodes(r.Context(), uuid.Nil)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	found := false
	for _, n := range nodes {
		if n.ID == nodeID {
			found = true
			break
		}
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	actorID := auditActor(r)
	created := make([]inventory.Host, 0, len(prepared))
	errs := make([]hostBatchCreateError, 0)
	for _, item := range prepared {
		host := item.host
		account := item.account
		createdHost, err := h.store.CreateHostWithAccount(r.Context(), host, account, func(ctx context.Context, tx pgx.Tx) error {
			// 同一事务内写主机与账户两条审计，detail 不含密码明文与凭据密文
			if err := h.auditor.LogTx(ctx, tx, audit.Entry{
				ActorID:    actorID,
				Action:     "host.create",
				TargetType: "host",
				TargetID:   host.ID.String(),
				Detail: map[string]any{
					"name":    host.Name,
					"address": host.Address,
					"port":    host.Port,
				},
			}); err != nil {
				return err
			}
			return h.auditor.LogTx(ctx, tx, audit.Entry{
				ActorID:    actorID,
				Action:     "host_account.create",
				TargetType: "host",
				TargetID:   host.ID.String(),
				Detail: map[string]any{
					"alias":     account.Alias,
					"username":  account.Username,
					"auth_type": account.AuthType,
				},
			})
		})
		if err != nil {
			msg := "创建失败"
			if errors.Is(err, inventory.ErrConflict) {
				msg = "主机已存在"
			}
			errs = append(errs, hostBatchCreateError{Address: host.Address, Error: msg})
			continue
		}
		created = append(created, createdHost)
	}
	writeJSON(w, http.StatusOK, hostBatchCreateResponse{Created: created, Errors: errs})
}

// hostBatchCollectRequest 批量采集请求体
type hostBatchCollectRequest struct {
	HostIDs []string `json:"host_ids"`
	Account string   `json:"account"`
}

// hostBatchCollectItem 批量采集中的单台主机结果
type hostBatchCollectItem struct {
	HostID string   `json:"host_id"`
	Status string   `json:"status"` // updated / failed
	Error  string   `json:"error,omitempty"`
	Fields []string `json:"fields,omitempty"`
}

// hostBatchCollectResponse 批量采集响应体；results 始终为数组且与请求顺序一致
type hostBatchCollectResponse struct {
	Updated int                    `json:"updated"`
	Failed  int                    `json:"failed"`
	Results []hostBatchCollectItem `json:"results"`
}

// batchCollectHostInfo 处理 POST /api/hosts/batch-collect-info：校验入参后按 8 并发逐台采集并写入资产
func (h *HostOps) batchCollectHostInfo(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, hostBatchCollectRequestMaxBytes)
	var req hostBatchCollectRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.HostIDs) == 0 || len(req.HostIDs) > hostBatchCollectMaxHosts {
		http.Error(w, "invalid host_ids", http.StatusBadRequest)
		return
	}
	hostIDs := make([]uuid.UUID, 0, len(req.HostIDs))
	seen := make(map[uuid.UUID]struct{}, len(req.HostIDs))
	for _, raw := range req.HostIDs {
		id, err := uuid.Parse(strings.TrimSpace(raw))
		if err != nil {
			http.Error(w, "invalid host_ids", http.StatusBadRequest)
			return
		}
		if _, dup := seen[id]; dup {
			http.Error(w, "invalid host_ids", http.StatusBadRequest)
			return
		}
		seen[id] = struct{}{}
		hostIDs = append(hostIDs, id)
	}
	account := strings.TrimSpace(req.Account)

	// 非平台管理员一次性读取授权列表，后续逐台按主机范围判定
	var grants []rbac.Grant
	if !user.IsPlatformAdmin {
		var err error
		grants, err = h.store.ListGrantsForUser(r.Context(), user.ID)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	results := make([]hostBatchCollectItem, len(hostIDs))
	workers := hostBatchCollectConcurrency
	if len(hostIDs) < workers {
		workers = len(hostIDs)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = h.collectAndUpdateHost(r.Context(), user, grants, hostIDs[idx], account)
			}
		}()
	}
	for i := range hostIDs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	updated := 0
	for _, item := range results {
		if item.Status == "updated" {
			updated++
		}
	}
	writeJSON(w, http.StatusOK, hostBatchCollectResponse{
		Updated: updated,
		Failed:  len(results) - updated,
		Results: results,
	})
}

// collectAndUpdateHost 对单台主机完成权限判定、账户解析、采集审计、发帧采集与资产写入
func (h *HostOps) collectAndUpdateHost(ctx context.Context, user auth.User, grants []rbac.Grant, hostID uuid.UUID, requestedAccount string) hostBatchCollectItem {
	item := hostBatchCollectItem{HostID: hostID.String(), Status: "failed"}
	fail := func(msg string) hostBatchCollectItem {
		item.Error = msg
		return item
	}

	host, err := h.store.GetHost(ctx, hostID)
	if err != nil {
		if errors.Is(err, inventory.ErrNotFound) {
			return fail("主机不存在")
		}
		return fail("读取主机失败")
	}
	if !user.IsPlatformAdmin {
		req := rbac.Request{
			UserID: user.ID,
			Action: rbac.ActionCMDBManage,
			HostID: host.ID,
			Tags:   host.Tags,
		}
		if host.DomainID != nil {
			req.DomainID = *host.DomainID
		}
		if !rbac.Decide(grants, req).Allowed {
			return fail("无权限")
		}
	}
	if host.ArchivedAt != nil {
		return fail("主机已归档")
	}
	if strings.TrimSpace(host.SSHHostKey) == "" {
		return fail("主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机")
	}

	// 未指定别名时仅能用列表接口取元信息，长度唯一时需再次读取含凭据密文的完整账户
	var account inventory.HostAccount
	alias := requestedAccount
	if alias != "" {
		account, err = h.store.GetHostAccount(ctx, host.ID, alias)
		if err != nil {
			if errors.Is(err, inventory.ErrNotFound) {
				return fail("账户不存在")
			}
			return fail("读取账户失败")
		}
	} else {
		accounts, err := h.store.ListHostAccounts(ctx, host.ID)
		if err != nil {
			return fail("读取账户失败")
		}
		if len(accounts) == 0 {
			return fail("主机未配置账户")
		}
		if len(accounts) > 1 {
			return fail("存在多个账户，请指定账户别名")
		}
		alias = accounts[0].Alias
		account, err = h.store.GetHostAccount(ctx, host.ID, alias)
		if err != nil {
			if errors.Is(err, inventory.ErrNotFound) {
				return fail("账户不存在")
			}
			return fail("读取账户失败")
		}
	}

	peer, ok := h.peers.Peer(host.NodeID)
	if !ok || peer == nil {
		return fail("节点不在线")
	}

	// 先写审计后发帧：审计失败直接中止；detail 不含凭据密文与采集输出
	if err := h.auditor.Log(ctx, audit.Entry{
		ActorID:    &user.ID,
		Action:     "cmdb.collect",
		TargetType: "host",
		TargetID:   host.ID.String(),
		Detail: map[string]any{
			"host_id":       host.ID.String(),
			"account_alias": alias,
		},
	}); err != nil {
		return fail("审计失败")
	}

	payload, err := json.Marshal(tunnel.HostCollectRequest{
		Address:       host.Address,
		Port:          host.Port,
		Username:      account.Username,
		CiphertextB64: base64.StdEncoding.EncodeToString(account.CredentialCiphertext),
		HostKeyFP:     host.SSHHostKey,
		TimeoutMS:     tunnel.HostCollectTimeoutMS,
	})
	if err != nil {
		return fail("节点返回错误")
	}
	resp, err := peer.Request(ctx, tunnel.Envelope{Type: tunnel.TypeHostCollect, Payload: payload}, hostCollectWaitTimeout)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fail("采集超时")
		}
		return fail("节点返回错误")
	}
	var result tunnel.HostCollectResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		return fail("节点返回错误")
	}
	if result.Status != "ok" {
		msg := "采集主机信息失败"
		if _, safe := hostCollectSafeErrors[result.Error]; safe {
			msg = result.Error
		}
		return fail(msg)
	}

	// 只写非空的三个数值字段，其余资产字段保持不变
	patch := cmdb.AssetPatch{
		Text:   map[string]string{},
		Int:    map[string]*int{},
		Custom: map[string]any{},
	}
	if result.CPUCores != nil {
		patch.Int["cpu_cores"] = result.CPUCores
	}
	if result.MemMB != nil {
		patch.Int["mem_mb"] = result.MemMB
	}
	if result.DiskGB != nil {
		patch.Int["disk_gb"] = result.DiskGB
	}
	if len(patch.Int) == 0 {
		return fail("未采集到可写入字段")
	}

	changed := []string{}
	if err := h.cmdbStore.ApplyAssetPatch(ctx, host.ID, patch, &user.ID, func(ctx context.Context, tx pgx.Tx, changedFields []string) error {
		if changedFields == nil {
			changedFields = []string{}
		}
		if err := h.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    &user.ID,
			Action:     "cmdb.update",
			TargetType: "host",
			TargetID:   host.ID.String(),
			Detail: map[string]any{
				"host_id": host.ID.String(),
				"fields":  changedFields,
			},
		}); err != nil {
			return err
		}
		changed = changedFields
		return nil
	}); err != nil {
		return fail("写入资产失败")
	}
	item.Status = "updated"
	item.Fields = changed
	return item
}
