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
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// hostScanRequestMaxBytes 扫描请求体大小上限（64 KiB）
const hostScanRequestMaxBytes = 64 << 10

// hostScanWaitTimeout 中心等待节点扫描结果的时长上限
const hostScanWaitTimeout = 120 * time.Second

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
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
	CreateHostWithAccount(ctx context.Context, h inventory.Host, a inventory.HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error)
}

// HostOps 主机扫描与采集等运维接口集合
type HostOps struct {
	store   HostOpsStore
	peers   HostOpsPeers
	auditor HostOpsAuditor
}

// NewHostOps 构造主机运维接口
func NewHostOps(store HostOpsStore, peers HostOpsPeers, auditor HostOpsAuditor) *HostOps {
	return &HostOps{store: store, peers: peers, auditor: auditor}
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
	if strings.TrimSpace(req.Username) == "" {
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
		Username:      req.Username,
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
