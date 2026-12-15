// 文件名: nodegateway.go
// 描述: 节点隧道入口：要求 mTLS 客户端证书，从证书 CN 取节点 ID 并升级为 WebSocket
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log"
	"net/http"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/nodes"
	"github.com/coreops/coreops/internal/tunnel"
)

// NodeStatusLookup 查询节点状态与证书指纹；节点不存在时返回 nodes.ErrNodeNotFound
type NodeStatusLookup interface {
	NodeStatus(ctx context.Context, id uuid.UUID) (string, error)
	CertFingerprint(ctx context.Context, id uuid.UUID) (string, error)
	SetCertFingerprint(ctx context.Context, id uuid.UUID, fp string) error
}

// NodeGateway 节点隧道入口
type NodeGateway struct {
	hub      *tunnel.Hub
	status   NodeStatusLookup
	upgrader websocket.Upgrader
}

// NewNodeGateway 构造节点隧道入口；status 用于拒绝已禁用或不存在的节点
func NewNodeGateway(hub *tunnel.Hub, status NodeStatusLookup) *NodeGateway {
	return &NodeGateway{
		hub:    hub,
		status: status,
		upgrader: websocket.Upgrader{
			// 节点主动连入，身份由 mTLS 证书决定，不做浏览器同源校验
			CheckOrigin: func(*http.Request) bool { return true },
		},
	}
}

// Register 注册节点隧道路由
func (g *NodeGateway) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/node/connect", g.Connect)
}

// Connect 处理 GET /api/node/connect；无有效客户端证书返回 401，节点 ID 只取自证书 CN
func (g *NodeGateway) Connect(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	nodeID, err := uuid.Parse(r.TLS.VerifiedChains[0][0].Subject.CommonName)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// 已禁用或不存在的节点不得建立隧道；此处在升级 WebSocket 之前拒绝
	status, err := g.status.NodeStatus(r.Context(), nodeID)
	if errors.Is(err, nodes.ErrNodeNotFound) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if status == "disabled" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// 校验客户端证书指纹；为空的历史节点首次连接时写回一次，视为迁移
	fp, err := g.status.CertFingerprint(r.Context(), nodeID)
	if errors.Is(err, nodes.ErrNodeNotFound) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	current := certFingerprint(r.TLS.PeerCertificates[0])
	if fp == "" {
		if err := g.status.SetCertFingerprint(r.Context(), nodeID, current); err != nil {
			switch {
			case errors.Is(err, nodes.ErrFingerprintMismatch):
				http.Error(w, "certificate revoked", http.StatusForbidden)
			case errors.Is(err, nodes.ErrNodeNotFound):
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
			return
		}
	} else if fp != current {
		http.Error(w, "certificate revoked", http.StatusForbidden)
		return
	}

	conn, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("节点 %s WebSocket 升级失败: %v", nodeID, err)
		return
	}
	// 读循环由 Peer 启动，handler 阻塞到连接结束，避免连接被提前回收
	g.hub.Attach(nodeID, conn).Wait()
}

// certFingerprint 计算证书 DER 的 SHA-256 小写十六进制指纹，与注册时落库格式一致
func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
