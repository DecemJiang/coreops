// 文件名: nodegateway.go
// 描述: 节点隧道入口：要求 mTLS 客户端证书，从证书 CN 取节点 ID 并升级为 WebSocket
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"log"
	"net/http"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/tunnel"
)

// NodeGateway 节点隧道入口
type NodeGateway struct {
	hub      *tunnel.Hub
	upgrader websocket.Upgrader
}

// NewNodeGateway 构造节点隧道入口
func NewNodeGateway(hub *tunnel.Hub) *NodeGateway {
	return &NodeGateway{
		hub: hub,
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

	conn, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("节点 %s WebSocket 升级失败: %v", nodeID, err)
		return
	}
	// 读循环由 Peer 启动，handler 阻塞到连接结束，避免连接被提前回收
	g.hub.Attach(nodeID, conn).Wait()
}
