// 文件名: gateway.go
// 描述: 中心终端网关：升级前完成授权与节点在线检查，经隧道桥接浏览器 WebSocket 与节点终端
// 作者: 江超欢
// 创建日期: 2026-12-11
package terminal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// openTimeout 等待节点回 terminal_opened 的时长；超时按网关错误返回 502
const openTimeout = 10 * time.Second

// browserWriteTimeout 浏览器写超时；浏览器 TCP 缓冲写满且不 RST 时也要能超时退出，避免持锁泄漏
const browserWriteTimeout = 10 * time.Second

// 终端尺寸缺省值，浏览器未传或传 0 时使用
const (
	defaultCols = 80
	defaultRows = 24
)

// Peer 网关依赖的节点隧道连接能力，便于用内存实现测试
type Peer interface {
	// Send 向节点写出一帧
	Send(env tunnel.Envelope) error
	// Request 发送请求并等待响应
	Request(ctx context.Context, env tunnel.Envelope, timeout time.Duration) (tunnel.Envelope, error)
	// Subscribe 订阅指定会话的节点帧
	Subscribe(sessionID string) (<-chan tunnel.Envelope, func())
}

// Peers 按节点 ID 取当前隧道连接；节点不在线时返回 false
type Peers interface {
	Peer(nodeID uuid.UUID) (Peer, bool)
}

// HostStore 终端网关需要的主机、账户与授权查询
type HostStore interface {
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
	// PinHostKey 主机未固定指纹时写入观察值（TOFU，条件更新不覆盖已有值）
	PinHostKey(ctx context.Context, hostID uuid.UUID, fingerprint string) error
}

// SessionStore 终端会话元信息落库
type SessionStore interface {
	// Start 写入一条 active 会话
	Start(ctx context.Context, s Session) error
	// Finish 结束会话，仅首次生效
	Finish(ctx context.Context, id uuid.UUID, status string) error
}

// Auditor 审计写入；与 audit.Service 的 Log 签名一致
type Auditor interface {
	Log(ctx context.Context, e audit.Entry) error
}

// Gateway 终端网关 HTTP handler
type Gateway struct {
	hosts       HostStore
	sessions    SessionStore
	peers       Peers
	auditor     Auditor
	currentUser func(context.Context) (auth.User, bool)
	upgrader    websocket.Upgrader
	openTimeout time.Duration
}

// NewGateway 构造终端网关；currentUser 用于从请求上下文取登录用户
func NewGateway(hosts HostStore, sessions SessionStore, peers Peers, auditor Auditor, currentUser func(context.Context) (auth.User, bool)) *Gateway {
	return &Gateway{
		hosts:       hosts,
		sessions:    sessions,
		peers:       peers,
		auditor:     auditor,
		currentUser: currentUser,
		upgrader: websocket.Upgrader{
			// 浏览器同源校验：无 Origin（非浏览器）放行，有则要求与 Host 一致
			CheckOrigin: func(r *http.Request) bool {
				origin := r.Header.Get("Origin")
				if origin == "" {
					return true
				}
				u, err := url.Parse(origin)
				return err == nil && u.Host == r.Host
			},
		},
		openTimeout: openTimeout,
	}
}

// HubPeers 把中心 Hub 适配为 Peers，使网关只依赖窄接口
func HubPeers(hub *tunnel.Hub) Peers {
	return hubPeers{hub: hub}
}

// hubPeers Hub 的 Peers 适配器
type hubPeers struct {
	hub *tunnel.Hub
}

// Peer 返回节点当前连接
func (h hubPeers) Peer(nodeID uuid.UUID) (Peer, bool) {
	p, ok := h.hub.Peer(nodeID)
	if !ok {
		return nil, false
	}
	return p, true
}

// browserMessage 浏览器发来的终端帧，仅识别 type 与 payload
type browserMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// errorFrame 节点断线时发给浏览器的错误帧
type errorFrame struct {
	Type string `json:"type"`
	Code string `json:"code"`
}

// ServeHTTP 处理 GET /api/hosts/{id}/terminal?account=<alias>&cols=..&rows=..
// 所有拒绝都在 WebSocket 升级前给出，避免越权建立会话
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, ok := g.currentUser(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	hostID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	alias := r.URL.Query().Get("account")
	if alias == "" {
		http.Error(w, "account required", http.StatusBadRequest)
		return
	}
	cols, rows, ok := terminalSize(w, r)
	if !ok {
		return
	}

	host, err := g.hosts.GetHost(r.Context(), hostID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if !g.authorize(w, r, user, host, alias) {
		return
	}
	if host.ArchivedAt != nil {
		http.Error(w, "主机已归档", http.StatusConflict)
		return
	}
	account, err := g.hosts.GetHostAccount(r.Context(), host.ID, alias)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	peer, online := g.peers.Peer(host.NodeID)
	if !online {
		writeNodeOffline(w)
		return
	}

	sessionID := uuid.New()
	session := Session{
		ID:           sessionID,
		UserID:       user.ID,
		HostID:       host.ID,
		NodeID:       host.NodeID,
		AccountAlias: alias,
		Cols:         cols,
		Rows:         rows,
	}
	// 状态变更先写审计，审计失败则中止（fail closed）
	if err := g.auditor.Log(r.Context(), audit.Entry{
		ActorID:    &user.ID,
		Action:     "terminal.open",
		TargetType: "host",
		TargetID:   host.ID.String(),
		Detail: map[string]any{
			"session_id":    sessionID.String(),
			"account_alias": alias,
			"node_id":       host.NodeID.String(),
		},
	}); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := g.sessions.Start(r.Context(), session); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// 先订阅再发 terminal_open，避免节点立即回传的数据帧丢失
	frames, unsubscribe := peer.Subscribe(sessionID.String())
	defer unsubscribe()

	payload, err := encodeOpenPayload(sessionID, host, account, cols, rows)
	if err != nil {
		g.finish(sessionID, "error")
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	opened, err := peer.Request(r.Context(), tunnel.Envelope{
		Type:      tunnel.TypeTerminalOpen,
		SessionID: sessionID.String(),
		Payload:   payload,
	}, g.openTimeout)
	if err != nil || opened.Type != tunnel.TypeTerminalOpened {
		// 节点未确认建链：通知节点收尾并结束会话记录
		_ = peer.Send(tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: sessionID.String()})
		g.finish(sessionID, "error")
		http.Error(w, "terminal open failed", http.StatusBadGateway)
		return
	}
	if host.SSHHostKey == "" {
		// 首次连接（TOFU）回写观察到的指纹；审计失败则跳过写入（fail-closed），均不影响会话
		var openedPayload tunnel.TerminalOpenedPayload
		if err := json.Unmarshal(opened.Payload, &openedPayload); err == nil && openedPayload.ObservedHostKey != "" {
			fp := openedPayload.ObservedHostKey
			if err := g.auditor.Log(r.Context(), audit.Entry{
				Action:     "host.host_key",
				TargetType: "host",
				TargetID:   host.ID.String(),
				Detail:     map[string]any{"fingerprint": fp, "source": "tofu"},
			}); err != nil {
				log.Printf("终端网关主机 %s 指纹审计失败，跳过回写: %v", host.ID, err)
			} else if err := g.hosts.PinHostKey(r.Context(), host.ID, fp); err != nil {
				log.Printf("终端网关回写主机 %s 密钥指纹失败: %v", host.ID, err)
			}
		}
	}

	browser, err := g.upgrader.Upgrade(w, r, nil)
	if err != nil {
		_ = peer.Send(tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: sessionID.String()})
		g.finish(sessionID, "error")
		return
	}
	g.bridge(browser, peer, sessionID, frames, unsubscribe)
}

// authorize 以主机业务域、标签与账户别名做 host:terminal 判定，拒绝时写 403
func (g *Gateway) authorize(w http.ResponseWriter, r *http.Request, user auth.User, host inventory.Host, alias string) bool {
	// 平台管理员短路放行，与其余 HTTP 入口保持一致
	if user.IsPlatformAdmin {
		return true
	}
	grants, err := g.hosts.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		writeStoreErr(w, err)
		return false
	}
	req := rbac.Request{
		UserID:       user.ID,
		Action:       rbac.ActionHostTerminal,
		HostID:       host.ID,
		Tags:         host.Tags,
		AccountAlias: alias,
	}
	if host.DomainID != nil {
		req.DomainID = *host.DomainID
	}
	if !rbac.Decide(grants, req).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

// bridge 在浏览器与节点之间双向转发终端帧，保证会话只结束一次
func (g *Gateway) bridge(browser *websocket.Conn, peer Peer, sessionID uuid.UUID, frames <-chan tunnel.Envelope, unsubscribe func()) {
	var (
		writeMu sync.Mutex
		once    sync.Once
		wg      sync.WaitGroup
	)
	writeBrowser := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		// 每次写都设超时：浏览器卡住时写失败返回，释放 writeMu 让 end 继续
		if err := browser.SetWriteDeadline(time.Now().Add(browserWriteTimeout)); err != nil {
			return err
		}
		return browser.WriteJSON(v)
	}
	// end 统一收尾：通知浏览器、关闭连接、通知节点、结束会话；sync.Once 保证只执行一次
	end := func(status string, closeCode int, notifyOffline bool) {
		once.Do(func() {
			if notifyOffline {
				_ = writeBrowser(errorFrame{Type: tunnel.TypeError, Code: "node_offline"})
			}
			if closeCode != 0 {
				writeMu.Lock()
				// 关闭帧同样带超时，保证 end 不会因写阻塞而无法完成收尾
				_ = browser.SetWriteDeadline(time.Now().Add(browserWriteTimeout))
				_ = browser.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(closeCode, "node_offline"), time.Now().Add(time.Second))
				writeMu.Unlock()
			}
			_ = browser.Close()
			_ = peer.Send(tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: sessionID.String()})
			unsubscribe()
			g.finish(sessionID, status)
		})
	}

	// 节点 → 浏览器：原样转发数据帧；终端退出则正常关闭
	wg.Add(1)
	go func() {
		defer wg.Done()
		for env := range frames {
			switch env.Type {
			case tunnel.TypeTerminalData:
				if err := writeBrowser(env); err != nil {
					end("error", 0, false)
					return
				}
			case tunnel.TypeTerminalExit:
				_ = writeBrowser(env)
				end("closed", websocket.CloseNormalClosure, false)
				return
			case tunnel.TypeError:
				// 隧道错误统一按节点离线处理
				end("error", websocket.CloseInternalServerErr, true)
				return
			}
		}
		// 订阅通道关闭即节点断开
		end("error", websocket.CloseInternalServerErr, true)
	}()

	// 浏览器 → 节点：只转发数据与窗口调整，其余帧忽略
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			var msg browserMessage
			if err := browser.ReadJSON(&msg); err != nil {
				// 浏览器断开：通知节点关闭 shell，会话按正常结束
				end("closed", 0, false)
				return
			}
			switch msg.Type {
			case tunnel.TypeTerminalData, tunnel.TypeTerminalResize:
				if err := peer.Send(tunnel.Envelope{
					Type:      msg.Type,
					SessionID: sessionID.String(),
					Payload:   msg.Payload,
				}); err != nil {
					end("error", websocket.CloseInternalServerErr, true)
					return
				}
			}
		}
	}()

	wg.Wait()
}

// finish 结束会话记录；失败只记录日志，不影响已断开的连接
func (g *Gateway) finish(sessionID uuid.UUID, status string) {
	// 传输层已断开，无法再向调用方报错，只能记录失败
	if err := g.sessions.Finish(context.Background(), sessionID, status); err != nil {
		log.Printf("终端会话 %s 结束落库失败: %v", sessionID, err)
	}
	// 结束审计为 teardown 阶段，失败无法回滚连接，记录后继续
	if err := g.auditor.Log(context.Background(), audit.Entry{
		Action:     "terminal.close",
		TargetType: "terminal_session",
		TargetID:   sessionID.String(),
		Detail:     map[string]any{"status": status},
	}); err != nil {
		log.Printf("终端会话 %s 结束审计失败: %v", sessionID, err)
	}
}

// encodeOpenPayload 组装 terminal_open 载荷；凭据只做 base64 编码，不解析明文
func encodeOpenPayload(sessionID uuid.UUID, host inventory.Host, account inventory.HostAccount, cols, rows int) ([]byte, error) {
	// shortcut: terminal frames base64 in JSON, switch to binary framing if CPU/bandwidth becomes an issue
	raw, err := json.Marshal(tunnel.TerminalOpenPayload{
		SessionID:     sessionID.String(),
		Address:       host.Address,
		Port:          host.Port,
		Username:      account.Username,
		CiphertextB64: base64.StdEncoding.EncodeToString(account.CredentialCiphertext),
		HostKeyFP:     host.SSHHostKey,
		Cols:          cols,
		Rows:          rows,
	})
	if err != nil {
		return nil, fmt.Errorf("生成终端打开载荷: %w", err)
	}
	return raw, nil
}

// terminalSize 解析 cols/rows，缺省使用默认尺寸，显式非法值返回 400
func terminalSize(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	cols, ok := querySize(w, r, "cols", defaultCols)
	if !ok {
		return 0, 0, false
	}
	rows, ok := querySize(w, r, "rows", defaultRows)
	if !ok {
		return 0, 0, false
	}
	return cols, rows, true
}

// querySize 解析单个尺寸参数，允许为空
func querySize(w http.ResponseWriter, r *http.Request, key string, def int) (int, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 || n > 10000 {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return 0, false
	}
	return n, true
}

// writeNodeOffline 升级前返回 409 与 node_offline 错误码
func writeNodeOffline(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_, _ = w.Write([]byte(`{"error":"node_offline"}`))
}

// writeStoreErr 把领域错误映射为 HTTP 状态码
func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, inventory.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
