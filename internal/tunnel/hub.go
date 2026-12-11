// 文件名: hub.go
// 描述: 中心侧节点隧道 Hub 与 Peer，管理连接、请求关联、会话订阅与离线通知
// 作者: 江超欢
// 创建日期: 2026-12-11
package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// ErrPeerClosed 节点隧道已断开
var ErrPeerClosed = errors.New("节点隧道已关闭")

// subBuffer 单个会话订阅的缓冲帧数；缓冲满时丢弃帧（M1 不回放）
const subBuffer = 64

// recordingUploadTimeout 单个录像分块的落存储/落库上限，超时不影响隧道
const recordingUploadTimeout = 60 * time.Second

// NodeStatusStore 节点在线状态落库接口，由 nodes.Registry 实现
type NodeStatusStore interface {
	// SetNodeOnline 节点注册后置在线，记录版本与最后在线时间
	SetNodeOnline(ctx context.Context, nodeID uuid.UUID, version string) error
	// TouchNodeSeen 心跳时刷新最后在线时间
	TouchNodeSeen(ctx context.Context, nodeID uuid.UUID) error
	// SetNodeOffline 断线时置离线
	SetNodeOffline(ctx context.Context, nodeID uuid.UUID) error
}

// RecordingSink 接收节点上报的录像分块，由中心录像服务实现
type RecordingSink interface {
	// Upload 处理一个分块；返回 nil 表示已接收，Hub 据此回 ack
	Upload(ctx context.Context, nodeID uuid.UUID, sessionID string, seq uint64, last bool, data []byte) error
}

// Hub 管理中心侧全部节点隧道连接
type Hub struct {
	// Status 节点状态落库；须在 Attach 前设置，为 nil 时只维护内存态（测试用）
	Status NodeStatusStore
	// Recordings 录像分块接收；为 nil 时丢弃上报
	Recordings RecordingSink

	mu    sync.Mutex
	peers map[uuid.UUID]*Peer

	// statusMu 串行化状态落库，保证同一节点的 online/offline 写序不会被旧连接打乱
	statusMu sync.Mutex
}

// NewHub 构造空 Hub
func NewHub() *Hub {
	return &Hub{peers: make(map[uuid.UUID]*Peer)}
}

// Attach 挂载节点连接并启动读循环；同一节点重连时替换旧连接
func (h *Hub) Attach(nodeID uuid.UUID, conn *websocket.Conn) *Peer {
	p := &Peer{
		hub:     h,
		nodeID:  nodeID,
		conn:    conn,
		pending: make(map[string]chan Envelope),
		subs:    make(map[string][]*subscriber),
		done:    make(chan struct{}),
	}

	h.mu.Lock()
	old := h.peers[nodeID]
	h.peers[nodeID] = p
	h.mu.Unlock()

	go p.readLoop()
	if old != nil {
		// 旧连接上的会话订阅者收到离线错误；节点已由新连接接管，旧连接不会把状态写回离线
		old.shutdown()
	}
	return p
}

// Peer 返回节点的当前连接
func (h *Hub) Peer(nodeID uuid.UUID) (*Peer, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.peers[nodeID]
	return p, ok
}

// Disconnect 主动断开节点：置离线并通知其所有会话订阅者
func (h *Hub) Disconnect(nodeID uuid.UUID) {
	p, ok := h.Peer(nodeID)
	if !ok {
		return
	}
	p.shutdown()
}

// disconnect 由读循环在连接结束后调用；是否置离线由 shutdown 内的当前连接检查决定
func (h *Hub) disconnect(p *Peer) {
	p.shutdown()
}

// markOnline 仅当该 Peer 仍是节点当前连接时写入在线状态，避免旧连接的写覆盖新连接
func (h *Hub) markOnline(p *Peer, version string) {
	h.statusMu.Lock()
	defer h.statusMu.Unlock()

	h.mu.Lock()
	current := h.peers[p.nodeID] == p
	h.mu.Unlock()
	if !current || h.Status == nil {
		return
	}
	if err := h.Status.SetNodeOnline(context.Background(), p.nodeID, version); err != nil {
		log.Printf("节点 %s 上线状态写入失败: %v", p.nodeID, err)
	}
}

// markOffline 仅当该 Peer 仍是节点当前连接时移除连接并置离线；不跨数据库调用持 h.mu
func (h *Hub) markOffline(p *Peer) {
	h.statusMu.Lock()
	defer h.statusMu.Unlock()

	h.mu.Lock()
	current := h.peers[p.nodeID] == p
	if current {
		delete(h.peers, p.nodeID)
	}
	h.mu.Unlock()
	if !current || h.Status == nil {
		return
	}
	if err := h.Status.SetNodeOffline(context.Background(), p.nodeID); err != nil {
		log.Printf("节点 %s 离线状态写入失败: %v", p.nodeID, err)
	}
}

// Peer 单个节点的隧道连接；读循环把响应帧交给等待方，其余帧分发给会话订阅者
type Peer struct {
	hub    *Hub
	nodeID uuid.UUID
	conn   *websocket.Conn

	// writeMu 串行化 WriteJSON，避免并发写帧
	writeMu sync.Mutex

	mu      sync.Mutex
	pending map[string]chan Envelope
	subs    map[string][]*subscriber
	done    chan struct{}
	once    sync.Once
}

// subscriber 一个会话订阅；once 保证通道只关闭一次，取消订阅幂等
type subscriber struct {
	ch   chan Envelope
	once sync.Once
}

// close 关闭订阅通道，重复调用安全
func (s *subscriber) close() {
	s.once.Do(func() { close(s.ch) })
}

// Send 向节点写出一帧
func (p *Peer) Send(env Envelope) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.conn.WriteJSON(env); err != nil {
		return fmt.Errorf("写隧道帧: %w", err)
	}
	return nil
}

// Request 发送请求并按 Envelope.ID 等待对应响应；超时、上下文取消或连接断开时返回错误
func (p *Peer) Request(ctx context.Context, env Envelope, timeout time.Duration) (Envelope, error) {
	if env.ID == "" {
		env.ID = uuid.NewString()
	}
	ch := make(chan Envelope, 1)

	p.mu.Lock()
	p.pending[env.ID] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, env.ID)
		p.mu.Unlock()
	}()

	if err := p.Send(env); err != nil {
		return Envelope{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return Envelope{}, fmt.Errorf("等待节点响应: %w", ctx.Err())
	case <-p.done:
		return Envelope{}, ErrPeerClosed
	}
}

// Subscribe 订阅会话帧；返回接收通道与幂等的取消订阅函数
func (p *Peer) Subscribe(sessionID string) (<-chan Envelope, func()) {
	s := &subscriber{ch: make(chan Envelope, subBuffer)}

	p.mu.Lock()
	p.subs[sessionID] = append(p.subs[sessionID], s)
	p.mu.Unlock()

	unsubscribe := func() {
		p.mu.Lock()
		list := p.subs[sessionID]
		for i, item := range list {
			if item == s {
				p.subs[sessionID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(p.subs[sessionID]) == 0 {
			delete(p.subs, sessionID)
		}
		p.mu.Unlock()
		s.close()
	}
	return s.ch, unsubscribe
}

// Wait 阻塞到连接结束
func (p *Peer) Wait() {
	<-p.done
}

// readLoop 持续读取节点帧，连接结束后做离线清理
func (p *Peer) readLoop() {
	for {
		var env Envelope
		if err := p.conn.ReadJSON(&env); err != nil {
			break
		}
		p.handle(env)
	}
	p.hub.disconnect(p)
}

// handle 处理单帧：先做请求响应关联，再处理注册/心跳，其余按会话分发
func (p *Peer) handle(env Envelope) {
	// 终端帧带 SessionID，只走订阅分发；响应帧不带 SessionID 且 ID 命中等待方
	if env.ID != "" && env.SessionID == "" {
		p.mu.Lock()
		ch, ok := p.pending[env.ID]
		if ok {
			delete(p.pending, env.ID)
		}
		p.mu.Unlock()
		if ok {
			ch <- env
			return
		}
	}

	switch env.Type {
	case TypeRegister:
		p.register(env)
		return
	case TypeHeartbeat:
		p.touchSeen()
		if err := p.Send(Envelope{Type: TypeHeartbeat}); err != nil {
			log.Printf("节点 %s 心跳应答失败: %v", p.nodeID, err)
		}
		return
	case TypeRecordingUpload:
		p.hub.receiveRecording(p, env)
		return
	}

	if env.Seq != 0 {
		// shortcut: M1 只记录 Seq 用于诊断，不做补投与回放
		log.Printf("节点 %s 收到 seq=%d，M1 不做回放", p.nodeID, env.Seq)
	}
	p.dispatch(env)
}

// register 处理节点注册：置在线、记录版本并回应 register_ack
func (p *Peer) register(env Envelope) {
	var payload struct {
		Version string `json:"version"`
	}
	// 版本允许为空，解析失败不影响连接建立
	_ = json.Unmarshal(env.Payload, &payload)
	p.hub.markOnline(p, payload.Version)
	if err := p.Send(Envelope{Type: TypeRegisterAck}); err != nil {
		log.Printf("节点 %s 注册应答失败: %v", p.nodeID, err)
	}
}

// touchSeen 刷新节点最后在线时间
func (p *Peer) touchSeen() {
	if p.hub.Status == nil {
		return
	}
	if err := p.hub.Status.TouchNodeSeen(context.Background(), p.nodeID); err != nil {
		log.Printf("节点 %s 心跳状态写入失败: %v", p.nodeID, err)
	}
}

// receiveRecording 在独立协程处理录像分块，避免 Storage/数据库写阻塞隧道读循环
func (h *Hub) receiveRecording(p *Peer, env Envelope) {
	if h.Recordings == nil {
		return
	}
	go h.storeRecording(p, env)
}

// storeRecording 解析并落库一个分块；成功才回 ack，节点收到 ack 后才会删除本地文件。
// 失败只记录日志，不影响隧道与其他会话。
func (h *Hub) storeRecording(p *Peer, env Envelope) {
	var payload struct {
		SessionID string `json:"session_id"`
		Seq       uint64 `json:"seq"`
		Last      bool   `json:"last"`
		DataB64   string `json:"data_b64"`
	}
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		log.Printf("节点 %s 录像分块载荷非法: %v", p.nodeID, err)
		return
	}
	data, err := base64.StdEncoding.DecodeString(payload.DataB64)
	if err != nil {
		log.Printf("节点 %s 录像分块 base64 非法: %v", p.nodeID, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), recordingUploadTimeout)
	defer cancel()
	if err := h.Recordings.Upload(ctx, p.nodeID, payload.SessionID, payload.Seq, payload.Last, data); err != nil {
		log.Printf("节点 %s 录像分块 %s/%d 处理失败: %v", p.nodeID, payload.SessionID, payload.Seq, err)
		return
	}
	if err := p.Send(Envelope{Type: TypeRecordingAck, ID: env.ID}); err != nil {
		log.Printf("节点 %s 录像 ack 发送失败: %v", p.nodeID, err)
	}
}

// dispatch 把会话帧投递给该会话的所有订阅者；缓冲满时丢帧
func (p *Peer) dispatch(env Envelope) {
	if env.SessionID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.subs[env.SessionID] {
		select {
		case s.ch <- env:
		default:
			// shortcut: 订阅者过慢时丢帧，M1 不做回放
			log.Printf("会话 %s 订阅缓冲已满，丢弃 type=%s seq=%d", env.SessionID, env.Type, env.Seq)
		}
	}
}

// shutdown 关闭连接、通知订阅者并清理等待方；离线落库前会确认自己仍是当前连接
func (p *Peer) shutdown() {
	p.once.Do(func() {
		close(p.done)
		_ = p.conn.Close()
		p.notifyOffline()
		p.failPending()
		p.hub.markOffline(p)
	})
}

// notifyOffline 向该连接的所有会话订阅者发送 node_offline 并关闭通道
func (p *Peer) notifyOffline() {
	payload, _ := json.Marshal(map[string]string{"code": "node_offline"})
	ev := Envelope{Type: TypeError, Payload: payload}

	p.mu.Lock()
	defer p.mu.Unlock()
	for sessionID, list := range p.subs {
		for _, s := range list {
			select {
			case s.ch <- ev:
			default:
			}
			s.close()
		}
		delete(p.subs, sessionID)
	}
}

// failPending 清空等待中的请求表；Request 会因 done 关闭而返回 ErrPeerClosed
func (p *Peer) failPending() {
	p.mu.Lock()
	p.pending = make(map[string]chan Envelope)
	p.mu.Unlock()
}
