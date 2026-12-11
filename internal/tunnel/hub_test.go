// 文件名: hub_test.go
// 描述: 中心 Hub 的隧道协议测试：请求响应关联、断线通知与会话订阅
// 作者: 江超欢
// 创建日期: 2026-12-11
package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/nodes"
)

// testUpgrader 测试用 WebSocket 升级器
var testUpgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

// attachTestPeer 起 httptest 服务，把升级后的连接交给 Hub，并返回客户端连接
func attachTestPeer(t *testing.T, hub *Hub, nodeID uuid.UUID) *websocket.Conn {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := testUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		// 读循环由 Peer 启动，阻塞到连接结束，避免连接被提前回收
		hub.Attach(nodeID, conn).Wait()
	}))
	t.Cleanup(srv.Close)

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("连接测试服务: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	waitFor(t, "节点挂载到 Hub", func() bool {
		_, ok := hub.Peer(nodeID)
		return ok
	})
	return conn
}

// waitFor 轮询等待条件成立，超时则失败
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", what)
}

// TestRequestResponseOverWebsocket 校验 Request 按 ID 关联节点回包
func TestRequestResponseOverWebsocket(t *testing.T) {
	hub := NewHub()
	nodeID := uuid.New()
	conn := attachTestPeer(t, hub, nodeID)
	peer, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点未挂载")
	}

	clientErr := make(chan error, 1)
	go func() {
		var req Envelope
		if err := conn.ReadJSON(&req); err != nil {
			clientErr <- err
			return
		}
		if req.Type != TypeTerminalOpen {
			clientErr <- fmt.Errorf("客户端收到 type = %q, 期望 %q", req.Type, TypeTerminalOpen)
			return
		}
		clientErr <- conn.WriteJSON(Envelope{Type: TypeTerminalOpened, ID: req.ID})
	}()

	resp, err := peer.Request(context.Background(), Envelope{Type: TypeTerminalOpen, ID: "req-1"}, 2*time.Second)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if err := <-clientErr; err != nil {
		t.Fatalf("客户端: %v", err)
	}
	if resp.Type != TypeTerminalOpened || resp.ID != "req-1" {
		t.Fatalf("响应 = %+v, 期望 type=%q id=%q", resp, TypeTerminalOpened, "req-1")
	}
}

// TestDisconnectNotifiesSessionSubscribers 校验断线向该节点所有会话订阅者发送 node_offline 并关闭通道
func TestDisconnectNotifiesSessionSubscribers(t *testing.T) {
	hub := NewHub()
	nodeID := uuid.New()
	attachTestPeer(t, hub, nodeID)
	peer, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点未挂载")
	}

	ch1, unsubscribe1 := peer.Subscribe("s1")
	defer unsubscribe1()
	ch2, unsubscribe2 := peer.Subscribe("s2")
	defer unsubscribe2()

	hub.Disconnect(nodeID)

	for name, ch := range map[string]<-chan Envelope{"s1": ch1, "s2": ch2} {
		select {
		case env, ok := <-ch:
			if !ok {
				t.Fatalf("%s 通道未收到离线错误即关闭", name)
			}
			if env.Type != TypeError {
				t.Fatalf("%s 收到 type = %q, 期望 %q", name, env.Type, TypeError)
			}
			var payload struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(env.Payload, &payload); err != nil || payload.Code != "node_offline" {
				t.Fatalf("%s 离线载荷 = %s (err=%v), 期望 code=node_offline", name, env.Payload, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s 未收到离线错误", name)
		}
		if _, ok := <-ch; ok {
			t.Fatalf("%s 通道应已关闭", name)
		}
	}

	if _, ok := hub.Peer(nodeID); ok {
		t.Fatal("Disconnect 后仍能查到 Peer")
	}
}

// TestTerminalFramesRouteToSubscribers 校验带 SessionID 的终端帧只进订阅通道，不命中请求等待方
func TestTerminalFramesRouteToSubscribers(t *testing.T) {
	hub := NewHub()
	nodeID := uuid.New()
	conn := attachTestPeer(t, hub, nodeID)
	peer, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点未挂载")
	}
	ch, unsubscribe := peer.Subscribe("s1")
	defer unsubscribe()

	errCh := make(chan error, 1)
	go func() {
		_, err := peer.Request(context.Background(),
			Envelope{Type: TypeTerminalOpen, ID: "req-terminal"}, 300*time.Millisecond)
		errCh <- err
	}()

	var req Envelope
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&req); err != nil {
		t.Fatalf("读取请求帧: %v", err)
	}
	// 回一帧 ID 相同但带 SessionID 的终端数据，必须走订阅而不是请求响应
	if err := conn.WriteJSON(Envelope{Type: TypeTerminalData, ID: req.ID, SessionID: "s1"}); err != nil {
		t.Fatalf("发送终端帧: %v", err)
	}

	select {
	case env := <-ch:
		if env.Type != TypeTerminalData || env.SessionID != "s1" {
			t.Fatalf("订阅通道收到 %+v, 期望 terminal_data/s1", env)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("订阅通道未收到终端帧")
	}
	if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Request 错误 = %v, 期望超时", err)
	}
}

// TestUnsubscribeIsIdempotent 校验重复取消订阅不 panic
func TestUnsubscribeIsIdempotent(t *testing.T) {
	hub := NewHub()
	nodeID := uuid.New()
	attachTestPeer(t, hub, nodeID)
	peer, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点未挂载")
	}

	_, unsubscribe := peer.Subscribe("s1")
	unsubscribe()
	unsubscribe()
}

// fakeStatus 记录 Hub 对节点状态的写入，用于无数据库时验证注册/心跳/离线路径
type fakeStatus struct {
	mu      sync.Mutex
	online  map[uuid.UUID]string
	seen    map[uuid.UUID]int
	offline map[uuid.UUID]bool
}

// newFakeStatus 构造内存状态存储
func newFakeStatus() *fakeStatus {
	return &fakeStatus{
		online:  make(map[uuid.UUID]string),
		seen:    make(map[uuid.UUID]int),
		offline: make(map[uuid.UUID]bool),
	}
}

// SetNodeOnline 记录上线版本
func (f *fakeStatus) SetNodeOnline(_ context.Context, nodeID uuid.UUID, version string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.online[nodeID] = version
	f.offline[nodeID] = false
	return nil
}

// TouchNodeSeen 累计心跳次数
func (f *fakeStatus) TouchNodeSeen(_ context.Context, nodeID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seen[nodeID]++
	return nil
}

// SetNodeOffline 记录离线
func (f *fakeStatus) SetNodeOffline(_ context.Context, nodeID uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offline[nodeID] = true
	return nil
}

// snapshot 返回状态快照，避免测试里跨锁读取
func (f *fakeStatus) snapshot(nodeID uuid.UUID) (version string, seen int, offline bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.online[nodeID], f.seen[nodeID], f.offline[nodeID]
}

// TestRegisterHeartbeatDisconnectUpdateStore 校验注册、心跳、断线分别写入状态存储
func TestRegisterHeartbeatDisconnectUpdateStore(t *testing.T) {
	hub := NewHub()
	store := newFakeStatus()
	hub.Status = store
	nodeID := uuid.New()
	conn := attachTestPeer(t, hub, nodeID)
	if _, ok := hub.Peer(nodeID); !ok {
		t.Fatal("节点未挂载")
	}

	if err := conn.WriteJSON(Envelope{Type: TypeRegister, Payload: json.RawMessage(`{"version":"1.2.3"}`)}); err != nil {
		t.Fatalf("发送 register: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var ack Envelope
	if err := conn.ReadJSON(&ack); err != nil || ack.Type != TypeRegisterAck {
		t.Fatalf("register_ack = %+v (err=%v)", ack, err)
	}
	waitFor(t, "记录在线版本", func() bool {
		version, _, _ := store.snapshot(nodeID)
		return version == "1.2.3"
	})

	if err := conn.WriteJSON(Envelope{Type: TypeHeartbeat}); err != nil {
		t.Fatalf("发送 heartbeat: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&ack); err != nil || ack.Type != TypeHeartbeat {
		t.Fatalf("heartbeat 应答 = %+v (err=%v)", ack, err)
	}
	waitFor(t, "记录心跳", func() bool {
		_, seen, _ := store.snapshot(nodeID)
		return seen > 0
	})

	hub.Disconnect(nodeID)
	waitFor(t, "记录离线", func() bool {
		_, _, offline := store.snapshot(nodeID)
		return offline
	})
}

// insertTunnelTestNode 建测试站点与节点，返回上下文、连接池与节点 ID；未配置测试库时跳过
func insertTunnelTestNode(t *testing.T) (context.Context, *pgxpool.Pool, uuid.UUID) {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var siteID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "隧道站点-"+suffix,
	).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	nodeID := uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into nodes (id, site_id, name) values ($1, $2, $3)`, nodeID, siteID, "隧道节点-"+suffix,
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from nodes where id = $1`, nodeID)
		pool.Exec(b, `delete from sites where id = $1`, siteID)
	})
	return ctx, pool, nodeID
}

// TestRegisterAndHeartbeatPersistNodeState 校验注册置在线并记录版本、心跳刷新 last_seen_at、断线置离线
func TestRegisterAndHeartbeatPersistNodeState(t *testing.T) {
	ctx, pool, nodeID := insertTunnelTestNode(t)

	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	hub := NewHub()
	hub.Status = nodes.NewRegistry(pool, ca, audit.New(pool))

	conn := attachTestPeer(t, hub, nodeID)
	if _, ok := hub.Peer(nodeID); !ok {
		t.Fatal("节点未挂载")
	}

	if err := conn.WriteJSON(Envelope{Type: TypeRegister, Payload: json.RawMessage(`{"version":"9.9.9"}`)}); err != nil {
		t.Fatalf("发送 register: %v", err)
	}
	var ack Envelope
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("读取 register_ack: %v", err)
	}
	if ack.Type != TypeRegisterAck {
		t.Fatalf("应答 type = %q, 期望 %q", ack.Type, TypeRegisterAck)
	}

	var firstSeen time.Time
	waitFor(t, "注册置在线并记录版本", func() bool {
		var status, version string
		err := pool.QueryRow(ctx,
			`select status, version, last_seen_at from nodes where id = $1`, nodeID,
		).Scan(&status, &version, &firstSeen)
		return err == nil && status == "online" && version == "9.9.9" && !firstSeen.IsZero()
	})

	if err := conn.WriteJSON(Envelope{Type: TypeHeartbeat}); err != nil {
		t.Fatalf("发送 heartbeat: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("读取 heartbeat 应答: %v", err)
	}
	if ack.Type != TypeHeartbeat {
		t.Fatalf("心跳应答 type = %q, 期望 %q", ack.Type, TypeHeartbeat)
	}
	waitFor(t, "心跳刷新 last_seen_at", func() bool {
		var seen time.Time
		err := pool.QueryRow(ctx, `select last_seen_at from nodes where id = $1`, nodeID).Scan(&seen)
		return err == nil && seen.After(firstSeen)
	})

	conn.Close()
	waitFor(t, "断线置离线", func() bool {
		var status string
		err := pool.QueryRow(ctx, `select status from nodes where id = $1`, nodeID).Scan(&status)
		return err == nil && status == "offline"
	})
}

// blockingOffline 在写离线状态前阻塞，用于构造“旧连接的离线写晚于新连接上线”的时序
type blockingOffline struct {
	NodeStatusStore
	startOnce  sync.Once
	finishOnce sync.Once
	started    chan struct{}
	release    chan struct{}
	finished   chan struct{}
}

// SetNodeOffline 首次进入时通知测试，等待放行后落库，完成后关闭 finished
func (b *blockingOffline) SetNodeOffline(ctx context.Context, nodeID uuid.UUID) error {
	b.startOnce.Do(func() { close(b.started) })
	<-b.release
	err := b.NodeStatusStore.SetNodeOffline(ctx, nodeID)
	b.finishOnce.Do(func() { close(b.finished) })
	return err
}

// TestStaleOfflineWriteDoesNotOverwriteReconnect 构造旧连接离线写晚到的时序，校验最终状态仍为在线
func TestStaleOfflineWriteDoesNotOverwriteReconnect(t *testing.T) {
	ctx, pool, nodeID := insertTunnelTestNode(t)
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := &blockingOffline{
		NodeStatusStore: nodes.NewRegistry(pool, ca, audit.New(pool)),
		started:         make(chan struct{}),
		release:         make(chan struct{}),
		finished:        make(chan struct{}),
	}
	hub := NewHub()
	hub.Status = store

	// A 挂载后开始断开，离线写被卡住
	attachTestPeer(t, hub, nodeID)
	peerA, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点 A 未挂载")
	}
	chA, unsubscribe := peerA.Subscribe("s1")
	defer unsubscribe()

	go hub.Disconnect(nodeID)
	select {
	case <-store.started:
	case <-time.After(2 * time.Second):
		t.Fatal("A 的离线写未开始")
	}

	// B 在 A 的离线写落库前重连并注册
	connB := attachTestPeer(t, hub, nodeID)
	if err := connB.WriteJSON(Envelope{Type: TypeRegister, Payload: json.RawMessage(`{"version":"8.8.8"}`)}); err != nil {
		t.Fatalf("发送 register: %v", err)
	}
	// 给未修复实现留出把 B 写成在线的时间
	time.Sleep(200 * time.Millisecond)

	close(store.release)
	select {
	case <-store.finished:
	case <-time.After(2 * time.Second):
		t.Fatal("A 的离线写未完成")
	}
	waitFor(t, "重连后仍在线", func() bool {
		var status, version string
		err := pool.QueryRow(ctx, `select status, version from nodes where id = $1`, nodeID).
			Scan(&status, &version)
		return err == nil && status == "online" && version == "8.8.8"
	})

	select {
	case env := <-chA:
		if env.Type != TypeError {
			t.Fatalf("A 订阅者收到 type = %q, 期望 %q", env.Type, TypeError)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("A 订阅者未收到离线错误")
	}
}

// TestReplacedPeerDoesNotMarkNodeOffline 校验旧连接断开不会把已重连上线的节点写回离线
func TestReplacedPeerDoesNotMarkNodeOffline(t *testing.T) {
	ctx, pool, nodeID := insertTunnelTestNode(t)
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	hub.Status = nodes.NewRegistry(pool, ca, audit.New(pool))

	// 先挂 A 并订阅一个会话
	attachTestPeer(t, hub, nodeID)
	peerA, ok := hub.Peer(nodeID)
	if !ok {
		t.Fatal("节点 A 未挂载")
	}
	chA, unsubscribe := peerA.Subscribe("s1")
	defer unsubscribe()

	// B 重连接管；A 的会话订阅者应收到离线错误
	connB := attachTestPeer(t, hub, nodeID)
	select {
	case env := <-chA:
		if env.Type != TypeError {
			t.Fatalf("A 订阅者收到 type = %q, 期望 %q", env.Type, TypeError)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("A 订阅者未收到离线错误")
	}

	if err := connB.WriteJSON(Envelope{Type: TypeRegister, Payload: json.RawMessage(`{"version":"7.7.7"}`)}); err != nil {
		t.Fatalf("发送 register: %v", err)
	}
	var ack Envelope
	if err := connB.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := connB.ReadJSON(&ack); err != nil || ack.Type != TypeRegisterAck {
		t.Fatalf("register_ack = %+v (err=%v)", ack, err)
	}
	waitFor(t, "B 注册置在线", func() bool {
		var status, version string
		err := pool.QueryRow(ctx, `select status, version from nodes where id = $1`, nodeID).
			Scan(&status, &version)
		return err == nil && status == "online" && version == "7.7.7"
	})

	// 再跑 A 的断开清理，不得把 B 的在线状态覆盖为离线
	hub.disconnect(peerA)
	peerA.shutdown()

	var status, version string
	if err := pool.QueryRow(ctx,
		`select status, version from nodes where id = $1`, nodeID,
	).Scan(&status, &version); err != nil {
		t.Fatal(err)
	}
	if status != "online" || version != "7.7.7" {
		t.Fatalf("节点状态 = %q/%q, 期望 online/7.7.7", status, version)
	}
}

// blockingRecordingSink 阻塞的上传实现，用于验证录像落库不占用隧道读循环
type blockingRecordingSink struct {
	started chan struct{}
	release chan struct{}
}

// Upload 通知已开始后阻塞到 release 或上下文取消
func (b *blockingRecordingSink) Upload(ctx context.Context, _ uuid.UUID, _ string, _ uint64, _ bool, _ []byte) error {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestRecordingUploadDoesNotBlockReadLoop 校验慢上传期间心跳仍能被读循环及时处理
func TestRecordingUploadDoesNotBlockReadLoop(t *testing.T) {
	hub := NewHub()
	sink := &blockingRecordingSink{started: make(chan struct{}, 1), release: make(chan struct{})}
	hub.Recordings = sink
	nodeID := uuid.New()
	conn := attachTestPeer(t, hub, nodeID)

	payload, err := json.Marshal(map[string]any{
		"session_id": uuid.NewString(),
		"seq":        1,
		"last":       true,
		"data_b64":   base64.StdEncoding.EncodeToString([]byte("chunk")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteJSON(Envelope{Type: TypeRecordingUpload, ID: "rec-1", Payload: payload}); err != nil {
		t.Fatalf("发送录像分块: %v", err)
	}

	select {
	case <-sink.started:
	case <-time.After(2 * time.Second):
		t.Fatal("录像上传未开始")
	}

	// 上传仍阻塞时，心跳必须照常应答
	if err := conn.WriteJSON(Envelope{Type: TypeHeartbeat}); err != nil {
		t.Fatalf("发送心跳: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var heartbeat Envelope
	if err := conn.ReadJSON(&heartbeat); err != nil || heartbeat.Type != TypeHeartbeat {
		t.Fatalf("心跳应答 = %+v (err=%v)", heartbeat, err)
	}

	// 放行上传后应收到 ack
	close(sink.release)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var ack Envelope
	if err := conn.ReadJSON(&ack); err != nil || ack.Type != TypeRecordingAck || ack.ID != "rec-1" {
		t.Fatalf("录像 ack = %+v (err=%v)", ack, err)
	}
}
