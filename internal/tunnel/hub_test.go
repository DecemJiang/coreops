// 文件名: hub_test.go
// 描述: 中心 Hub 的隧道协议测试：请求响应关联、断线通知与会话订阅
// 作者: 江超欢
// 创建日期: 2026-12-11
package tunnel

import (
	"context"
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

// TestRegisterAndHeartbeatPersistNodeState 校验注册置在线并记录版本、心跳刷新 last_seen_at、断线置离线
func TestRegisterAndHeartbeatPersistNodeState(t *testing.T) {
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

	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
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

	hub := NewHub()
	hub.Status = nodes.NewRegistry(pool, ca)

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
