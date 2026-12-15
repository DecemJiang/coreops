// 文件名: gateway_test.go
// 描述: 终端网关测试：升级前鉴权、节点离线、双向数据转发、节点断线关闭与数据库会话落库
// 作者: 江超欢
// 创建日期: 2026-12-11
package terminal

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
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/danger"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// fakeHostStore 内存版主机/账户/授权查询，用于不依赖数据库的网关测试
type fakeHostStore struct {
	host    inventory.Host
	account inventory.HostAccount
	grants  []rbac.Grant

	mu        sync.Mutex
	setKeys   []string
	setKeyErr error
}

// PinHostKey 记录 TOFU 写回的指纹；setKeyErr 非空时模拟写库失败
func (f *fakeHostStore) PinHostKey(_ context.Context, _ uuid.UUID, fingerprint string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setKeyErr != nil {
		return f.setKeyErr
	}
	f.setKeys = append(f.setKeys, fingerprint)
	f.host.SSHHostKey = fingerprint
	return nil
}

// keyWrites 返回已记录的 TOFU 写回指纹副本
func (f *fakeHostStore) keyWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.setKeys...)
}

// GetHost 按 ID 返回预置主机
func (f *fakeHostStore) GetHost(_ context.Context, id uuid.UUID) (inventory.Host, error) {
	if id != f.host.ID {
		return inventory.Host{}, inventory.ErrNotFound
	}
	return f.host, nil
}

// GetHostAccount 按主机与别名返回预置账户
func (f *fakeHostStore) GetHostAccount(_ context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error) {
	if hostID != f.host.ID || alias != f.account.Alias {
		return inventory.HostAccount{}, inventory.ErrNotFound
	}
	return f.account, nil
}

// ListGrantsForUser 返回预置授权
func (f *fakeHostStore) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return f.grants, nil
}

// fakePeer 内存版节点连接：记录发往节点的帧，向浏览器侧推送订阅帧
type fakePeer struct {
	mu     sync.Mutex
	sent   []tunnel.Envelope
	frames chan tunnel.Envelope
	once   sync.Once

	// openedHostKey 非空时随 terminal_opened 回传 observed_host_key
	openedHostKey string
	// failCtrlCErr 非空时发送单个 Ctrl-C 的 terminal_data 返回错误
	failCtrlCErr error
}

// newFakePeer 构造内存版节点连接
func newFakePeer() *fakePeer {
	return &fakePeer{frames: make(chan tunnel.Envelope, 16)}
}

// Send 记录发往节点的帧；failCtrlCErr 命中单个 Ctrl-C 数据帧时返回错误
func (p *fakePeer) Send(env tunnel.Envelope) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if env.Type == tunnel.TypeTerminalData && p.failCtrlCErr != nil {
		var payload struct {
			Data string `json:"data"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err == nil && payload.Data == "Aw==" {
			return p.failCtrlCErr
		}
	}
	p.sent = append(p.sent, env)
	return nil
}

// setFailCtrlCErr 设置发送 Ctrl-C 时模拟的错误
func (p *fakePeer) setFailCtrlCErr(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failCtrlCErr = err
}

// Request 记录 terminal_open 并立即回 terminal_opened，模拟节点成功建链
func (p *fakePeer) Request(_ context.Context, env tunnel.Envelope, _ time.Duration) (tunnel.Envelope, error) {
	if err := p.Send(env); err != nil {
		return tunnel.Envelope{}, err
	}
	opened := tunnel.Envelope{Type: tunnel.TypeTerminalOpened, ID: env.ID}
	if p.openedHostKey != "" {
		opened.Payload = json.RawMessage(`{"observed_host_key":"` + p.openedHostKey + `"}`)
	}
	return opened, nil
}

// Subscribe 返回订阅通道；取消订阅关闭通道以结束转发协程
func (p *fakePeer) Subscribe(string) (<-chan tunnel.Envelope, func()) {
	return p.frames, func() { p.closeFrames() }
}

// closeFrames 幂等关闭订阅通道
func (p *fakePeer) closeFrames() {
	p.once.Do(func() { close(p.frames) })
}

// records 返回当前已记录帧的快照
func (p *fakePeer) records() []tunnel.Envelope {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]tunnel.Envelope(nil), p.sent...)
}

// countType 统计指定类型的已发送帧数
func (p *fakePeer) countType(typ string) int {
	n := 0
	for _, env := range p.records() {
		if env.Type == typ {
			n++
		}
	}
	return n
}

// lastOfType 返回最近一条指定类型的帧
func (p *fakePeer) lastOfType(typ string) (tunnel.Envelope, bool) {
	var found tunnel.Envelope
	ok := false
	for _, env := range p.records() {
		if env.Type == typ {
			found, ok = env, true
		}
	}
	return found, ok
}

// fakePeers 按节点 ID 返回内存版连接，offline 为真时模拟节点未连接
type fakePeers struct {
	nodeID  uuid.UUID
	peer    *fakePeer
	offline bool
}

// Peer 按节点 ID 取连接
func (f *fakePeers) Peer(id uuid.UUID) (Peer, bool) {
	if f.offline || f.peer == nil || id != f.nodeID {
		return nil, false
	}
	return f.peer, true
}

// finishRecord 会话结束记录
type finishRecord struct {
	ID     uuid.UUID
	Status string
}

// fakeSessions 内存版终端会话存储，记录开始与结束调用
type fakeSessions struct {
	mu       sync.Mutex
	started  []Session
	finished []finishRecord
}

// Start 记录会话开始
func (f *fakeSessions) Start(_ context.Context, s Session) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, s)
	return nil
}

// Finish 记录会话结束
func (f *fakeSessions) Finish(_ context.Context, id uuid.UUID, status string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finished = append(f.finished, finishRecord{ID: id, Status: status})
	return nil
}

// startedCount 返回会话开始次数
func (f *fakeSessions) startedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.started)
}

// finishedSnapshot 返回会话结束记录快照
func (f *fakeSessions) finishedSnapshot() []finishRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]finishRecord(nil), f.finished...)
}

// fakeAuditor 记录审计条目
type fakeAuditor struct {
	mu      sync.Mutex
	entries []audit.Entry
	// failAction 非空时指定动作的审计写入返回错误
	failAction string
	// blockAction 非空时该动作写入先发 entered 信号再等待 release 关闭
	blockAction  string
	blockEntered chan struct{}
	blockRelease chan struct{}
}

// Log 记录审计条目；failAction 命中时返回错误，blockAction 命中时阻塞到测试放行
func (f *fakeAuditor) Log(_ context.Context, e audit.Entry) error {
	f.mu.Lock()
	if f.failAction != "" && e.Action == f.failAction {
		f.mu.Unlock()
		return errors.New("audit down")
	}
	if f.blockAction != "" && e.Action == f.blockAction {
		entered := f.blockEntered
		release := f.blockRelease
		f.mu.Unlock()
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		f.mu.Lock()
	}
	defer f.mu.Unlock()
	f.entries = append(f.entries, e)
	return nil
}

// setBlock 设置指定动作的审计写入在收到 entered 信号后阻塞至 release 关闭
func (f *fakeAuditor) setBlock(action string, entered, release chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blockAction = action
	f.blockEntered = entered
	f.blockRelease = release
}

// entryForAction 返回最近一条指定动作的审计条目
func (f *fakeAuditor) entryForAction(action string) (audit.Entry, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found audit.Entry
	ok := false
	for _, e := range f.entries {
		if e.Action == action {
			found, ok = e, true
		}
	}
	return found, ok
}

// countAction 统计指定动作的审计条数
func (f *fakeAuditor) countAction(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

// testEnv 一套网关测试依赖
type testEnv struct {
	gateway  *Gateway
	hosts    *fakeHostStore
	peer     *fakePeer
	peers    *fakePeers
	sessions *fakeSessions
	auditor  *fakeAuditor
	user     auth.User
	hostID   uuid.UUID
}

// newTestEnv 构造网关测试环境；withGrant 决定当前用户是否持有 host:terminal 授权
func newTestEnv(t *testing.T, withGrant bool) *testEnv {
	t.Helper()
	nodeID := uuid.New()
	hostID := uuid.New()
	user := auth.User{ID: uuid.New(), Username: "alice"}

	hosts := &fakeHostStore{
		host: inventory.Host{
			ID:       hostID,
			NodeID:   nodeID,
			Name:     "app-1",
			Address:  "10.0.0.8",
			Port:     2222,
			Tags:     map[string]string{"env": "prod"},
			DomainID: nil,
		},
		account: inventory.HostAccount{
			HostID:               hostID,
			Alias:                "ops",
			Username:             "root",
			AuthType:             "password",
			CredentialCiphertext: []byte("cipher-bytes"),
		},
	}
	if withGrant {
		hosts.grants = []rbac.Grant{{
			ID:        uuid.New(),
			SubjectID: user.ID,
			Actions:   []rbac.Action{rbac.ActionHostTerminal},
			ScopeType: "host",
			ScopeIDs:  []uuid.UUID{hostID},
			Effect:    "allow",
		}}
	}

	peer := newFakePeer()
	peers := &fakePeers{nodeID: nodeID, peer: peer}
	sessions := &fakeSessions{}
	auditor := &fakeAuditor{}

	gw := NewGateway(hosts, sessions, peers, auditor, func(context.Context) (auth.User, bool) {
		return user, true
	})
	return &testEnv{
		gateway:  gw,
		hosts:    hosts,
		peer:     peer,
		peers:    peers,
		sessions: sessions,
		auditor:  auditor,
		user:     user,
		hostID:   hostID,
	}
}

// mux 返回带路径参数路由的 mux
func (e *testEnv) mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /api/hosts/{id}/terminal", http.HandlerFunc(e.gateway.ServeHTTP))
	return mux
}

// doGet 通过 mux 发起一次普通 HTTP 请求
func (e *testEnv) doGet(path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.mux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// dial 建立到测试网关的 WebSocket 连接
func (e *testEnv) dial(t *testing.T, query string) *websocket.Conn {
	t.Helper()
	srv := httptest.NewServer(e.mux())
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/hosts/" + e.hostID.String() + "/terminal?account=ops" + query
	conn, _, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("连接终端 WebSocket: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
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

// TestTerminalRejectsWithoutGrantBeforeUpgrade 校验无授权时在升级前返回 403 且节点收不到 terminal_open
func TestTerminalRejectsWithoutGrantBeforeUpgrade(t *testing.T) {
	env := newTestEnv(t, false)

	rec := env.doGet("/api/hosts/" + env.hostID.String() + "/terminal?account=ops")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	if n := env.peer.countType(tunnel.TypeTerminalOpen); n != 0 {
		t.Fatalf("节点收到 %d 条 terminal_open, 期望 0", n)
	}
	if n := env.sessions.startedCount(); n != 0 {
		t.Fatalf("创建了 %d 条终端会话, 期望 0", n)
	}
}

// TestTerminalRejectsArchivedHost 校验已归档主机在升级前返回 409「主机已归档」且节点收不到 terminal_open
func TestTerminalRejectsArchivedHost(t *testing.T) {
	env := newTestEnv(t, true)
	now := time.Now()
	env.hosts.host.ArchivedAt = &now

	rec := env.doGet("/api/hosts/" + env.hostID.String() + "/terminal?account=ops")
	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "主机已归档" {
		t.Fatalf("响应体 = %q, 期望 主机已归档", got)
	}
	if n := env.peer.countType(tunnel.TypeTerminalOpen); n != 0 {
		t.Fatalf("节点收到 %d 条 terminal_open, 期望 0", n)
	}
	if n := env.sessions.startedCount(); n != 0 {
		t.Fatalf("创建了 %d 条终端会话, 期望 0", n)
	}
}

// TestTerminalRequiresAccountParam 校验缺少 account 查询参数返回 400
func TestTerminalRequiresAccountParam(t *testing.T) {
	env := newTestEnv(t, true)

	rec := env.doGet("/api/hosts/" + env.hostID.String() + "/terminal")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if n := env.peer.countType(tunnel.TypeTerminalOpen); n != 0 {
		t.Fatalf("节点收到 %d 条 terminal_open, 期望 0", n)
	}
}

// TestTerminalOfflineNodeReturns409 校验节点不在线时升级前返回 409 与 node_offline 错误码
func TestTerminalOfflineNodeReturns409(t *testing.T) {
	env := newTestEnv(t, true)
	env.peers.offline = true

	rec := env.doGet("/api/hosts/" + env.hostID.String() + "/terminal?account=ops")
	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"error":"node_offline"}` {
		t.Fatalf("响应体 = %s, 期望 {\"error\":\"node_offline\"}", got)
	}
	if n := env.sessions.startedCount(); n != 0 {
		t.Fatalf("创建了 %d 条终端会话, 期望 0", n)
	}
}

// TestTerminalOpenSendsPinnedHostKey 校验主机已固定指纹时 terminal_open 下发 host_key_fp 且不回写
func TestTerminalOpenSendsPinnedHostKey(t *testing.T) {
	env := newTestEnv(t, true)
	env.hosts.host.SSHHostKey = "SHA256:pinned"
	env.peer.openedHostKey = "SHA256:pinned"
	_ = env.dial(t, "")

	open, ok := env.peer.lastOfType(tunnel.TypeTerminalOpen)
	if !ok {
		t.Fatal("节点未收到 terminal_open")
	}
	var payload struct {
		HostKeyFP string `json:"host_key_fp"`
	}
	if err := json.Unmarshal(open.Payload, &payload); err != nil {
		t.Fatalf("解析 terminal_open 载荷: %v", err)
	}
	if payload.HostKeyFP != "SHA256:pinned" {
		t.Fatalf("host_key_fp = %q, 期望 SHA256:pinned", payload.HostKeyFP)
	}
	if writes := env.hosts.keyWrites(); len(writes) != 0 {
		t.Fatalf("已固定指纹不应回写，实际写入 %v", writes)
	}
	if n := env.auditor.countAction("host.host_key"); n != 0 {
		t.Fatalf("已固定指纹不应写 host.host_key 审计，实际 %d 条", n)
	}
}

// TestTerminalOpenWritesObservedHostKey 校验主机指纹为空时按 TOFU 回写观察值；写库失败不影响会话
func TestTerminalOpenWritesObservedHostKey(t *testing.T) {
	env := newTestEnv(t, true)
	env.peer.openedHostKey = "SHA256:observed"
	_ = env.dial(t, "")

	if writes := env.hosts.keyWrites(); len(writes) != 1 || writes[0] != "SHA256:observed" {
		t.Fatalf("TOFU 回写 = %v, 期望 [SHA256:observed]", writes)
	}
	entry, ok := env.auditor.entryForAction("host.host_key")
	if !ok {
		t.Fatal("TOFU 回写未写 host.host_key 审计")
	}
	if entry.ActorID != nil || entry.TargetType != "host" || entry.TargetID != env.hostID.String() {
		t.Fatalf("TOFU 审计条目 = %+v", entry)
	}
	detail, ok := entry.Detail.(map[string]any)
	if !ok || detail["fingerprint"] != "SHA256:observed" || detail["source"] != "tofu" {
		t.Fatalf("TOFU 审计 detail = %+v", entry.Detail)
	}

	// 审计失败则跳过回写（fail-closed），但不影响终端会话建立
	auditFailEnv := newTestEnv(t, true)
	auditFailEnv.auditor.failAction = "host.host_key"
	auditFailEnv.peer.openedHostKey = "SHA256:observed"
	_ = auditFailEnv.dial(t, "")
	if writes := auditFailEnv.hosts.keyWrites(); len(writes) != 0 {
		t.Fatalf("审计失败不应回写，实际写入 %v", writes)
	}
	if n := auditFailEnv.sessions.startedCount(); n != 1 {
		t.Fatalf("审计失败不应影响会话，创建了 %d 条", n)
	}

	// 写库失败只记录日志，不影响终端会话建立
	failEnv := newTestEnv(t, true)
	failEnv.hosts.setKeyErr = errors.New("db down")
	failEnv.peer.openedHostKey = "SHA256:observed"
	_ = failEnv.dial(t, "")
}

// TestTerminalForwardsDataBothWays 校验 terminal_open 载荷与双向 terminal_data 转发
func TestTerminalForwardsDataBothWays(t *testing.T) {
	env := newTestEnv(t, true)
	conn := env.dial(t, "&cols=120&rows=30")

	open, ok := env.peer.lastOfType(tunnel.TypeTerminalOpen)
	if !ok {
		t.Fatal("节点未收到 terminal_open")
	}
	var payload struct {
		SessionID     string `json:"session_id"`
		Address       string `json:"address"`
		Port          int    `json:"port"`
		Username      string `json:"username"`
		CiphertextB64 string `json:"ciphertext_b64"`
		Cols          int    `json:"cols"`
		Rows          int    `json:"rows"`
	}
	if err := json.Unmarshal(open.Payload, &payload); err != nil {
		t.Fatalf("解析 terminal_open 载荷: %v", err)
	}
	if payload.SessionID == "" || open.SessionID != payload.SessionID {
		t.Fatalf("session_id 缺失或与信封不一致: payload=%q envelope=%q", payload.SessionID, open.SessionID)
	}
	// 注：fakePeer.Request 不做 ID 关联，证明不了请求/响应关联；这里只能断言出站帧带非空 session_id
	// 与完整载荷，真实 ID 关联由 tunnel.Hub.Request 的既有测试覆盖
	if open.SessionID == "" {
		t.Fatal("terminal_open 信封缺少 session_id")
	}
	if payload.Address != "10.0.0.8" || payload.Port != 2222 || payload.Username != "root" {
		t.Fatalf("terminal_open 载荷 = %+v", payload)
	}
	if payload.CiphertextB64 != "Y2lwaGVyLWJ5dGVz" {
		t.Fatalf("ciphertext_b64 = %q, 期望密文的 base64", payload.CiphertextB64)
	}
	if payload.Cols != 120 || payload.Rows != 30 {
		t.Fatalf("cols/rows = %d/%d, 期望 120/30", payload.Cols, payload.Rows)
	}
	if env.sessions.startedCount() != 1 {
		t.Fatalf("创建了 %d 条终端会话, 期望 1", env.sessions.startedCount())
	}

	// 节点 → 浏览器：终端数据帧原样转发
	env.peer.frames <- tunnel.Envelope{
		Type:      tunnel.TypeTerminalData,
		SessionID: payload.SessionID,
		Payload:   json.RawMessage(`{"data":"aGVsbG8="}`),
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var down struct {
		Type    string `json:"type"`
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := conn.ReadJSON(&down); err != nil {
		t.Fatalf("读取浏览器帧: %v", err)
	}
	if down.Type != tunnel.TypeTerminalData || down.Payload.Data != "aGVsbG8=" {
		t.Fatalf("浏览器收到 %+v, 期望 terminal_data/aGVsbG8=", down)
	}

	// 浏览器 → 节点：终端数据帧带 session_id 发往节点
	if err := conn.WriteJSON(map[string]any{
		"type":    tunnel.TypeTerminalData,
		"payload": map[string]string{"data": "d29ybGQ="},
	}); err != nil {
		t.Fatalf("浏览器写终端数据: %v", err)
	}
	waitFor(t, "节点收到 terminal_data", func() bool {
		return env.peer.countType(tunnel.TypeTerminalData) == 1
	})
	up, _ := env.peer.lastOfType(tunnel.TypeTerminalData)
	if up.SessionID != payload.SessionID {
		t.Fatalf("上行帧 session_id = %q, 期望 %q", up.SessionID, payload.SessionID)
	}
	var upPayload struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(up.Payload, &upPayload); err != nil || upPayload.Data != "d29ybGQ=" {
		t.Fatalf("上行载荷 = %s (err=%v)", up.Payload, err)
	}

	// 浏览器断开：向节点发 terminal_close，会话结束为 closed
	conn.Close()
	waitFor(t, "会话结束落库", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
	if got := env.sessions.finishedSnapshot()[0].Status; got != "closed" {
		t.Fatalf("会话状态 = %q, 期望 closed", got)
	}
	if n := env.peer.countType(tunnel.TypeTerminalClose); n != 1 {
		t.Fatalf("节点收到 %d 条 terminal_close, 期望 1", n)
	}
}

// TestTerminalForwardsResize 校验浏览器 resize 帧带会话 ID 与 cols/rows 转发到节点
func TestTerminalForwardsResize(t *testing.T) {
	env := newTestEnv(t, true)
	conn := env.dial(t, "&cols=120&rows=30")

	open, ok := env.peer.lastOfType(tunnel.TypeTerminalOpen)
	if !ok {
		t.Fatal("节点未收到 terminal_open")
	}
	var openPayload struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(open.Payload, &openPayload); err != nil {
		t.Fatalf("解析 terminal_open 载荷: %v", err)
	}

	if err := conn.WriteJSON(map[string]any{
		"type":    tunnel.TypeTerminalResize,
		"payload": map[string]int{"cols": 100, "rows": 40},
	}); err != nil {
		t.Fatalf("浏览器写 resize: %v", err)
	}
	waitFor(t, "节点收到 terminal_resize", func() bool {
		return env.peer.countType(tunnel.TypeTerminalResize) == 1
	})
	resize, _ := env.peer.lastOfType(tunnel.TypeTerminalResize)
	if resize.SessionID != openPayload.SessionID {
		t.Fatalf("resize session_id = %q, 期望 %q", resize.SessionID, openPayload.SessionID)
	}
	var size struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if err := json.Unmarshal(resize.Payload, &size); err != nil {
		t.Fatalf("解析 resize 载荷: %v", err)
	}
	if size.Cols != 100 || size.Rows != 40 {
		t.Fatalf("resize 载荷 = %+v, 期望 100x40", size)
	}

	conn.Close()
	waitFor(t, "会话结束落库", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
}

// TestTerminalClosesBrowserWhenNodeDisconnects 校验节点断线时向浏览器发 error 帧并以 1011 关闭
func TestTerminalClosesBrowserWhenNodeDisconnects(t *testing.T) {
	env := newTestEnv(t, true)
	conn := env.dial(t, "")

	// 模拟 Hub 断线通知：先投递 error 帧再关闭订阅通道
	env.peer.frames <- tunnel.Envelope{
		Type:    tunnel.TypeError,
		Payload: json.RawMessage(`{"code":"node_offline"}`),
	}
	env.peer.closeFrames()

	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var errFrame struct {
		Type string `json:"type"`
		Code string `json:"code"`
	}
	if err := conn.ReadJSON(&errFrame); err != nil {
		t.Fatalf("读取错误帧: %v", err)
	}
	if errFrame.Type != tunnel.TypeError || errFrame.Code != "node_offline" {
		t.Fatalf("错误帧 = %+v, 期望 error/node_offline", errFrame)
	}

	_, _, err := conn.ReadMessage()
	var closeErr *websocket.CloseError
	if !errors.As(err, &closeErr) {
		t.Fatalf("读取关闭帧错误 = %v, 期望关闭帧", err)
	}
	if closeErr.Code != websocket.CloseInternalServerErr {
		t.Fatalf("关闭码 = %d, 期望 1011", closeErr.Code)
	}

	waitFor(t, "会话结束落库", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
	if got := env.sessions.finishedSnapshot()[0].Status; got != "error" {
		t.Fatalf("会话状态 = %q, 期望 error", got)
	}
	// 稍等确认不会重复结束
	time.Sleep(100 * time.Millisecond)
	if n := len(env.sessions.finishedSnapshot()); n != 1 {
		t.Fatalf("会话结束写了 %d 次, 期望 1", n)
	}
}

// fakeRuleProvider 内存版危险规则提供者，可按测试需要切换规则或注入错误
type fakeRuleProvider struct {
	mu    sync.Mutex
	rules []danger.CompiledRule
	err   error
	calls int
	// blockEntered/blockRelease 非空时 EnabledCompiled 发进入信号并阻塞到 release 关闭
	blockEntered chan struct{}
	blockRelease chan struct{}
}

// EnabledCompiled 返回当前预置规则与错误；配置了 block 时先阻塞等待放行
func (f *fakeRuleProvider) EnabledCompiled(context.Context) ([]danger.CompiledRule, error) {
	f.mu.Lock()
	f.calls++
	entered := f.blockEntered
	release := f.blockRelease
	if release == nil {
		defer f.mu.Unlock()
		if f.err != nil {
			return nil, f.err
		}
		return append([]danger.CompiledRule(nil), f.rules...), nil
	}
	f.mu.Unlock()
	select {
	case entered <- struct{}{}:
	default:
	}
	<-release
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return append([]danger.CompiledRule(nil), f.rules...), nil
}

// set 替换规则与错误
func (f *fakeRuleProvider) set(rules []danger.CompiledRule, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = rules
	f.err = err
}

// setBlock 设置 EnabledCompiled 阻塞到 release 关闭，并先向 entered 发信号
func (f *fakeRuleProvider) setBlock(entered, release chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blockEntered = entered
	f.blockRelease = release
}

// compiledBlockRule 构造一条 block 测试规则
func compiledBlockRule(t *testing.T, name, pattern, desc string) danger.CompiledRule {
	t.Helper()
	compiled, err := danger.CompileRules([]danger.Rule{{
		ID:          uuid.New(),
		Name:        name,
		Pattern:     pattern,
		Action:      danger.ActionBlock,
		Enabled:     true,
		Description: desc,
	}})
	if err != nil {
		t.Fatalf("编译测试规则: %v", err)
	}
	return compiled[0]
}

// sendTerminalData 向网关发送一条 base64 终端数据帧
func sendTerminalData(t *testing.T, conn *websocket.Conn, raw string) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"type":    tunnel.TypeTerminalData,
		"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(raw))},
	}); err != nil {
		t.Fatalf("浏览器写终端数据: %v", err)
	}
}

// readBrowserFrame 带超时读取一帧浏览器消息
func readBrowserFrame(t *testing.T, conn *websocket.Conn) browserMessage {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var msg browserMessage
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("读取浏览器帧: %v", err)
	}
	return msg
}

// peerDataBytes 解码并拼接节点收到的全部 terminal_data 数据
func peerDataBytes(t *testing.T, peer *fakePeer) string {
	t.Helper()
	var buf []byte
	for _, env := range peer.records() {
		if env.Type != tunnel.TypeTerminalData {
			continue
		}
		var payload struct {
			Data string `json:"data"`
		}
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("解析节点数据载荷: %v", err)
		}
		raw, err := base64.StdEncoding.DecodeString(payload.Data)
		if err != nil {
			t.Fatalf("解码节点数据: %v", err)
		}
		buf = append(buf, raw...)
	}
	return string(buf)
}

// TestGatewayNoRulesForwardsUnchanged 校验启用规则为空时含换行输入原样转发
func TestGatewayNoRulesForwardsUnchanged(t *testing.T) {
	env := newTestEnv(t, true)
	env.gateway.SetDangerRules(&fakeRuleProvider{})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "ls\n")
	waitFor(t, "节点收到转发数据", func() bool {
		return peerDataBytes(t, env.peer) == "ls\n"
	})
}

// TestGatewayBlockRuleSendsCtrlCAndAudit 校验命中 block 规则时不转发回车、发送 Ctrl-C、推送阻断帧并写审计
func TestGatewayBlockRuleSendsCtrlCAndAudit(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledBlockRule(t, "禁止删除根目录", `rm\s+-rf\s+/`, "根目录删除")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "rm -rf /\n")
	waitFor(t, "节点收到阻断命令与 Ctrl-C", func() bool {
		return peerDataBytes(t, env.peer) == "rm -rf /\x03"
	})
	if strings.Contains(peerDataBytes(t, env.peer), "\n") {
		t.Fatalf("阻断时不应转发回车，实际 %q", peerDataBytes(t, env.peer))
	}

	frame := readBrowserFrame(t, conn)
	if frame.Type != FrameTerminalDanger {
		t.Fatalf("浏览器帧类型 = %q, 期望 %q", frame.Type, FrameTerminalDanger)
	}
	var payload struct {
		Action      string `json:"action"`
		RuleID      string `json:"rule_id"`
		RuleName    string `json:"rule_name"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(frame.Payload, &payload); err != nil {
		t.Fatalf("解析阻断帧: %v", err)
	}
	if payload.Action != "block" || payload.RuleID != rule.Rule.ID.String() ||
		payload.RuleName != rule.Rule.Name || payload.Description != rule.Rule.Description {
		t.Fatalf("阻断帧载荷 = %+v", payload)
	}

	var entry audit.Entry
	waitFor(t, "写入 terminal.command_blocked 审计", func() bool {
		var ok bool
		entry, ok = env.auditor.entryForAction("terminal.command_blocked")
		return ok
	})
	if entry.TargetType != "terminal_session" || entry.TargetID == "" {
		t.Fatalf("阻断审计目标 = %+v", entry)
	}
	detail, ok := entry.Detail.(map[string]any)
	if !ok {
		t.Fatalf("阻断审计 detail 类型异常: %T", entry.Detail)
	}
	if strings.Contains(fmt.Sprint(detail), "rm -rf /") {
		t.Fatalf("阻断审计 detail 不应含命令文本: %+v", detail)
	}
	if detail["host_id"] != env.hostID.String() || detail["account_alias"] != "ops" ||
		detail["rule_id"] != rule.Rule.ID.String() || detail["rule_name"] != rule.Rule.Name ||
		detail["action"] != "block" || detail["session_id"] == "" {
		t.Fatalf("阻断审计 detail = %+v", detail)
	}
}

// TestGatewayRuleErrorFailsClosedWithNotice 校验规则查询失败时丢弃该 chunk、发送 Ctrl-C 与提示且会话继续可用
func TestGatewayRuleErrorFailsClosedWithNotice(t *testing.T) {
	env := newTestEnv(t, true)
	provider := &fakeRuleProvider{err: errors.New("db down")}
	env.gateway.SetDangerRules(provider)
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "ls\r")
	waitFor(t, "节点收到 Ctrl-C", func() bool {
		return peerDataBytes(t, env.peer) == "\x03"
	})
	if strings.Contains(peerDataBytes(t, env.peer), "\r") {
		t.Fatalf("规则失败时不应转发原输入，实际 %q", peerDataBytes(t, env.peer))
	}
	frame := readBrowserFrame(t, conn)
	if frame.Type != FrameTerminalNotice {
		t.Fatalf("浏览器帧类型 = %q, 期望 %q", frame.Type, FrameTerminalNotice)
	}
	var notice struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(frame.Payload, &notice); err != nil {
		t.Fatalf("解析提示帧: %v", err)
	}
	if notice.Code != "danger_rule_unavailable" || notice.Message != "危险命令规则暂不可用，输入未执行" {
		t.Fatalf("提示帧载荷 = %+v", notice)
	}

	// 恢复规则后会话可继续发送命令，且无 error 帧
	provider.set(nil, nil)
	sendTerminalData(t, conn, "pwd\n")
	waitFor(t, "节点收到后续数据", func() bool {
		return peerDataBytes(t, env.peer) == "\x03pwd\n"
	})
	if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var extra browserMessage
	if err := conn.ReadJSON(&extra); err == nil {
		t.Fatalf("规则恢复后不应收到额外帧，实际 %+v", extra)
	}
}

// TestGatewayRulesReloadedPerInput 校验每次含换行输入都重新查询规则，规则停用后立即生效
func TestGatewayRulesReloadedPerInput(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledBlockRule(t, "阻断根删除", `rm\s+-rf\s+/`, "")
	provider := &fakeRuleProvider{rules: []danger.CompiledRule{rule}}
	env.gateway.SetDangerRules(provider)
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "rm -rf /\n")
	waitFor(t, "首次命中被阻断", func() bool {
		return peerDataBytes(t, env.peer) == "rm -rf /\x03"
	})

	provider.set(nil, nil)
	sendTerminalData(t, conn, "rm -rf /\n")
	waitFor(t, "规则清空后原样转发", func() bool {
		return peerDataBytes(t, env.peer) == "rm -rf /\x03rm -rf /\n"
	})
	if n := env.auditor.countAction("terminal.command_blocked"); n != 1 {
		t.Fatalf("阻断审计条数 = %d, 期望 1", n)
	}
}

// TestGatewayBlockAuditFailureStillBlocks 校验阻断审计失败时仍阻断且发送 Ctrl-C
func TestGatewayBlockAuditFailureStillBlocks(t *testing.T) {
	env := newTestEnv(t, true)
	env.auditor.failAction = "terminal.command_blocked"
	rule := compiledBlockRule(t, "阻断根删除", `rm\s+-rf\s+/`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "rm -rf /\n")
	waitFor(t, "仍发送 Ctrl-C", func() bool {
		return peerDataBytes(t, env.peer) == "rm -rf /\x03"
	})
	frame := readBrowserFrame(t, conn)
	if frame.Type != FrameTerminalDanger {
		t.Fatalf("浏览器帧类型 = %q, 期望 %q", frame.Type, FrameTerminalDanger)
	}
}

// compiledConfirmRule 构造一条 confirm 测试规则
func compiledConfirmRule(t *testing.T, name, pattern, desc string) danger.CompiledRule {
	t.Helper()
	compiled, err := danger.CompileRules([]danger.Rule{{
		ID:          uuid.New(),
		Name:        name,
		Pattern:     pattern,
		Action:      danger.ActionConfirm,
		Enabled:     true,
		Description: desc,
	}})
	if err != nil {
		t.Fatalf("编译测试规则: %v", err)
	}
	return compiled[0]
}

// sendTerminalConfirm 向网关发送一条终端确认帧
func sendTerminalConfirm(t *testing.T, conn *websocket.Conn, requestID string, approve bool) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"type": FrameTerminalConfirm,
		"payload": map[string]any{
			"request_id": requestID,
			"approve":    approve,
		},
	}); err != nil {
		t.Fatalf("浏览器写终端确认帧: %v", err)
	}
}

// sendTerminalResize 向网关发送一条终端窗口调整帧
func sendTerminalResize(t *testing.T, conn *websocket.Conn, cols, rows int) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"type":    tunnel.TypeTerminalResize,
		"payload": map[string]int{"cols": cols, "rows": rows},
	}); err != nil {
		t.Fatalf("浏览器写 resize: %v", err)
	}
}

// dangerFramePayload terminal_danger 事件载荷
type dangerFramePayload struct {
	RequestID   string `json:"request_id"`
	Action      string `json:"action"`
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	Description string `json:"description"`
}

// readDangerConfirm 读取一条 terminal_danger 帧并断言为 confirm 动作，返回解析后的载荷
func readDangerConfirm(t *testing.T, conn *websocket.Conn) dangerFramePayload {
	t.Helper()
	frame := readBrowserFrame(t, conn)
	if frame.Type != FrameTerminalDanger {
		t.Fatalf("浏览器帧类型 = %q, 期望 %q", frame.Type, FrameTerminalDanger)
	}
	var payload dangerFramePayload
	if err := json.Unmarshal(frame.Payload, &payload); err != nil {
		t.Fatalf("解析危险命令帧: %v", err)
	}
	if payload.Action != "confirm" || payload.RequestID == "" {
		t.Fatalf("危险命令确认帧载荷 = %+v", payload)
	}
	return payload
}

// TestGatewayConfirmApproveAuditsThenForwardsNewline 校验批准后先写确认审计，再转发被扣回车与后续输入
func TestGatewayConfirmApproveAuditsThenForwardsNewline(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "需要二次确认")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\nls\n")
	waitFor(t, "命中确认规则仅转发命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	if strings.Contains(peerDataBytes(t, env.peer), "\n") {
		t.Fatalf("待确认时不应转发回车，实际 %q", peerDataBytes(t, env.peer))
	}
	frame := readDangerConfirm(t, conn)
	if frame.RuleID != rule.Rule.ID.String() || frame.RuleName != rule.Rule.Name || frame.Description != rule.Rule.Description {
		t.Fatalf("确认帧载荷 = %+v", frame)
	}

	sendTerminalConfirm(t, conn, frame.RequestID, true)
	waitFor(t, "批准后转发回车与后续输入", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\nls\n"
	})

	entry, ok := env.auditor.entryForAction("terminal.command_confirmed")
	if !ok {
		t.Fatal("批准后未写 terminal.command_confirmed 审计")
	}
	if entry.TargetType != "terminal_session" || entry.TargetID == "" {
		t.Fatalf("确认审计目标 = %+v", entry)
	}
	detail, ok := entry.Detail.(map[string]any)
	if !ok {
		t.Fatalf("确认审计 detail 类型异常: %T", entry.Detail)
	}
	if strings.Contains(fmt.Sprint(detail), "reboot") {
		t.Fatalf("确认审计 detail 不应含命令文本: %+v", detail)
	}
	if detail["host_id"] != env.hostID.String() || detail["account_alias"] != "ops" ||
		detail["rule_id"] != rule.Rule.ID.String() || detail["rule_name"] != rule.Rule.Name ||
		detail["action"] != "confirm" || detail["session_id"] == "" {
		t.Fatalf("确认审计 detail = %+v", detail)
	}
}

// TestGatewayConfirmRejectAndTimeout 校验取消与超时均发送 Ctrl-C、丢失输入并写对应原因的拒绝审计
func TestGatewayConfirmRejectAndTimeout(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		env := newTestEnv(t, true)
		rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
		env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
		conn := env.dial(t, "")

		sendTerminalData(t, conn, "reboot\n")
		waitFor(t, "节点收到命令文本", func() bool {
			return peerDataBytes(t, env.peer) == "reboot"
		})
		frame := readDangerConfirm(t, conn)

		sendTerminalConfirm(t, conn, frame.RequestID, false)
		waitFor(t, "取消后节点收到 Ctrl-C", func() bool {
			return peerDataBytes(t, env.peer) == "reboot\x03"
		})
		if strings.Contains(peerDataBytes(t, env.peer), "\n") {
			t.Fatalf("取消时不应转发回车，实际 %q", peerDataBytes(t, env.peer))
		}
		var entry audit.Entry
		waitFor(t, "写入 terminal.command_rejected 审计", func() bool {
			var ok bool
			entry, ok = env.auditor.entryForAction("terminal.command_rejected")
			return ok
		})
		detail, ok := entry.Detail.(map[string]any)
		if !ok {
			t.Fatalf("拒绝审计 detail 类型异常: %T", entry.Detail)
		}
		if detail["reason"] != "canceled" || detail["action"] != "confirm" ||
			detail["rule_id"] != rule.Rule.ID.String() || detail["rule_name"] != rule.Rule.Name ||
			detail["host_id"] != env.hostID.String() || detail["account_alias"] != "ops" ||
			detail["session_id"] == "" {
			t.Fatalf("拒绝审计 detail = %+v", detail)
		}
		if strings.Contains(fmt.Sprint(detail), "reboot") {
			t.Fatalf("拒绝审计 detail 不应含命令文本: %+v", detail)
		}

		sendTerminalData(t, conn, "ls\n")
		waitFor(t, "取消后后续输入正常转发", func() bool {
			return peerDataBytes(t, env.peer) == "reboot\x03ls\n"
		})
	})

	t.Run("timeout", func(t *testing.T) {
		env := newTestEnv(t, true)
		env.gateway.confirmTimeout = 50 * time.Millisecond
		rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
		env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
		conn := env.dial(t, "")

		sendTerminalData(t, conn, "reboot\n")
		waitFor(t, "节点收到命令文本", func() bool {
			return peerDataBytes(t, env.peer) == "reboot"
		})
		frame := readDangerConfirm(t, conn)

		expired := readBrowserFrame(t, conn)
		if expired.Type != FrameTerminalDangerExpired {
			t.Fatalf("浏览器帧类型 = %q, 期望 %q", expired.Type, FrameTerminalDangerExpired)
		}
		var expiredPayload struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(expired.Payload, &expiredPayload); err != nil {
			t.Fatalf("解析超时帧: %v", err)
		}
		if expiredPayload.RequestID != frame.RequestID {
			t.Fatalf("超时帧 request_id = %q, 期望 %q", expiredPayload.RequestID, frame.RequestID)
		}

		waitFor(t, "超时后节点收到 Ctrl-C", func() bool {
			return peerDataBytes(t, env.peer) == "reboot\x03"
		})
		if strings.Contains(peerDataBytes(t, env.peer), "\n") {
			t.Fatalf("超时时不应转发回车，实际 %q", peerDataBytes(t, env.peer))
		}
		var entry audit.Entry
		waitFor(t, "写入超时拒绝审计", func() bool {
			var ok bool
			entry, ok = env.auditor.entryForAction("terminal.command_rejected")
			return ok
		})
		detail, ok := entry.Detail.(map[string]any)
		if !ok || detail["reason"] != "timeout" || detail["rule_id"] != rule.Rule.ID.String() {
			t.Fatalf("超时拒绝审计 detail = %+v", entry.Detail)
		}

		sendTerminalData(t, conn, "ls\n")
		waitFor(t, "超时后后续输入正常转发", func() bool {
			return peerDataBytes(t, env.peer) == "reboot\x03ls\n"
		})
	})
}

// TestGatewayConfirmAuditFailureDenies 校验确认审计写失败时按拒绝处理，绝不放行回车
func TestGatewayConfirmAuditFailureDenies(t *testing.T) {
	env := newTestEnv(t, true)
	env.auditor.failAction = "terminal.command_confirmed"
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\n")
	waitFor(t, "节点收到命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	frame := readDangerConfirm(t, conn)

	sendTerminalConfirm(t, conn, frame.RequestID, true)
	waitFor(t, "审计失败转为拒绝并发送 Ctrl-C", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\x03"
	})
	if strings.Contains(peerDataBytes(t, env.peer), "\n") {
		t.Fatalf("审计失败时不应转发回车，实际 %q", peerDataBytes(t, env.peer))
	}

	expired := readBrowserFrame(t, conn)
	if expired.Type != FrameTerminalDangerExpired {
		t.Fatalf("浏览器帧类型 = %q, 期望 %q", expired.Type, FrameTerminalDangerExpired)
	}
	var expiredPayload struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(expired.Payload, &expiredPayload); err != nil {
		t.Fatalf("解析超时帧: %v", err)
	}
	if expiredPayload.RequestID != frame.RequestID {
		t.Fatalf("超时帧 request_id = %q, 期望 %q", expiredPayload.RequestID, frame.RequestID)
	}
	if n := env.auditor.countAction("terminal.command_confirmed"); n != 0 {
		t.Fatalf("确认审计失败却记录了 %d 条成功审计", n)
	}
	var entry audit.Entry
	waitFor(t, "写入 audit_failed 拒绝审计", func() bool {
		var ok bool
		entry, ok = env.auditor.entryForAction("terminal.command_rejected")
		return ok
	})
	detail, ok := entry.Detail.(map[string]any)
	if !ok || detail["reason"] != "audit_failed" {
		t.Fatalf("审计失败拒绝 detail = %+v", entry.Detail)
	}

	sendTerminalData(t, conn, "ls\n")
	waitFor(t, "审计失败后后续输入正常转发", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\x03ls\n"
	})
}

// TestGatewayConfirmPendingDropsInputKeepsResize 校验待确认期间普通输入被丢弃、resize 仍转发
func TestGatewayConfirmPendingDropsInputKeepsResize(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\n")
	waitFor(t, "节点收到命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	frame := readDangerConfirm(t, conn)

	sendTerminalData(t, conn, "ls\n")
	sendTerminalResize(t, conn, 100, 40)
	waitFor(t, "待确认期间 resize 仍转发", func() bool {
		return env.peer.countType(tunnel.TypeTerminalResize) == 1
	})
	if got := peerDataBytes(t, env.peer); got != "reboot" {
		t.Fatalf("待确认期间普通输入应被丢弃，实际节点收到 %q", got)
	}

	sendTerminalConfirm(t, conn, frame.RequestID, true)
	waitFor(t, "批准后转发回车", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\n"
	})
	sendTerminalData(t, conn, "ls\n")
	waitFor(t, "确认后新输入正常转发", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\nls\n"
	})
}

// TestGatewayConfirmIgnoresStaleAndDuplicateFrames 校验无待确认、错误 request_id 与重复确认帧均被忽略
func TestGatewayConfirmIgnoresStaleAndDuplicateFrames(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	// 无待确认时发送确认帧：不发送 Ctrl-C、不写审计、不影响后续输入
	sendTerminalConfirm(t, conn, uuid.NewString(), false)
	sendTerminalData(t, conn, "ls\n")
	waitFor(t, "无待确认时输入正常转发且不带 Ctrl-C", func() bool {
		return peerDataBytes(t, env.peer) == "ls\n"
	})
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("无待确认时不应写拒绝审计，实际 %d 条", n)
	}

	// 有待确认时发送错误 request_id：被忽略且 pending 仍可被真正 request_id 批准
	sendTerminalData(t, conn, "reboot\n")
	waitFor(t, "节点收到命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "ls\nreboot"
	})
	frame := readDangerConfirm(t, conn)
	sendTerminalConfirm(t, conn, uuid.NewString(), false)
	sendTerminalConfirm(t, conn, frame.RequestID, true)
	waitFor(t, "正确 request_id 仍可批准", func() bool {
		return peerDataBytes(t, env.peer) == "ls\nreboot\n"
	})
	waitFor(t, "写入确认审计", func() bool {
		return env.auditor.countAction("terminal.command_confirmed") == 1
	})

	// 批准后重复发送同一 request_id 的拒绝帧：被忽略且不清掉后续输入
	sendTerminalConfirm(t, conn, frame.RequestID, false)
	sendTerminalData(t, conn, "pwd\n")
	waitFor(t, "重复确认帧后输入正常转发", func() bool {
		return peerDataBytes(t, env.peer) == "ls\nreboot\npwd\n"
	})
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("重复确认帧不应写拒绝审计，实际 %d 条", n)
	}
}

// TestGatewayConfirmTailCanTriggerSecondConfirm 校验批准后暂存后缀重新进入过滤器并可再次命中确认
func TestGatewayConfirmTailCanTriggerSecondConfirm(t *testing.T) {
	env := newTestEnv(t, true)
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\nreboot\n")
	waitFor(t, "第一次命中仅转发命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	first := readDangerConfirm(t, conn)

	sendTerminalConfirm(t, conn, first.RequestID, true)
	waitFor(t, "第一次批准后转发回车并再次命中扣住第二条", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\nreboot"
	})
	second := readDangerConfirm(t, conn)
	if second.RequestID == first.RequestID {
		t.Fatalf("第二次确认 request_id 与第一次相同: %q", second.RequestID)
	}
	if second.RuleID != rule.Rule.ID.String() || second.RuleName != rule.Rule.Name {
		t.Fatalf("第二次确认帧载荷 = %+v", second)
	}

	sendTerminalConfirm(t, conn, second.RequestID, true)
	waitFor(t, "第二次批准后转发回车", func() bool {
		return peerDataBytes(t, env.peer) == "reboot\nreboot\n"
	})
	waitFor(t, "写入两条确认审计", func() bool {
		return env.auditor.countAction("terminal.command_confirmed") == 2
	})
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("不应写拒绝审计，实际 %d 条", n)
	}
}

// TestGatewayConfirmCleanupOnDisconnect 校验待确认时浏览器断开将停止 timer 且无后续发帧或审计
func TestGatewayConfirmCleanupOnDisconnect(t *testing.T) {
	env := newTestEnv(t, true)
	env.gateway.confirmTimeout = 80 * time.Millisecond
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\n")
	waitFor(t, "节点收到命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	_ = readDangerConfirm(t, conn)

	conn.Close()
	waitFor(t, "会话结束落库一次", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
	// 等待超过 confirmTimeout，确认 timer 已停且不会发送 Ctrl-C 或写拒绝审计
	time.Sleep(200 * time.Millisecond)
	if got := len(env.sessions.finishedSnapshot()); got != 1 {
		t.Fatalf("会话结束记录 = %d 条, 期望 1", got)
	}
	if got := peerDataBytes(t, env.peer); got != "reboot" {
		t.Fatalf("断线后节点不应再收到数据，实际 %q", got)
	}
	if n := env.peer.countType(tunnel.TypeTerminalClose); n != 1 {
		t.Fatalf("节点收到 %d 条 terminal_close, 期望 1", n)
	}
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("断线清理不应写拒绝审计，实际 %d 条", n)
	}
}

// TestGatewayConfirmEndWaitsForInFlightConfirm 校验节点断线收尾等待在途确认处理且不补发回车
func TestGatewayConfirmEndWaitsForInFlightConfirm(t *testing.T) {
	env := newTestEnv(t, true)
	env.gateway.confirmTimeout = 60 * time.Millisecond
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\n")
	waitFor(t, "节点收到命令文本", func() bool {
		return peerDataBytes(t, env.peer) == "reboot"
	})
	frame := readDangerConfirm(t, conn)

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	env.auditor.setBlock("terminal.command_confirmed", entered, release)
	sendTerminalConfirm(t, conn, frame.RequestID, true)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("等待确认审计进入超时")
	}

	// 确认处理阻塞在审计期间节点断线，触发会话收尾
	env.peer.frames <- tunnel.Envelope{
		Type:    tunnel.TypeError,
		Payload: json.RawMessage(`{"code":"node_offline"}`),
	}
	env.peer.closeFrames()
	time.Sleep(50 * time.Millisecond)
	close(release)

	waitFor(t, "会话结束落库一次", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
	// 等待超过 confirmTimeout，确认没有迟到回车、Ctrl-C、timer 拒绝审计
	time.Sleep(120 * time.Millisecond)
	if got := peerDataBytes(t, env.peer); got != "reboot" {
		t.Fatalf("收尾后不应补发数据，实际节点收到 %q", got)
	}
	if n := env.peer.countType(tunnel.TypeTerminalClose); n != 1 {
		t.Fatalf("节点收到 %d 条 terminal_close, 期望 1", n)
	}
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("收尾后不应写拒绝审计，实际 %d 条", n)
	}
}

// TestGatewayConfirmEndStopsInFlightRuleQuery 校验节点断线后返回的在途规则查询不会在收尾后发帧或审计
func TestGatewayConfirmEndStopsInFlightRuleQuery(t *testing.T) {
	env := newTestEnv(t, true)
	env.gateway.confirmTimeout = 60 * time.Millisecond
	rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
	provider := &fakeRuleProvider{rules: []danger.CompiledRule{rule}}
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	provider.setBlock(entered, release)
	env.gateway.SetDangerRules(provider)
	conn := env.dial(t, "")

	sendTerminalData(t, conn, "reboot\n")
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("等待规则查询进入超时")
	}

	// 规则查询阻塞期间节点断线，触发会话收尾
	env.peer.frames <- tunnel.Envelope{
		Type:    tunnel.TypeError,
		Payload: json.RawMessage(`{"code":"node_offline"}`),
	}
	env.peer.closeFrames()
	time.Sleep(50 * time.Millisecond)
	close(release)

	waitFor(t, "会话结束落库一次", func() bool {
		return len(env.sessions.finishedSnapshot()) == 1
	})
	// 等待超过 confirmTimeout，确认没有迟到发帧、timer 或审计
	time.Sleep(120 * time.Millisecond)
	if got := peerDataBytes(t, env.peer); got != "" {
		t.Fatalf("收尾后不应转发输入，实际节点收到 %q", got)
	}
	if n := env.peer.countType(tunnel.TypeTerminalClose); n != 1 {
		t.Fatalf("节点收到 %d 条 terminal_close, 期望 1", n)
	}
	if n := env.auditor.countAction("terminal.command_rejected"); n != 0 {
		t.Fatalf("收尾后不应写拒绝审计，实际 %d 条", n)
	}
	if n := env.auditor.countAction("terminal.command_confirmed"); n != 0 {
		t.Fatalf("收尾后不应写确认审计，实际 %d 条", n)
	}
}

// TestGatewayConfirmRejectedAuditOnCtrlCFailure 校验取消/超时发送 Ctrl-C 失败时仍尽力写拒绝审计
func TestGatewayConfirmRejectedAuditOnCtrlCFailure(t *testing.T) {
	t.Run("canceled", func(t *testing.T) {
		env := newTestEnv(t, true)
		rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
		env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
		conn := env.dial(t, "")

		sendTerminalData(t, conn, "reboot\n")
		waitFor(t, "节点收到命令文本", func() bool {
			return peerDataBytes(t, env.peer) == "reboot"
		})
		frame := readDangerConfirm(t, conn)

		env.peer.setFailCtrlCErr(errors.New("peer down"))
		sendTerminalConfirm(t, conn, frame.RequestID, false)
		var entry audit.Entry
		waitFor(t, "发送 Ctrl-C 失败仍写拒绝审计", func() bool {
			var ok bool
			entry, ok = env.auditor.entryForAction("terminal.command_rejected")
			return ok
		})
		detail, ok := entry.Detail.(map[string]any)
		if !ok || detail["reason"] != "canceled" {
			t.Fatalf("拒绝审计 detail = %+v", entry.Detail)
		}
		waitFor(t, "会话结束落库一次", func() bool {
			return len(env.sessions.finishedSnapshot()) == 1
		})
	})

	t.Run("timeout", func(t *testing.T) {
		env := newTestEnv(t, true)
		env.gateway.confirmTimeout = 50 * time.Millisecond
		rule := compiledConfirmRule(t, "重启主机", `^reboot$`, "")
		env.gateway.SetDangerRules(&fakeRuleProvider{rules: []danger.CompiledRule{rule}})
		conn := env.dial(t, "")

		sendTerminalData(t, conn, "reboot\n")
		waitFor(t, "节点收到命令文本", func() bool {
			return peerDataBytes(t, env.peer) == "reboot"
		})
		_ = readDangerConfirm(t, conn)
		env.peer.setFailCtrlCErr(errors.New("peer down"))

		var entry audit.Entry
		waitFor(t, "超时发送 Ctrl-C 失败仍写拒绝审计", func() bool {
			var ok bool
			entry, ok = env.auditor.entryForAction("terminal.command_rejected")
			return ok
		})
		detail, ok := entry.Detail.(map[string]any)
		if !ok || detail["reason"] != "timeout" {
			t.Fatalf("超时拒绝审计 detail = %+v", entry.Detail)
		}
		waitFor(t, "会话结束落库一次", func() bool {
			return len(env.sessions.finishedSnapshot()) == 1
		})
	})
}

// insertTerminalFixture 建站点/节点/用户/主机，返回连接池与 ID；未配置测试库时跳过
func insertTerminalFixture(t *testing.T) (context.Context, *pgxpool.Pool, uuid.UUID, uuid.UUID, uuid.UUID) {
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

	suffix := fmt.Sprintf("%s", uuid.NewString())
	var siteID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "终端站点-"+suffix,
	).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	nodeID := uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into nodes (id, site_id, name) values ($1, $2, $3)`, nodeID, siteID, "终端节点-"+suffix,
	); err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into users (id, username, source) values ($1, $2, 'local')`, userID, "terminal-"+suffix,
	); err != nil {
		t.Fatal(err)
	}
	hostID := uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into hosts (id, node_id, name, address, port) values ($1, $2, $3, $4, 22)`,
		hostID, nodeID, "终端主机-"+suffix, "10.1.1.1",
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from terminal_sessions where host_id = $1`, hostID)
		pool.Exec(b, `delete from hosts where id = $1`, hostID)
		pool.Exec(b, `delete from users where id = $1`, userID)
		pool.Exec(b, `delete from nodes where id = $1`, nodeID)
		pool.Exec(b, `delete from sites where id = $1`, siteID)
	})
	return ctx, pool, userID, nodeID, hostID
}

// TestPGSessionsPersistLifecycle 校验会话开始写 active，结束后写 closed/ended_at 且二次结束不覆盖
func TestPGSessionsPersistLifecycle(t *testing.T) {
	ctx, pool, userID, nodeID, hostID := insertTerminalFixture(t)

	store := NewPGSessions(pool)
	sessionID := uuid.New()
	if err := store.Start(ctx, Session{
		ID:           sessionID,
		UserID:       userID,
		HostID:       hostID,
		NodeID:       nodeID,
		AccountAlias: "ops",
		Cols:         120,
		Rows:         30,
	}); err != nil {
		t.Fatalf("开始会话: %v", err)
	}

	var status string
	var ended *time.Time
	if err := pool.QueryRow(ctx,
		`select status, ended_at from terminal_sessions where id = $1`, sessionID,
	).Scan(&status, &ended); err != nil {
		t.Fatal(err)
	}
	if status != "active" || ended != nil {
		t.Fatalf("新会话 = %q/%v, 期望 active/未结束", status, ended)
	}

	if err := store.Finish(ctx, sessionID, "closed"); err != nil {
		t.Fatalf("结束会话: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`select status, ended_at from terminal_sessions where id = $1`, sessionID,
	).Scan(&status, &ended); err != nil {
		t.Fatal(err)
	}
	if status != "closed" || ended == nil {
		t.Fatalf("结束后 = %q/%v, 期望 closed/已结束", status, ended)
	}

	// 二次结束是空操作，不覆盖首次结果
	if err := store.Finish(ctx, sessionID, "error"); err != nil {
		t.Fatalf("二次结束会话: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`select status from terminal_sessions where id = $1`, sessionID,
	).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "closed" {
		t.Fatalf("二次结束后状态 = %q, 期望仍为 closed", status)
	}
}
