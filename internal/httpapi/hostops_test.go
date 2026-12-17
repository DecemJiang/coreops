// 文件名: hostops_test.go
// 描述: 主机扫描接口单元测试：全局授权门禁、入参校验、帧载荷透传、审计 fail-closed 与节点错误映射
// 作者: 江超欢
// 创建日期: 2026-12-17
package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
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

// stubHostOpsStore 内存版 HostOps 存储，覆盖扫描、批量创建与采集所需全部接口
type stubHostOpsStore struct {
	nodes           []inventory.Node
	publicKeys      map[uuid.UUID]string
	hosts           map[uuid.UUID]inventory.Host
	accounts        map[string]inventory.HostAccount
	accountErrs     map[string]error
	hostAccounts    map[uuid.UUID][]inventory.HostAccount
	grants          map[uuid.UUID][]rbac.Grant
	created         []inventory.Host
	createdAccounts []inventory.HostAccount
	conflictAddrs   map[string]bool
}

// ListNodes 返回预置节点；siteID 非空时按站点过滤
func (s *stubHostOpsStore) ListNodes(_ context.Context, siteID uuid.UUID) ([]inventory.Node, error) {
	if siteID == uuid.Nil {
		return s.nodes, nil
	}
	out := make([]inventory.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		if n.SiteID == siteID {
			out = append(out, n)
		}
	}
	return out, nil
}

// NodePublicKey 返回节点公钥；未配置映射时返回默认非空 PEM，配置后按节点查表
func (s *stubHostOpsStore) NodePublicKey(_ context.Context, nodeID uuid.UUID) (string, error) {
	if s.publicKeys != nil {
		pem, ok := s.publicKeys[nodeID]
		if !ok {
			return "", inventory.ErrNotFound
		}
		return pem, nil
	}
	return "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----", nil
}

// GetHost 返回预置主机，不存在时返回未找到
func (s *stubHostOpsStore) GetHost(_ context.Context, id uuid.UUID) (inventory.Host, error) {
	h, ok := s.hosts[id]
	if !ok {
		return inventory.Host{}, inventory.ErrNotFound
	}
	return h, nil
}

// GetHostAccount 按主机与别名返回预置账户，不存在时返回未找到
func (s *stubHostOpsStore) GetHostAccount(_ context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error) {
	if err := s.accountErrs[hostID.String()+"/"+alias]; err != nil {
		return inventory.HostAccount{}, err
	}
	a, ok := s.accounts[hostID.String()+"/"+alias]
	if !ok {
		return inventory.HostAccount{}, inventory.ErrNotFound
	}
	return a, nil
}

// ListHostAccounts 返回预置账户元信息列表，未配置时返回空切片
func (s *stubHostOpsStore) ListHostAccounts(_ context.Context, hostID uuid.UUID) ([]inventory.HostAccount, error) {
	accounts := s.hostAccounts[hostID]
	if accounts == nil {
		return []inventory.HostAccount{}, nil
	}
	return accounts, nil
}

// ListGrantsForUser 返回预置授权
func (s *stubHostOpsStore) ListGrantsForUser(_ context.Context, userID uuid.UUID) ([]rbac.Grant, error) {
	return s.grants[userID], nil
}

// CreateHostWithAccount 记录创建的主机与账户；命中冲突地址直接返回 ErrConflict，审计失败时不保存
func (s *stubHostOpsStore) CreateHostWithAccount(ctx context.Context, h inventory.Host, a inventory.HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error) {
	if s.conflictAddrs[h.Address] {
		return inventory.Host{}, inventory.ErrConflict
	}
	if auditFn != nil {
		if err := auditFn(ctx, nil); err != nil {
			return inventory.Host{}, err
		}
	}
	s.created = append(s.created, h)
	s.createdAccounts = append(s.createdAccounts, a)
	return h, nil
}

// stubHostOpsPeer 记录收到的帧并返回预置响应或错误
type stubHostOpsPeer struct {
	mu          sync.Mutex
	calls       int
	gotEnv      tunnel.Envelope
	lastTimeout time.Duration
	resp        tunnel.Envelope
	err         error
}

// Request 记录请求帧、超时并返回预置结果
func (p *stubHostOpsPeer) Request(_ context.Context, env tunnel.Envelope, timeout time.Duration) (tunnel.Envelope, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	p.gotEnv = env
	p.lastTimeout = timeout
	return p.resp, p.err
}

// stubHostOpsPeers 内存版节点隧道查询
type stubHostOpsPeers struct {
	peers map[uuid.UUID]*stubHostOpsPeer
}

// Peer 返回预置节点连接，不存在时视为不在线
func (s *stubHostOpsPeers) Peer(nodeID uuid.UUID) (HostOpsPeer, bool) {
	p, ok := s.peers[nodeID]
	if !ok {
		return nil, false
	}
	return p, true
}

// fakeHostOpsAuditor 内存版审计器，记录条目并可设置失败
type fakeHostOpsAuditor struct {
	mu         sync.Mutex
	entries    []audit.Entry
	fail       error
	failAction string
}

// Log 记录审计条目；failAction 为空或匹配动作时按预置错误失败
func (a *fakeHostOpsAuditor) Log(_ context.Context, e audit.Entry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil && (a.failAction == "" || a.failAction == e.Action) {
		return a.fail
	}
	a.entries = append(a.entries, e)
	return nil
}

// LogTx 在伪桩中与 Log 行为一致
func (a *fakeHostOpsAuditor) LogTx(_ context.Context, _ pgx.Tx, e audit.Entry) error {
	return a.Log(context.Background(), e)
}

// doHostScan 直接调用扫描 handler 并注入用户，绕过需数据库的会话中间件
func doHostScan(h http.HandlerFunc, user auth.User, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/hosts/scan", strings.NewReader(body))
	if user.ID != uuid.Nil {
		req = req.WithContext(withUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// scanTestBody 构造合法扫描请求体
func scanTestBody(nodeID uuid.UUID, rng string, port int, username, ciphertext string) string {
	b, _ := json.Marshal(map[string]any{
		"node_id":        nodeID.String(),
		"range":          rng,
		"port":           port,
		"username":       username,
		"ciphertext_b64": ciphertext,
	})
	return string(b)
}

// scanOKResponse 构造节点返回的成功帧，results 为给定扫描项
func scanOKResponse(results []tunnel.HostScanItem) tunnel.Envelope {
	payload, _ := json.Marshal(tunnel.HostScanResult{Results: results})
	return tunnel.Envelope{Type: tunnel.TypeHostScanResult, Payload: payload}
}

// newHostOpsFixture 构造含一个节点、在线节点连接与空审计器的扫描测试环境
func newHostOpsFixture() (uuid.UUID, *stubHostOpsStore, *stubHostOpsPeer, *fakeHostOpsAuditor, *HostOps) {
	nodeID := uuid.New()
	store := &stubHostOpsStore{
		nodes:    []inventory.Node{{ID: nodeID, Name: "node-1"}},
		hosts:    map[uuid.UUID]inventory.Host{},
		accounts: map[string]inventory.HostAccount{},
		grants:   map[uuid.UUID][]rbac.Grant{},
	}
	peer := &stubHostOpsPeer{
		resp: scanOKResponse([]tunnel.HostScanItem{{Address: "192.168.1.1", OK: true, SSHHostKey: "SHA256:abc"}}),
	}
	peers := &stubHostOpsPeers{peers: map[uuid.UUID]*stubHostOpsPeer{nodeID: peer}}
	auditor := &fakeHostOpsAuditor{}
	return nodeID, store, peer, auditor, NewHostOps(store, &stubHostOpsAssetStore{}, peers, auditor)
}

// TestHostScanRequiresGlobalInventoryManage 验证仅平台管理员或全局 inventory:manage 可通过，范围授权返回 403
func TestHostScanRequiresGlobalInventoryManage(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	globalUser := uuid.New()
	hostUser := uuid.New()
	domainUser := uuid.New()
	store.grants[globalUser] = []rbac.Grant{
		newStubGrant(globalUser, []rbac.Action{rbac.ActionInventoryManage}, "global", nil),
	}
	store.grants[hostUser] = []rbac.Grant{
		newStubGrant(hostUser, []rbac.Action{rbac.ActionInventoryManage}, "host", []uuid.UUID{uuid.New()}),
	}
	store.grants[domainUser] = []rbac.Grant{
		newStubGrant(domainUser, []rbac.Action{rbac.ActionInventoryManage}, "domain", []uuid.UUID{uuid.New()}),
	}
	body := scanTestBody(nodeID, "192.168.1.1-2", 22, "root", "Q0lQSEVSVEVYVA==")

	// 主机范围与业务域范围授权不足以执行扫描
	for _, userID := range []uuid.UUID{hostUser, domainUser} {
		rec := doHostScan(h.scanHosts, auth.User{ID: userID}, body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("范围授权用户 %s 状态码 = %d, 期望 403，响应 %s", userID, rec.Code, rec.Body.String())
		}
	}
	if peer.calls != 0 {
		t.Fatalf("越权请求不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("越权请求不应写审计，实际 %d 条", len(auditor.entries))
	}

	// 平台管理员与全局授权放行
	for _, user := range []auth.User{
		admin,
		{ID: globalUser},
	} {
		rec := doHostScan(h.scanHosts, user, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("授权用户 %s 状态码 = %d, 期望 200，响应 %s", user.ID, rec.Code, rec.Body.String())
		}
	}
	if peer.calls != 2 {
		t.Fatalf("授权请求发帧次数 = %d, 期望 2", peer.calls)
	}
}

// TestHostScanValidatesInput 验证参数/范围/密文非法返回 400，节点不存在 404，节点离线 503
func TestHostScanValidatesInput(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	badBodies := map[string]string{
		"非法 JSON":   `{`,
		"空 range":   scanTestBody(nodeID, "   ", 22, "root", "Q0lQSEVSVEVYVA=="),
		"非法 range":  scanTestBody(nodeID, "bad", 22, "root", "Q0lQSEVSVEVYVA=="),
		"端口 0":      scanTestBody(nodeID, "192.168.1.1", 0, "root", "Q0lQSEVSVEVYVA=="),
		"端口超上限":     scanTestBody(nodeID, "192.168.1.1", 65536, "root", "Q0lQSEVSVEVYVA=="),
		"空用户名":      scanTestBody(nodeID, "192.168.1.1", 22, "  ", "Q0lQSEVSVEVYVA=="),
		"非法 base64": scanTestBody(nodeID, "192.168.1.1", 22, "root", "!!!not-base64"),
		"空密文":       scanTestBody(nodeID, "192.168.1.1", 22, "root", ""),
	}
	for name, body := range badBodies {
		rec := doHostScan(h.scanHosts, admin, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 状态码 = %d, 期望 400，响应 %s", name, rec.Code, rec.Body.String())
		}
	}
	// 非法 node_id 同样返回 400
	rec := doHostScan(h.scanHosts, admin,
		`{"node_id":"not-a-uuid","range":"192.168.1.1","port":22,"username":"root","ciphertext_b64":"Q0lQSEVSVEVYVA=="}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 node_id 状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("非法参数不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("非法参数不应写审计，实际 %d 条", len(auditor.entries))
	}

	// 节点不存在返回 404
	rec = doHostScan(h.scanHosts, admin, scanTestBody(uuid.New(), "192.168.1.1", 22, "root", "Q0lQSEVSVEVYVA=="))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("节点不存在状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// 节点存在但隧道不在线返回 503
	offlineNode := uuid.New()
	store.nodes = []inventory.Node{{ID: offlineNode, Name: "node-offline"}}
	rec = doHostScan(h.scanHosts, admin, scanTestBody(offlineNode, "192.168.1.1", 22, "root", "Q0lQSEVSVEVYVA=="))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("节点离线状态码 = %d, 期望 503，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("节点不存在或离线不应发帧，实际发帧 %d 次", peer.calls)
	}
}

// TestHostScanSuccess 验证扫描帧载荷、响应透传与审计内容，results 为空时输出空数组
func TestHostScanSuccess(t *testing.T) {
	nodeID, _, peer, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	const ciphertext = "Q0lQSEVSVEVYVA=="
	results := []tunnel.HostScanItem{
		{Address: "192.168.1.1", OK: true, SSHHostKey: "SHA256:abc"},
		{Address: "192.168.1.2", OK: false, Error: "认证失败"},
	}
	peer.resp = scanOKResponse(results)

	rec := doHostScan(h.scanHosts, admin, scanTestBody(nodeID, "192.168.1.1-2", 2222, "  root  ", ciphertext))
	if rec.Code != http.StatusOK {
		t.Fatalf("扫描状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Results []tunnel.HostScanItem `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析扫描响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if len(body.Results) != len(results) {
		t.Fatalf("扫描结果条数 = %d, 期望 %d: %s", len(body.Results), len(results), rec.Body.String())
	}
	for i, want := range results {
		if body.Results[i] != want {
			t.Fatalf("扫描结果[%d] = %+v, 期望 %+v", i, body.Results[i], want)
		}
	}

	// 校验帧类型、载荷与等待超时
	if peer.gotEnv.Type != tunnel.TypeHostScan {
		t.Fatalf("帧类型 = %q, 期望 %q", peer.gotEnv.Type, tunnel.TypeHostScan)
	}
	var payload tunnel.HostScanRequest
	if err := json.Unmarshal(peer.gotEnv.Payload, &payload); err != nil {
		t.Fatalf("解析扫描帧载荷失败: %v", err)
	}
	if strings.Join(payload.Targets, ",") != "192.168.1.1,192.168.1.2" {
		t.Fatalf("扫描目标 = %v, 期望 [192.168.1.1 192.168.1.2]", payload.Targets)
	}
	if payload.Port != 2222 || payload.Username != "root" || payload.CiphertextB64 != ciphertext {
		t.Fatalf("扫描载荷字段不符合预期: %+v", payload)
	}
	if payload.TimeoutMS != tunnel.HostScanDefaultTimeoutMS {
		t.Fatalf("TimeoutMS = %d, 期望 %d", payload.TimeoutMS, tunnel.HostScanDefaultTimeoutMS)
	}
	if peer.lastTimeout != 120*time.Second {
		t.Fatalf("等待超时 = %v, 期望 120s", peer.lastTimeout)
	}

	// 审计：host.scan，TargetType node，detail 仅含节点/范围/端口/目标数量，不含用户名与密文
	if len(auditor.entries) != 1 {
		t.Fatalf("审计条数 = %d, 期望 1", len(auditor.entries))
	}
	entry := auditor.entries[0]
	if entry.Action != "host.scan" || entry.TargetType != "node" || entry.TargetID != nodeID.String() {
		t.Fatalf("审计入口字段不符合预期: %+v", entry)
	}
	if entry.ActorID == nil || *entry.ActorID != admin.ID {
		t.Fatalf("审计 actor 不符合预期: %+v", entry.ActorID)
	}
	detailJSON, err := json.Marshal(entry.Detail)
	if err != nil {
		t.Fatalf("序列化审计 detail 失败: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailJSON, &detail); err != nil {
		t.Fatalf("解析审计 detail 失败: %v", err)
	}
	if detail["node_id"] != nodeID.String() || detail["range"] != "192.168.1.1-2" ||
		detail["port"] != float64(2222) || detail["targets"] != float64(2) {
		t.Fatalf("审计 detail 不符合预期: %s", detailJSON)
	}
	detailText := string(detailJSON)
	if !strings.Contains(detailText, `"targets":2`) {
		t.Fatalf("审计 detail 应包含 targets=2: %s", detailText)
	}
	for _, forbidden := range []string{"ciphertext_b64", ciphertext, "root"} {
		if strings.Contains(detailText, forbidden) {
			t.Fatalf("审计 detail 不应包含 %q: %s", forbidden, detailText)
		}
	}

	// 节点返回空 results 时响应必须输出空数组
	peer.resp = tunnel.Envelope{Type: tunnel.TypeHostScanResult, Payload: json.RawMessage(`{}`)}
	rec = doHostScan(h.scanHosts, admin, scanTestBody(nodeID, "192.168.1.1", 22, "root", ciphertext))
	if rec.Code != http.StatusOK {
		t.Fatalf("空结果扫描状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"results":[]`) {
		t.Fatalf("空结果响应应为空数组: %s", rec.Body.String())
	}
}

// TestHostScanRequiresNodePublicKey 验证节点缺少公钥时返回 404 且不写审计不发帧
func TestHostScanRequiresNodePublicKey(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	body := scanTestBody(nodeID, "192.168.1.1", 22, "root", "Q0lQSEVSVEVYVA==")

	// 公钥为空串或空白时返回 404
	for _, pem := range []string{"", "   "} {
		store.publicKeys = map[uuid.UUID]string{nodeID: pem}
		rec := doHostScan(h.scanHosts, admin, body)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("公钥 %q 状态码 = %d, 期望 404，响应 %s", pem, rec.Code, rec.Body.String())
		}
	}

	// 节点公钥查询报错（未找到）同样返回 404
	store.publicKeys = map[uuid.UUID]string{}
	rec := doHostScan(h.scanHosts, admin, body)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("公钥查询失败状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("缺少公钥不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("缺少公钥不应写审计，实际 %d 条", len(auditor.entries))
	}
}

// TestHostScanAuditFailClosed 验证审计失败返回 500 且不发送扫描帧
func TestHostScanAuditFailClosed(t *testing.T) {
	nodeID, _, peer, auditor, h := newHostOpsFixture()
	auditor.fail = errors.New("审计不可用")
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}

	rec := doHostScan(h.scanHosts, admin, scanTestBody(nodeID, "192.168.1.1", 22, "root", "Q0lQSEVSVEVYVA=="))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("审计失败状态码 = %d, 期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("审计失败不应发帧，实际发帧 %d 次", peer.calls)
	}
}

// TestHostScanErrors 验证节点等待超时 504、其他节点错误 502、节点顶层 Error 502
func TestHostScanErrors(t *testing.T) {
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	bodyUser := func(nodeID uuid.UUID) string {
		return scanTestBody(nodeID, "192.168.1.1", 22, "root", "Q0lQSEVSVEVYVA==")
	}

	// 等待超时返回 504
	nodeID, _, peer, _, h := newHostOpsFixture()
	peer.err = context.DeadlineExceeded
	rec := doHostScan(h.scanHosts, admin, bodyUser(nodeID))
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("超时状态码 = %d, 期望 504，响应 %s", rec.Code, rec.Body.String())
	}

	// 其他 peer 错误返回 502
	peer.err = errors.New("隧道断开")
	rec = doHostScan(h.scanHosts, admin, bodyUser(nodeID))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("peer 错误状态码 = %d, 期望 502，响应 %s", rec.Code, rec.Body.String())
	}

	// 节点响应顶层 Error 返回 502
	peer.err = nil
	peer.resp = tunnel.Envelope{
		Type:    tunnel.TypeHostScanResult,
		Payload: json.RawMessage(fmt.Sprintf(`{"error":%q}`, "凭据解密失败")),
	}
	rec = doHostScan(h.scanHosts, admin, bodyUser(nodeID))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("节点顶层错误状态码 = %d, 期望 502，响应 %s", rec.Code, rec.Body.String())
	}
}

// batchTestFingerprint 生成合法的 SHA256 主机密钥指纹
func batchTestFingerprint() string {
	return "SHA256:" + strings.Repeat("A", 43)
}

// batchTestPayload 返回默认合法的批量创建请求体字段，调用方可覆盖或修改 hosts
func batchTestPayload(nodeID uuid.UUID, hosts []map[string]any) map[string]any {
	return map[string]any{
		"node_id":        nodeID.String(),
		"port":           22,
		"username":       "root",
		"auth_type":      "password",
		"ciphertext_b64": base64.StdEncoding.EncodeToString([]byte("cipher-secret")),
		"hosts":          hosts,
	}
}

// batchJSON 序列化批量创建请求体，失败直接终止测试
func batchJSON(t *testing.T, payload map[string]any) string {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("序列化批量创建请求体失败: %v", err)
	}
	return string(b)
}

// doHostBatch 直接调用批量创建 handler 并注入用户，绕过需数据库的会话中间件
func doHostBatch(h http.HandlerFunc, user auth.User, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/hosts/batch", strings.NewReader(body))
	if user.ID != uuid.Nil {
		req = req.WithContext(withUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// TestBatchCreateHostsRequiresGlobalManage 验证仅 host 范围授权批量创建返回 403 且不落库不写审计
func TestBatchCreateHostsRequiresGlobalManage(t *testing.T) {
	nodeID, store, _, auditor, h := newHostOpsFixture()
	userID := uuid.New()
	store.grants[userID] = []rbac.Grant{
		newStubGrant(userID, []rbac.Action{rbac.ActionInventoryManage}, "host", []uuid.UUID{uuid.New()}),
	}
	payload := batchTestPayload(nodeID, []map[string]any{
		{"address": "192.168.30.1", "ssh_host_key": batchTestFingerprint()},
	})
	rec := doHostBatch(h.batchCreateHosts, auth.User{ID: userID}, batchJSON(t, payload))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("host 范围授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	if len(store.created) != 0 || len(store.createdAccounts) != 0 {
		t.Fatalf("越权请求不应创建主机或账户，实际主机 %d、账户 %d", len(store.created), len(store.createdAccounts))
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("越权请求不应写审计，实际 %d 条", len(auditor.entries))
	}
}

// TestBatchCreateHostsValidation 验证节点不存在 404，各类非法入参 400 且不创建任何主机
func TestBatchCreateHostsValidation(t *testing.T) {
	nodeID, store, _, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	key := batchTestFingerprint()
	oneHost := func(addr, sshKey string) []map[string]any {
		return []map[string]any{{"address": addr, "ssh_host_key": sshKey}}
	}

	// 节点不存在返回 404
	rec := doHostBatch(h.batchCreateHosts, admin,
		batchJSON(t, batchTestPayload(uuid.New(), oneHost("192.168.40.1", key))))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("节点不存在状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	tooMany := make([]map[string]any, tunnel.HostScanMaxTargets+1)
	for i := range tooMany {
		tooMany[i] = map[string]any{
			"address":      fmt.Sprintf("10.0.%d.%d", i/256, i%256),
			"ssh_host_key": key,
		}
	}
	withField := func(field string, value any) string {
		p := batchTestPayload(nodeID, oneHost("192.168.40.1", key))
		p[field] = value
		return batchJSON(t, p)
	}
	badBodies := map[string]string{
		"空 hosts": batchJSON(t, batchTestPayload(nodeID, []map[string]any{})),
		"超出上限":    batchJSON(t, batchTestPayload(nodeID, tooMany)),
		"地址重复": batchJSON(t, batchTestPayload(nodeID, []map[string]any{
			{"address": "192.168.40.1", "ssh_host_key": key},
			{"address": "192.168.40.1", "ssh_host_key": key},
		})),
		"非法地址":      batchJSON(t, batchTestPayload(nodeID, oneHost("not-an-ip", key))),
		"非法指纹":      batchJSON(t, batchTestPayload(nodeID, oneHost("192.168.40.1", "bad"))),
		"空指纹":       batchJSON(t, batchTestPayload(nodeID, oneHost("192.168.40.1", ""))),
		"非法认证类型":    withField("auth_type", "key"),
		"非法 base64": withField("ciphertext_b64", "!!!not-base64"),
		"端口 0":      withField("port", 0),
		"端口超上限":     withField("port", 65536),
		"空用户名":      withField("username", "  "),
		"空密文":       withField("ciphertext_b64", ""),
	}
	for name, body := range badBodies {
		rec := doHostBatch(h.batchCreateHosts, admin, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 状态码 = %d, 期望 400，响应 %s", name, rec.Code, rec.Body.String())
		}
	}
	if len(store.created) != 0 || len(store.createdAccounts) != 0 {
		t.Fatalf("非法请求不应创建任何主机或账户，实际主机 %d、账户 %d", len(store.created), len(store.createdAccounts))
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("非法请求不应写审计，实际 %d 条", len(auditor.entries))
	}
}

// TestBatchCreateHostsSuccess 验证批量创建字段、账户密文原样、事务内两条审计以及审计失败不落库
func TestBatchCreateHostsSuccess(t *testing.T) {
	nodeID, store, _, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	key := batchTestFingerprint()
	plaintext := "super-secret-密码"
	ciphertext := []byte{0x00, 0x01, 0xfe, 0xff, 'c', 't'}
	ciphertextB64 := base64.StdEncoding.EncodeToString(ciphertext)
	wantAddrs := []string{"192.168.50.1", "192.168.50.2"}
	payload := batchTestPayload(nodeID, []map[string]any{
		{"address": wantAddrs[0], "ssh_host_key": key},
		{"address": wantAddrs[1], "ssh_host_key": key},
	})
	payload["ciphertext_b64"] = ciphertextB64
	payload["username"] = "  root  "

	rec := doHostBatch(h.batchCreateHosts, admin, batchJSON(t, payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("批量创建状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	bodyText := rec.Body.String()
	for _, forbidden := range []string{plaintext, ciphertextB64} {
		if strings.Contains(bodyText, forbidden) {
			t.Fatalf("响应体不应包含 %q: %s", forbidden, bodyText)
		}
	}
	var resp hostBatchCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析批量创建响应失败: %v，响应 %s", err, bodyText)
	}
	if len(resp.Created) != 2 {
		t.Fatalf("created 长度 = %d, 期望 2，响应 %s", len(resp.Created), bodyText)
	}
	if resp.Errors == nil || len(resp.Errors) != 0 {
		t.Fatalf("errors 期望非 nil 空切片，实际 %#v", resp.Errors)
	}
	if !strings.Contains(bodyText, `"errors":[]`) {
		t.Fatalf("空 errors 应输出为数组: %s", bodyText)
	}
	for i, addr := range wantAddrs {
		host := resp.Created[i]
		if host.ID == uuid.Nil {
			t.Fatalf("created[%d] 缺少 ID", i)
		}
		if host.Name != addr || host.Address != addr || host.NodeID != nodeID ||
			host.Port != 22 || host.OS != "linux" || host.SSHHostKey != key {
			t.Fatalf("created[%d] 字段不符合预期: %+v", i, host)
		}
	}
	if len(store.created) != 2 || len(store.createdAccounts) != 2 {
		t.Fatalf("桩 store 记录主机 %d、账户 %d，期望各 2", len(store.created), len(store.createdAccounts))
	}
	for i, addr := range wantAddrs {
		if store.created[i].Address != addr {
			t.Fatalf("store.created[%d] 地址 = %q, 期望 %q", i, store.created[i].Address, addr)
		}
		account := store.createdAccounts[i]
		if account.HostID != resp.Created[i].ID {
			t.Fatalf("账户 HostID = %s, 期望与主机 %s 对齐", account.HostID, resp.Created[i].ID)
		}
		if account.Alias != "root" || account.Username != "root" || account.AuthType != "password" {
			t.Fatalf("账户字段不符合预期: %+v", account)
		}
		if !bytes.Equal(account.CredentialCiphertext, ciphertext) {
			t.Fatalf("账户密文 = %x, 期望 %x", account.CredentialCiphertext, ciphertext)
		}
	}
	if len(auditor.entries) != 4 {
		t.Fatalf("审计条数 = %d, 期望 4", len(auditor.entries))
	}
	counts := map[string]int{}
	for _, entry := range auditor.entries {
		counts[entry.Action]++
		if entry.ActorID == nil || *entry.ActorID != admin.ID {
			t.Fatalf("审计 actor 不符合预期: %+v", entry.ActorID)
		}
		detailJSON, err := json.Marshal(entry.Detail)
		if err != nil {
			t.Fatalf("序列化审计 detail 失败: %v", err)
		}
		detailText := string(detailJSON)
		for _, forbidden := range []string{plaintext, ciphertextB64, "ciphertext"} {
			if strings.Contains(detailText, forbidden) {
				t.Fatalf("审计 detail 不应包含 %q: %s", forbidden, detailText)
			}
		}
	}
	if counts["host.create"] != 2 || counts["host_account.create"] != 2 {
		t.Fatalf("审计动作统计不符合预期: %+v", counts)
	}

	// 审计失败时桩 store 回滚不保存该主机，该地址进入 errors
	auditor.fail = errors.New("审计不可用")
	auditor.entries = nil
	failAddr := "192.168.50.3"
	failPayload := batchTestPayload(nodeID, []map[string]any{
		{"address": failAddr, "ssh_host_key": key},
	})
	failPayload["ciphertext_b64"] = ciphertextB64
	rec = doHostBatch(h.batchCreateHosts, admin, batchJSON(t, failPayload))
	if rec.Code != http.StatusOK {
		t.Fatalf("审计失败状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var failResp hostBatchCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &failResp); err != nil {
		t.Fatalf("解析审计失败响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if failResp.Created == nil || len(failResp.Created) != 0 {
		t.Fatalf("审计失败时 created 期望空数组，实际 %#v", failResp.Created)
	}
	if len(failResp.Errors) != 1 || failResp.Errors[0].Address != failAddr || failResp.Errors[0].Error != "创建失败" {
		t.Fatalf("审计失败 errors 不符合预期: %+v", failResp.Errors)
	}
	if len(store.created) != 2 || len(store.createdAccounts) != 2 {
		t.Fatalf("审计失败不应保存主机与账户，实际主机 %d、账户 %d", len(store.created), len(store.createdAccounts))
	}
}

// TestBatchCreateHostsPartialFailure 验证冲突地址记为“主机已存在”且其余地址继续创建
func TestBatchCreateHostsPartialFailure(t *testing.T) {
	nodeID, store, _, auditor, h := newHostOpsFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	key := batchTestFingerprint()
	conflictAddr := "192.168.60.1"
	okAddr := "192.168.60.2"
	store.conflictAddrs = map[string]bool{conflictAddr: true}
	payload := batchTestPayload(nodeID, []map[string]any{
		{"address": conflictAddr, "ssh_host_key": key},
		{"address": okAddr, "ssh_host_key": key},
	})

	rec := doHostBatch(h.batchCreateHosts, admin, batchJSON(t, payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("部分失败状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var resp hostBatchCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if len(resp.Created) != 1 || resp.Created[0].Address != okAddr {
		t.Fatalf("created 不符合预期: %+v", resp.Created)
	}
	if len(resp.Errors) != 1 || resp.Errors[0].Address != conflictAddr || resp.Errors[0].Error != "主机已存在" {
		t.Fatalf("errors 不符合预期: %+v", resp.Errors)
	}
	if len(store.created) != 1 || store.created[0].Address != okAddr {
		t.Fatalf("store 记录不符合预期: %+v", store.created)
	}
	if len(auditor.entries) != 2 {
		t.Fatalf("仅成功主机应写 2 条审计，实际 %d 条", len(auditor.entries))
	}
}

// TestBatchCreateHostsIntegration 集成：重复地址记错、新地址落库并写两条审计
func TestBatchCreateHostsIntegration(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := uuid.NewString()

	site, err := store.CreateSite(ctx, "批量创建站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "批量创建节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from host_accounts where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	existingAddr := "10.20.0.1"
	newAddr := "10.20.0.2"
	if _, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "占用-" + suffix, Address: existingAddr, Port: 22, OS: "linux",
	}); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewHostOps(store, cmdb.NewStore(pool), HostOpsHubPeers(nil), audit.New(pool)).Register(mux, sessions)

	key := batchTestFingerprint()
	ciphertext := []byte{0x00, 0x01, 0xfe, 0xff, 'c', 't'}
	ciphertextB64 := base64.StdEncoding.EncodeToString(ciphertext)
	payload := batchTestPayload(node.ID, []map[string]any{
		{"address": existingAddr, "ssh_host_key": key},
		{"address": newAddr, "ssh_host_key": key},
	})
	payload["ciphertext_b64"] = ciphertextB64
	rec := doJSON(mux, http.MethodPost, "/api/hosts/batch", cookie, batchJSON(t, payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("集成批量创建状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), ciphertextB64) {
		t.Fatal("集成响应不应泄露凭据密文")
	}
	var resp hostBatchCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析集成响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if len(resp.Created) != 1 || len(resp.Errors) != 1 {
		t.Fatalf("created=%d errors=%d, 期望各 1: %s", len(resp.Created), len(resp.Errors), rec.Body.String())
	}
	if resp.Errors[0].Address != existingAddr || resp.Errors[0].Error != "主机已存在" {
		t.Fatalf("errors 不符合预期: %+v", resp.Errors)
	}
	created := resp.Created[0]
	if created.ID == uuid.Nil || created.Name != newAddr || created.Address != newAddr ||
		created.NodeID != node.ID || created.Port != 22 || created.OS != "linux" || created.SSHHostKey != key {
		t.Fatalf("created 字段不符合预期: %+v", created)
	}
	gotHost, err := store.GetHost(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotHost.SSHHostKey != key {
		t.Fatalf("落库 SSHHostKey = %q, 期望 %q", gotHost.SSHHostKey, key)
	}
	gotAccount, err := store.GetHostAccount(ctx, created.ID, "root")
	if err != nil {
		t.Fatal(err)
	}
	if gotAccount.Username != "root" || gotAccount.AuthType != "password" ||
		!bytes.Equal(gotAccount.CredentialCiphertext, ciphertext) {
		t.Fatalf("账户落库不符合预期: %+v", gotAccount)
	}
	for _, action := range []string{"host.create", "host_account.create"} {
		var count int
		if err := pool.QueryRow(ctx,
			`select count(*) from audit_logs where action = $1 and target_id = $2`,
			action, created.ID.String()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("%s 审计条数 = %d, 期望 1", action, count)
		}
	}
	var leaked int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where target_id = $1 and detail::text like '%' || $2 || '%'`,
		created.ID.String(), ciphertextB64).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatal("审计详情不应包含凭据密文")
	}
}

// doHostOps 直接调用带路径 id 的主机运维 handler 并注入用户，绕过需数据库的会话中间件
func doHostOps(h http.HandlerFunc, user auth.User, hostID, account string) *httptest.ResponseRecorder {
	target := "/api/hosts/" + hostID + "/collect-info"
	if account != "" {
		target += "?account=" + account
	}
	req := httptest.NewRequest(http.MethodPost, target, nil)
	req.SetPathValue("id", hostID)
	if user.ID != uuid.Nil {
		req = req.WithContext(withUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// addCollectHost 在夹具 store 中预置一台已固定指纹的主机与 root 账户
func addCollectHost(store *stubHostOpsStore, nodeID uuid.UUID) (inventory.Host, inventory.HostAccount) {
	hostID := uuid.New()
	host := inventory.Host{
		ID:         hostID,
		NodeID:     nodeID,
		Name:       "web-01",
		Address:    "192.168.70.10",
		Port:       2222,
		OS:         "linux",
		SSHHostKey: batchTestFingerprint(),
	}
	account := inventory.HostAccount{
		HostID:               hostID,
		Alias:                "root",
		Username:             "root",
		AuthType:             "password",
		CredentialCiphertext: []byte("stored-cipher-secret"),
	}
	store.hosts[hostID] = host
	store.accounts[hostID.String()+"/root"] = account
	return host, account
}

// collectOKResponse 构造节点返回的采集成功帧
func collectOKResponse(hostname, osName string, cpu, mem, disk *int) tunnel.Envelope {
	payload, _ := json.Marshal(tunnel.HostCollectResult{
		Status:   "ok",
		Hostname: hostname,
		OS:       osName,
		CPUCores: cpu,
		MemMB:    mem,
		DiskGB:   disk,
	})
	return tunnel.Envelope{Type: tunnel.TypeHostCollectResult, Payload: payload}
}

// TestCollectHostInfoPermission 验证主机范围 cmdb:manage 放行，无授权 403 且不发帧、不写审计
func TestCollectHostInfoPermission(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	host, _ := addCollectHost(store, nodeID)
	eight, mem, disk := 8, 16384, 200
	peer.resp = collectOKResponse("web-01", "Ubuntu", &eight, &mem, &disk)
	allowedUser := uuid.New()
	store.grants[allowedUser] = []rbac.Grant{
		newStubGrant(allowedUser, []rbac.Action{rbac.ActionCMDBManage}, "host", []uuid.UUID{host.ID}),
	}
	deniedUser := uuid.New()
	store.grants[deniedUser] = []rbac.Grant{
		newStubGrant(deniedUser, []rbac.Action{rbac.ActionCMDBManage}, "host", []uuid.UUID{uuid.New()}),
	}

	rec := doHostOps(h.collectHostInfo, auth.User{ID: deniedUser}, host.ID.String(), "root")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无主机范围授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("越权请求不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("越权请求不应写审计，实际 %d 条", len(auditor.entries))
	}

	rec = doHostOps(h.collectHostInfo, auth.User{ID: allowedUser}, host.ID.String(), "root")
	if rec.Code != http.StatusOK {
		t.Fatalf("主机范围授权状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 1 {
		t.Fatalf("授权请求发帧次数 = %d, 期望 1", peer.calls)
	}
	if len(auditor.entries) != 1 {
		t.Fatalf("授权请求审计条数 = %d, 期望 1", len(auditor.entries))
	}
}

// TestCollectHostInfoValidation 验证主体/入参/账户/归档/指纹/节点离线校验均不发帧不写审计
func TestCollectHostInfoValidation(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	host, _ := addCollectHost(store, nodeID)
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}

	// 主机不存在 404
	rec := doHostOps(h.collectHostInfo, admin, uuid.New().String(), "root")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("主机不存在状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// 缺 account 400
	rec = doHostOps(h.collectHostInfo, admin, host.ID.String(), "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺 account 状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 未知账户 404
	rec = doHostOps(h.collectHostInfo, admin, host.ID.String(), "missing")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知账户状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// 已归档主机 409
	archived := host
	now := time.Now()
	archived.ArchivedAt = &now
	store.hosts[archived.ID] = archived
	rec = doHostOps(h.collectHostInfo, admin, archived.ID.String(), "root")
	if rec.Code != http.StatusConflict {
		t.Fatalf("已归档主机状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	store.hosts[archived.ID] = host

	// 未固定 SSH 指纹 409，提示保存指纹或通过扫描创建主机
	noKey := host
	noKey.ID = uuid.New()
	noKey.SSHHostKey = ""
	store.hosts[noKey.ID] = noKey
	account := store.accounts[host.ID.String()+"/root"]
	account.HostID = noKey.ID
	store.accounts[noKey.ID.String()+"/root"] = account
	rec = doHostOps(h.collectHostInfo, admin, noKey.ID.String(), "root")
	if rec.Code != http.StatusConflict {
		t.Fatalf("未固定指纹状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "主机尚未固定 SSH 指纹") {
		t.Fatalf("未固定指纹提示不符合预期: %s", rec.Body.String())
	}

	// 节点离线 503
	offlineHost := host
	offlineHost.ID = uuid.New()
	offlineHost.NodeID = uuid.New()
	store.hosts[offlineHost.ID] = offlineHost
	account = store.accounts[host.ID.String()+"/root"]
	account.HostID = offlineHost.ID
	store.accounts[offlineHost.ID.String()+"/root"] = account
	rec = doHostOps(h.collectHostInfo, admin, offlineHost.ID.String(), "root")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("节点离线状态码 = %d, 期望 503，响应 %s", rec.Code, rec.Body.String())
	}

	if peer.calls != 0 {
		t.Fatalf("校验失败不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("校验失败不应写审计，实际 %d 条", len(auditor.entries))
	}
}

// TestCollectHostInfoSuccess 验证采集帧载荷、响应五字段与 cmdb.collect 审计内容
func TestCollectHostInfoSuccess(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	host, account := addCollectHost(store, nodeID)
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	eight, mem, disk := 8, 16384, 200
	peer.resp = collectOKResponse("web-01", "Ubuntu", &eight, &mem, &disk)
	ciphertextB64 := base64.StdEncoding.EncodeToString(account.CredentialCiphertext)

	rec := doHostOps(h.collectHostInfo, admin, host.ID.String(), "root")
	if rec.Code != http.StatusOK {
		t.Fatalf("采集状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Hostname string `json:"hostname"`
		OS       string `json:"os"`
		CPUCores *int   `json:"cpu_cores"`
		MemMB    *int   `json:"mem_mb"`
		DiskGB   *int   `json:"disk_gb"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析采集响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if body.Hostname != "web-01" || body.OS != "Ubuntu" ||
		body.CPUCores == nil || *body.CPUCores != 8 ||
		body.MemMB == nil || *body.MemMB != 16384 ||
		body.DiskGB == nil || *body.DiskGB != 200 {
		t.Fatalf("采集响应字段不符合预期: %s", rec.Body.String())
	}

	// 校验帧类型、载荷与等待超时
	if peer.gotEnv.Type != tunnel.TypeHostCollect {
		t.Fatalf("帧类型 = %q, 期望 %q", peer.gotEnv.Type, tunnel.TypeHostCollect)
	}
	var payload tunnel.HostCollectRequest
	if err := json.Unmarshal(peer.gotEnv.Payload, &payload); err != nil {
		t.Fatalf("解析采集帧载荷失败: %v", err)
	}
	if payload.Address != host.Address || payload.Port != host.Port ||
		payload.Username != account.Username || payload.CiphertextB64 != ciphertextB64 ||
		payload.HostKeyFP != host.SSHHostKey || payload.TimeoutMS != tunnel.HostCollectTimeoutMS {
		t.Fatalf("采集载荷字段不符合预期: %+v", payload)
	}
	if peer.lastTimeout != 20*time.Second {
		t.Fatalf("等待超时 = %v, 期望 20s", peer.lastTimeout)
	}

	// 审计：cmdb.collect，TargetType host，detail 含 host_id 与 account_alias，不含密文与输出
	if len(auditor.entries) != 1 {
		t.Fatalf("审计条数 = %d, 期望 1", len(auditor.entries))
	}
	entry := auditor.entries[0]
	if entry.Action != "cmdb.collect" || entry.TargetType != "host" || entry.TargetID != host.ID.String() {
		t.Fatalf("审计入口字段不符合预期: %+v", entry)
	}
	if entry.ActorID == nil || *entry.ActorID != admin.ID {
		t.Fatalf("审计 actor 不符合预期: %+v", entry.ActorID)
	}
	detailJSON, err := json.Marshal(entry.Detail)
	if err != nil {
		t.Fatalf("序列化审计 detail 失败: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailJSON, &detail); err != nil {
		t.Fatalf("解析审计 detail 失败: %v", err)
	}
	if detail["host_id"] != host.ID.String() || detail["account_alias"] != "root" {
		t.Fatalf("审计 detail 不符合预期: %s", detailJSON)
	}
	detailText := string(detailJSON)
	for _, forbidden := range []string{ciphertextB64, "stored-cipher-secret", "web-01", "Ubuntu"} {
		if strings.Contains(detailText, forbidden) {
			t.Fatalf("审计 detail 不应包含 %q: %s", forbidden, detailText)
		}
	}
}

// TestCollectHostInfoNodeFailure 验证节点失败/超时/审计失败的错误映射与 fail-closed
func TestCollectHostInfoNodeFailure(t *testing.T) {
	nodeID, store, peer, auditor, h := newHostOpsFixture()
	host, _ := addCollectHost(store, nodeID)
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}

	// 节点返回 Status failed → 502，且不泄露节点回传中的密文
	peer.resp = tunnel.Envelope{
		Type:    tunnel.TypeHostCollectResult,
		Payload: json.RawMessage(`{"status":"failed","error":"主机密钥指纹不匹配"}`),
	}
	rec := doHostOps(h.collectHostInfo, admin, host.ID.String(), "root")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("节点失败状态码 = %d, 期望 502，响应 %s", rec.Code, rec.Body.String())
	}

	// 节点返回非安全通用文案时不透传原文
	peer.resp = tunnel.Envelope{
		Type:    tunnel.TypeHostCollectResult,
		Payload: json.RawMessage(`{"status":"failed","error":"secret-ciphertext-leak"}`),
	}
	rec = doHostOps(h.collectHostInfo, admin, host.ID.String(), "root")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("非安全文案状态码 = %d, 期望 502，响应 %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-ciphertext-leak") {
		t.Fatalf("响应不应透传非安全错误文案: %s", rec.Body.String())
	}

	// 等待超时 → 504
	peer.resp = tunnel.Envelope{}
	peer.err = context.DeadlineExceeded
	rec = doHostOps(h.collectHostInfo, admin, host.ID.String(), "root")
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("超时状态码 = %d, 期望 504，响应 %s", rec.Code, rec.Body.String())
	}

	// 审计失败 → 500 且不发帧
	callsBefore := peer.calls
	auditor.fail = errors.New("审计不可用")
	rec = doHostOps(h.collectHostInfo, admin, host.ID.String(), "root")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("审计失败状态码 = %d, 期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != callsBefore {
		t.Fatalf("审计失败不应发帧，发帧次数从 %d 变为 %d", callsBefore, peer.calls)
	}
}

// appliedAssetPatch 记录一次资产补丁写入
type appliedAssetPatch struct {
	hostID uuid.UUID
	patch  cmdb.AssetPatch
	actor  *uuid.UUID
}

// stubHostOpsAssetStore 内存版资产写入桩，模拟事务内审计回调与失败回滚
type stubHostOpsAssetStore struct {
	mu      sync.Mutex
	applied []appliedAssetPatch
	changed []string
	err     error
}

// ApplyAssetPatch 模拟资产补丁与事务内审计；审计回调失败或预置错误时不记录 applied
func (s *stubHostOpsAssetStore) ApplyAssetPatch(ctx context.Context, hostID uuid.UUID, patch cmdb.AssetPatch, actor *uuid.UUID, auditFn cmdb.AssetAuditFunc) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	changed := s.changed
	if changed == nil {
		changed = make([]string, 0, len(patch.Int))
		for k := range patch.Int {
			changed = append(changed, k)
		}
		sort.Strings(changed)
	}
	if auditFn != nil {
		if err := auditFn(ctx, nil, changed); err != nil {
			return err
		}
	}
	s.applied = append(s.applied, appliedAssetPatch{hostID: hostID, patch: patch, actor: actor})
	return nil
}

// newBatchCollectFixture 构造含一个在线节点与默认成功采集响应的批量采集测试环境
func newBatchCollectFixture() (uuid.UUID, *stubHostOpsStore, *stubHostOpsAssetStore, *stubHostOpsPeer, *fakeHostOpsAuditor, *HostOps) {
	nodeID := uuid.New()
	store := &stubHostOpsStore{
		nodes:        []inventory.Node{{ID: nodeID, Name: "node-1"}},
		hosts:        map[uuid.UUID]inventory.Host{},
		accounts:     map[string]inventory.HostAccount{},
		accountErrs:  map[string]error{},
		hostAccounts: map[uuid.UUID][]inventory.HostAccount{},
		grants:       map[uuid.UUID][]rbac.Grant{},
	}
	eight, mem, disk := 8, 8192, 100
	peer := &stubHostOpsPeer{resp: collectOKResponse("h", "linux", &eight, &mem, &disk)}
	peers := &stubHostOpsPeers{peers: map[uuid.UUID]*stubHostOpsPeer{nodeID: peer}}
	assetStore := &stubHostOpsAssetStore{}
	auditor := &fakeHostOpsAuditor{}
	return nodeID, store, assetStore, peer, auditor, NewHostOps(store, assetStore, peers, auditor)
}

// addBatchCollectHost 预置一台已固定指纹并配置指定别名的完整主机与账户
func addBatchCollectHost(store *stubHostOpsStore, nodeID uuid.UUID, alias, username string, ciphertext []byte) (inventory.Host, inventory.HostAccount) {
	hostID := uuid.New()
	host := inventory.Host{
		ID:         hostID,
		NodeID:     nodeID,
		Name:       "host-" + hostID.String()[:8],
		Address:    "192.168.80.10",
		Port:       22,
		OS:         "linux",
		SSHHostKey: batchTestFingerprint(),
	}
	account := inventory.HostAccount{
		HostID:               hostID,
		Alias:                alias,
		Username:             username,
		AuthType:             "password",
		CredentialCiphertext: ciphertext,
	}
	store.hosts[hostID] = host
	store.accounts[hostID.String()+"/"+alias] = account
	return host, account
}

// doBatchCollect 直接调用批量采集 handler 并注入用户，绕过需数据库的会话中间件
func doBatchCollect(h http.HandlerFunc, user auth.User, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/hosts/batch-collect-info", strings.NewReader(body))
	if user.ID != uuid.Nil {
		req = req.WithContext(withUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// batchCollectBody 构造批量采集请求体，account 为空时不提交该字段
func batchCollectBody(hostIDs []string, account string) string {
	payload := map[string]any{"host_ids": hostIDs}
	if account != "" {
		payload["account"] = account
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// batchCollectResponseOf 断言 200 并解析批量采集响应
func batchCollectResponseOf(t *testing.T, rec *httptest.ResponseRecorder) hostBatchCollectResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("批量采集状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var resp hostBatchCollectResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析批量采集响应失败: %v，响应 %s", err, rec.Body.String())
	}
	return resp
}

// TestBatchCollectHostInfoRequiresAuth 验证未登录请求返回 401 且无任何副作用
func TestBatchCollectHostInfoRequiresAuth(t *testing.T) {
	_, _, assetStore, peer, auditor, h := newBatchCollectFixture()
	rec := doBatchCollect(h.batchCollectHostInfo, auth.User{}, batchCollectBody([]string{uuid.New().String()}, "root"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录状态码 = %d, 期望 401，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.calls != 0 {
		t.Fatalf("未登录不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("未登录不应写审计，实际 %d 条", len(auditor.entries))
	}
	if len(assetStore.applied) != 0 {
		t.Fatalf("未登录不应写资产，实际 %d 条", len(assetStore.applied))
	}
}

// TestBatchCollectHostInfoValidatesInput 验证空列表、超上限、非法 UUID 与重复 ID 均整体返回 400
func TestBatchCollectHostInfoValidatesInput(t *testing.T) {
	_, _, assetStore, peer, auditor, h := newBatchCollectFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	tooMany := make([]string, hostBatchCollectMaxHosts+1)
	for i := range tooMany {
		tooMany[i] = uuid.New().String()
	}
	dupID := uuid.New().String()
	badBodies := map[string]string{
		"空 host_ids": batchCollectBody([]string{}, ""),
		"缺 host_ids": `{}`,
		"超过上限":       batchCollectBody(tooMany, ""),
		"非法 UUID":    batchCollectBody([]string{"not-a-uuid"}, ""),
		"重复 ID":      batchCollectBody([]string{dupID, dupID}, ""),
	}
	for name, body := range badBodies {
		rec := doBatchCollect(h.batchCollectHostInfo, admin, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 状态码 = %d, 期望 400，响应 %s", name, rec.Code, rec.Body.String())
		}
	}
	if peer.calls != 0 {
		t.Fatalf("非法请求不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("非法请求不应写审计，实际 %d 条", len(auditor.entries))
	}
	if len(assetStore.applied) != 0 {
		t.Fatalf("非法请求不应写资产，实际 %d 条", len(assetStore.applied))
	}
}

// TestBatchCollectHostInfoPermissionPerHost 验证逐台按主机范围判定权限，越权主机不发帧不写审计
func TestBatchCollectHostInfoPermissionPerHost(t *testing.T) {
	nodeID, store, assetStore, peer, auditor, h := newBatchCollectFixture()
	hostA, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-a"))
	hostB, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-b"))
	userID := uuid.New()
	store.grants[userID] = []rbac.Grant{
		newStubGrant(userID, []rbac.Action{rbac.ActionCMDBManage}, "host", []uuid.UUID{hostA.ID}),
	}

	rec := doBatchCollect(h.batchCollectHostInfo, auth.User{ID: userID},
		batchCollectBody([]string{hostA.ID.String(), hostB.ID.String()}, "root"))
	resp := batchCollectResponseOf(t, rec)
	if resp.Updated != 1 || resp.Failed != 1 || len(resp.Results) != 2 {
		t.Fatalf("汇总不符合预期: %+v，响应 %s", resp, rec.Body.String())
	}
	if resp.Results[0].HostID != hostA.ID.String() || resp.Results[0].Status != "updated" {
		t.Fatalf("hostA 结果不符合预期: %+v", resp.Results[0])
	}
	if resp.Results[1].HostID != hostB.ID.String() || resp.Results[1].Status != "failed" ||
		resp.Results[1].Error != "无权限" {
		t.Fatalf("hostB 结果不符合预期: %+v", resp.Results[1])
	}
	if peer.calls != 1 {
		t.Fatalf("无权限主机不应发帧，发帧次数 = %d, 期望 1", peer.calls)
	}
	if len(assetStore.applied) != 1 || assetStore.applied[0].hostID != hostA.ID {
		t.Fatalf("仅 hostA 应写资产，实际 %+v", assetStore.applied)
	}
	if len(auditor.entries) != 2 {
		t.Fatalf("审计条数 = %d, 期望 2", len(auditor.entries))
	}
	for _, entry := range auditor.entries {
		if entry.TargetID != hostA.ID.String() {
			t.Fatalf("越权主机不应写审计: %+v", entry)
		}
		if entry.Action != "cmdb.collect" && entry.Action != "cmdb.update" {
			t.Fatalf("审计动作不符合预期: %+v", entry)
		}
	}
}

// TestBatchCollectHostInfoAccountResolution 验证默认单账户二次读取完整账户、多账户/无账户/显式别名与读取失败映射
func TestBatchCollectHostInfoAccountResolution(t *testing.T) {
	nodeID, store, assetStore, peer, auditor, h := newBatchCollectFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	reset := func() {
		peer.calls = 0
		peer.gotEnv = tunnel.Envelope{}
		auditor.entries = nil
		assetStore.applied = nil
	}

	// 单账户未带 account：列表仅返回元信息，必须再调用 GetHostAccount 取完整账户
	hostSingle, fullSingle := addBatchCollectHost(store, nodeID, "ops", "deploy", []byte("cipher-ops"))
	store.hostAccounts[hostSingle.ID] = []inventory.HostAccount{{HostID: hostSingle.ID, Alias: "ops"}}
	resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostSingle.ID.String()}, "")))
	if resp.Updated != 1 || resp.Results[0].Status != "updated" {
		t.Fatalf("单账户解析结果不符合预期: %+v", resp)
	}
	if peer.calls != 1 || peer.gotEnv.Type != tunnel.TypeHostCollect {
		t.Fatalf("单账户解析应发 1 次 host_collect 帧，实际调用 %d 次类型 %q", peer.calls, peer.gotEnv.Type)
	}
	var payload tunnel.HostCollectRequest
	if err := json.Unmarshal(peer.gotEnv.Payload, &payload); err != nil {
		t.Fatalf("解析采集帧载荷失败: %v", err)
	}
	if payload.Username != "deploy" ||
		payload.CiphertextB64 != base64.StdEncoding.EncodeToString(fullSingle.CredentialCiphertext) {
		t.Fatalf("采集帧应使用 GetHostAccount 返回的完整账户: %+v", payload)
	}
	if len(auditor.entries) != 2 {
		t.Fatalf("成功采集审计条数 = %d, 期望 2", len(auditor.entries))
	}
	var collectDetail map[string]any
	detailJSON, _ := json.Marshal(auditor.entries[0].Detail)
	json.Unmarshal(detailJSON, &collectDetail)
	if auditor.entries[0].Action != "cmdb.collect" || collectDetail["account_alias"] != "ops" {
		t.Fatalf("采集审计 detail 不符合预期: %s", detailJSON)
	}

	// GetHostAccount 读取失败映射为 读取账户失败，且不发帧、不写审计、不写资产
	store.accountErrs[hostSingle.ID.String()+"/ops"] = errors.New("db down")
	reset()
	resp = batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostSingle.ID.String()}, "")))
	if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "读取账户失败" {
		t.Fatalf("读取账户失败结果不符合预期: %+v", resp)
	}
	if peer.calls != 0 || len(auditor.entries) != 0 || len(assetStore.applied) != 0 {
		t.Fatalf("读取账户失败不应发帧/写审计/写资产: peer=%d audit=%d asset=%d",
			peer.calls, len(auditor.entries), len(assetStore.applied))
	}
	delete(store.accountErrs, hostSingle.ID.String()+"/ops")

	// 多账户未带 account → 指定别名提示
	hostMulti, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-multi"))
	store.accounts[hostMulti.ID.String()+"/ops"] = inventory.HostAccount{
		HostID: hostMulti.ID, Alias: "ops", Username: "ops", AuthType: "password",
	}
	store.hostAccounts[hostMulti.ID] = []inventory.HostAccount{
		{HostID: hostMulti.ID, Alias: "root"},
		{HostID: hostMulti.ID, Alias: "ops"},
	}
	reset()
	resp = batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostMulti.ID.String()}, "")))
	if resp.Failed != 1 || resp.Results[0].Error != "存在多个账户，请指定账户别名" {
		t.Fatalf("多账户结果不符合预期: %+v", resp)
	}
	if peer.calls != 0 || len(auditor.entries) != 0 || len(assetStore.applied) != 0 {
		t.Fatalf("多账户未指定不应发帧/写审计/写资产: peer=%d audit=%d asset=%d",
			peer.calls, len(auditor.entries), len(assetStore.applied))
	}

	// 无账户 → 主机未配置账户
	hostNoneID := uuid.New()
	store.hosts[hostNoneID] = inventory.Host{
		ID: hostNoneID, NodeID: nodeID, Name: "host-none", Address: "192.168.80.20",
		Port: 22, OS: "linux", SSHHostKey: batchTestFingerprint(),
	}
	store.hostAccounts[hostNoneID] = []inventory.HostAccount{}
	reset()
	resp = batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostNoneID.String()}, "")))
	if resp.Failed != 1 || resp.Results[0].Error != "主机未配置账户" {
		t.Fatalf("无账户结果不符合预期: %+v", resp)
	}
	if peer.calls != 0 || len(auditor.entries) != 0 || len(assetStore.applied) != 0 {
		t.Fatalf("无账户不应发帧/写审计/写资产: peer=%d audit=%d asset=%d",
			peer.calls, len(auditor.entries), len(assetStore.applied))
	}

	// 显式指定存在别名 → 成功
	hostReq, acctReq := addBatchCollectHost(store, nodeID, "ops", "deploy2", []byte("cipher-req"))
	reset()
	resp = batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostReq.ID.String()}, "ops")))
	if resp.Updated != 1 || resp.Results[0].Status != "updated" {
		t.Fatalf("显式别名结果不符合预期: %+v", resp)
	}
	if peer.calls != 1 {
		t.Fatalf("显式别名发帧次数 = %d, 期望 1", peer.calls)
	}
	payload = tunnel.HostCollectRequest{}
	if err := json.Unmarshal(peer.gotEnv.Payload, &payload); err != nil {
		t.Fatalf("解析采集帧载荷失败: %v", err)
	}
	if payload.Username != acctReq.Username ||
		payload.CiphertextB64 != base64.StdEncoding.EncodeToString(acctReq.CredentialCiphertext) {
		t.Fatalf("显式别名帧载荷不符合预期: %+v", payload)
	}

	// 显式指定不存在别名 → 账户不存在
	reset()
	resp = batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{hostReq.ID.String()}, "missing")))
	if resp.Failed != 1 || resp.Results[0].Error != "账户不存在" {
		t.Fatalf("不存在别名结果不符合预期: %+v", resp)
	}
	if peer.calls != 0 || len(auditor.entries) != 0 || len(assetStore.applied) != 0 {
		t.Fatalf("不存在别名不应发帧/写审计/写资产: peer=%d audit=%d asset=%d",
			peer.calls, len(auditor.entries), len(assetStore.applied))
	}
}

// TestBatchCollectHostInfoSkipsInvalidHosts 验证归档、缺指纹、节点离线与不存在主机均逐台失败且不影响正常主机
func TestBatchCollectHostInfoSkipsInvalidHosts(t *testing.T) {
	nodeID, store, assetStore, peer, auditor, h := newBatchCollectFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	archivedHost, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-archived"))
	now := time.Now()
	archivedHost.ArchivedAt = &now
	store.hosts[archivedHost.ID] = archivedHost
	noKeyHost, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-nokey"))
	noKeyHost.SSHHostKey = ""
	store.hosts[noKeyHost.ID] = noKeyHost
	offlineHost, _ := addBatchCollectHost(store, uuid.New(), "root", "root", []byte("cipher-offline"))
	goodHost, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-good"))
	missingID := uuid.New()

	ids := []string{
		archivedHost.ID.String(),
		noKeyHost.ID.String(),
		offlineHost.ID.String(),
		missingID.String(),
		goodHost.ID.String(),
	}
	resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody(ids, "root")))
	if resp.Updated != 1 || resp.Failed != 4 || len(resp.Results) != len(ids) {
		t.Fatalf("汇总不符合预期: %+v", resp)
	}
	wantErrs := []string{
		"主机已归档",
		"主机尚未固定 SSH 指纹，请先保存指纹或通过扫描创建主机",
		"节点不在线",
		"主机不存在",
		"",
	}
	for i, id := range ids {
		if resp.Results[i].HostID != id {
			t.Fatalf("results[%d] host_id = %q, 期望 %q", i, resp.Results[i].HostID, id)
		}
		if wantErrs[i] == "" {
			if resp.Results[i].Status != "updated" {
				t.Fatalf("正常主机结果不符合预期: %+v", resp.Results[i])
			}
			continue
		}
		if resp.Results[i].Status != "failed" || resp.Results[i].Error != wantErrs[i] {
			t.Fatalf("results[%d] 期望 failed/%q, 实际 %+v", i, wantErrs[i], resp.Results[i])
		}
	}
	if peer.calls != 1 {
		t.Fatalf("仅正常主机应发帧，发帧次数 = %d, 期望 1", peer.calls)
	}
	if len(assetStore.applied) != 1 || assetStore.applied[0].hostID != goodHost.ID {
		t.Fatalf("仅正常主机应写资产，实际 %+v", assetStore.applied)
	}
	if len(auditor.entries) != 2 {
		t.Fatalf("仅正常主机应写 2 条审计，实际 %d 条", len(auditor.entries))
	}
	for _, entry := range auditor.entries {
		if entry.TargetID != goodHost.ID.String() {
			t.Fatalf("异常主机不应写审计: %+v", entry)
		}
	}
}

// TestBatchCollectHostInfoSuccessWritesAssetsAndAudit 验证成功采集仅写非空数值字段、结果顺序、帧载荷与审计内容
func TestBatchCollectHostInfoSuccessWritesAssetsAndAudit(t *testing.T) {
	nodeID, store, assetStore, peer, auditor, h := newBatchCollectFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	host1, acct1 := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-one"))
	host1.Address = "192.168.81.1"
	store.hosts[host1.ID] = host1
	host2, acct2 := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-two"))
	host2.Address = "192.168.81.2"
	store.hosts[host2.ID] = host2

	eight, disk := 8, 200
	peer.resp = collectOKResponse("h", "linux", &eight, nil, &disk)
	ids := []string{host2.ID.String(), host1.ID.String()}
	rec := doBatchCollect(h.batchCollectHostInfo, admin, batchCollectBody(ids, "root"))
	resp := batchCollectResponseOf(t, rec)
	if resp.Updated != 2 || resp.Failed != 0 || resp.Results == nil || len(resp.Results) != 2 {
		t.Fatalf("汇总不符合预期: %+v", resp)
	}
	wantFields := []string{"cpu_cores", "disk_gb"}
	for i, id := range ids {
		item := resp.Results[i]
		if item.HostID != id || item.Status != "updated" || item.Error != "" {
			t.Fatalf("results[%d] 不符合预期: %+v", i, item)
		}
		if strings.Join(item.Fields, ",") != strings.Join(wantFields, ",") {
			t.Fatalf("results[%d] fields = %v, 期望 %v", i, item.Fields, wantFields)
		}
	}
	for _, forbidden := range []string{
		base64.StdEncoding.EncodeToString(acct1.CredentialCiphertext),
		base64.StdEncoding.EncodeToString(acct2.CredentialCiphertext),
		"cipher-one", "cipher-two",
	} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("响应不应包含密文 %q: %s", forbidden, rec.Body.String())
		}
	}

	if len(assetStore.applied) != 2 {
		t.Fatalf("资产写入次数 = %d, 期望 2", len(assetStore.applied))
	}
	byHost := map[uuid.UUID]appliedAssetPatch{}
	for _, ap := range assetStore.applied {
		byHost[ap.hostID] = ap
		if ap.actor == nil || *ap.actor != admin.ID {
			t.Fatalf("资产补丁 actor 不符合预期: %+v", ap.actor)
		}
		if ap.patch.Int["cpu_cores"] == nil || *ap.patch.Int["cpu_cores"] != 8 ||
			ap.patch.Int["disk_gb"] == nil || *ap.patch.Int["disk_gb"] != 200 {
			t.Fatalf("主机 %s 补丁数值不符合预期: %+v", ap.hostID, ap.patch.Int)
		}
		if _, ok := ap.patch.Int["mem_mb"]; ok || len(ap.patch.Int) != 2 {
			t.Fatalf("补丁应仅含 cpu_cores 与 disk_gb: %+v", ap.patch.Int)
		}
		if ap.patch.Text == nil || len(ap.patch.Text) != 0 {
			t.Fatalf("Text 应为空 map: %#v", ap.patch.Text)
		}
		if ap.patch.Custom == nil || len(ap.patch.Custom) != 0 {
			t.Fatalf("Custom 应为空 map: %#v", ap.patch.Custom)
		}
	}
	for _, id := range []uuid.UUID{host1.ID, host2.ID} {
		if _, ok := byHost[id]; !ok {
			t.Fatalf("缺少主机 %s 的资产写入", id)
		}
	}

	// 审计：每台 cmdb.collect 与 cmdb.update 各一条，detail 不含密文
	if len(auditor.entries) != 4 {
		t.Fatalf("审计条数 = %d, 期望 4", len(auditor.entries))
	}
	auditByKey := map[string]audit.Entry{}
	for _, entry := range auditor.entries {
		if entry.ActorID == nil || *entry.ActorID != admin.ID {
			t.Fatalf("审计 actor 不符合预期: %+v", entry.ActorID)
		}
		auditByKey[entry.TargetID+"|"+entry.Action] = entry
		detailJSON, err := json.Marshal(entry.Detail)
		if err != nil {
			t.Fatalf("序列化审计 detail 失败: %v", err)
		}
		detailText := string(detailJSON)
		for _, forbidden := range []string{
			"cipher-one", "cipher-two",
			base64.StdEncoding.EncodeToString(acct1.CredentialCiphertext),
			base64.StdEncoding.EncodeToString(acct2.CredentialCiphertext),
		} {
			if strings.Contains(detailText, forbidden) {
				t.Fatalf("审计 detail 不应包含 %q: %s", forbidden, detailText)
			}
		}
	}
	for _, id := range []string{host1.ID.String(), host2.ID.String()} {
		collectEntry, ok := auditByKey[id+"|cmdb.collect"]
		if !ok {
			t.Fatalf("缺少主机 %s 的 cmdb.collect 审计", id)
		}
		collectJSON, _ := json.Marshal(collectEntry.Detail)
		var collectDetail map[string]any
		json.Unmarshal(collectJSON, &collectDetail)
		if collectDetail["host_id"] != id || collectDetail["account_alias"] != "root" {
			t.Fatalf("cmdb.collect detail 不符合预期: %s", collectJSON)
		}
		updateEntry, ok := auditByKey[id+"|cmdb.update"]
		if !ok {
			t.Fatalf("缺少主机 %s 的 cmdb.update 审计", id)
		}
		updateJSON, _ := json.Marshal(updateEntry.Detail)
		var updateDetail struct {
			HostID string   `json:"host_id"`
			Fields []string `json:"fields"`
		}
		if err := json.Unmarshal(updateJSON, &updateDetail); err != nil {
			t.Fatalf("解析 cmdb.update detail 失败: %v", err)
		}
		if updateDetail.HostID != id || strings.Join(updateDetail.Fields, ",") != "cpu_cores,disk_gb" {
			t.Fatalf("cmdb.update detail 不符合预期: %s", updateJSON)
		}
	}

	// 帧类型、载荷与等待超时
	if peer.gotEnv.Type != tunnel.TypeHostCollect {
		t.Fatalf("帧类型 = %q, 期望 %q", peer.gotEnv.Type, tunnel.TypeHostCollect)
	}
	var payload tunnel.HostCollectRequest
	if err := json.Unmarshal(peer.gotEnv.Payload, &payload); err != nil {
		t.Fatalf("解析采集帧载荷失败: %v", err)
	}
	var matchedHost inventory.Host
	var matchedAcct inventory.HostAccount
	switch payload.Address {
	case host1.Address:
		matchedHost, matchedAcct = host1, acct1
	case host2.Address:
		matchedHost, matchedAcct = host2, acct2
	default:
		t.Fatalf("采集帧 Address 不符合预期: %+v", payload)
	}
	if payload.Username != matchedAcct.Username ||
		payload.CiphertextB64 != base64.StdEncoding.EncodeToString(matchedAcct.CredentialCiphertext) ||
		payload.HostKeyFP != matchedHost.SSHHostKey ||
		payload.TimeoutMS != tunnel.HostCollectTimeoutMS {
		t.Fatalf("采集帧载荷不符合预期: %+v", payload)
	}
	if peer.lastTimeout != hostCollectWaitTimeout {
		t.Fatalf("等待超时 = %v, 期望 %v", peer.lastTimeout, hostCollectWaitTimeout)
	}
}

// TestBatchCollectHostInfoPartialFailureAndTimeout 验证部分失败保序、超时映射以及未知节点错误不透传
func TestBatchCollectHostInfoPartialFailureAndTimeout(t *testing.T) {
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}

	t.Run("部分失败", func(t *testing.T) {
		nodeA, nodeB := uuid.New(), uuid.New()
		store := &stubHostOpsStore{
			nodes:        []inventory.Node{{ID: nodeA, Name: "nodeA"}, {ID: nodeB, Name: "nodeB"}},
			hosts:        map[uuid.UUID]inventory.Host{},
			accounts:     map[string]inventory.HostAccount{},
			accountErrs:  map[string]error{},
			hostAccounts: map[uuid.UUID][]inventory.HostAccount{},
			grants:       map[uuid.UUID][]rbac.Grant{},
		}
		eight, mem, disk := 8, 8192, 100
		peerA := &stubHostOpsPeer{resp: tunnel.Envelope{
			Type:    tunnel.TypeHostCollectResult,
			Payload: json.RawMessage(`{"status":"failed","error":"主机密钥指纹不匹配"}`),
		}}
		peerB := &stubHostOpsPeer{resp: collectOKResponse("h", "linux", &eight, &mem, &disk)}
		peers := &stubHostOpsPeers{peers: map[uuid.UUID]*stubHostOpsPeer{nodeA: peerA, nodeB: peerB}}
		assetStore := &stubHostOpsAssetStore{}
		auditor := &fakeHostOpsAuditor{}
		h := NewHostOps(store, assetStore, peers, auditor)
		hostA, _ := addBatchCollectHost(store, nodeA, "root", "root", []byte("cipher-a"))
		hostB, _ := addBatchCollectHost(store, nodeB, "root", "root", []byte("cipher-b"))

		resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
			batchCollectBody([]string{hostA.ID.String(), hostB.ID.String()}, "root")))
		if resp.Updated != 1 || resp.Failed != 1 || len(resp.Results) != 2 {
			t.Fatalf("汇总不符合预期: %+v", resp)
		}
		if resp.Results[0].HostID != hostA.ID.String() || resp.Results[0].Status != "failed" ||
			resp.Results[0].Error != "主机密钥指纹不匹配" {
			t.Fatalf("results[0] 不符合预期: %+v", resp.Results[0])
		}
		if resp.Results[1].HostID != hostB.ID.String() || resp.Results[1].Status != "updated" {
			t.Fatalf("results[1] 不符合预期: %+v", resp.Results[1])
		}
		if peerA.calls != 1 || peerB.calls != 1 {
			t.Fatalf("节点调用次数不符合预期: peerA=%d peerB=%d", peerA.calls, peerB.calls)
		}
		if len(assetStore.applied) != 1 || assetStore.applied[0].hostID != hostB.ID {
			t.Fatalf("仅 hostB 应写资产，实际 %+v", assetStore.applied)
		}
	})

	t.Run("超时", func(t *testing.T) {
		nodeID, store, assetStore, peer, _, h := newBatchCollectFixture()
		host, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-timeout"))
		peer.resp = tunnel.Envelope{}
		peer.err = context.DeadlineExceeded
		resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
			batchCollectBody([]string{host.ID.String()}, "root")))
		if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "采集超时" {
			t.Fatalf("超时结果不符合预期: %+v", resp)
		}
		if len(assetStore.applied) != 0 {
			t.Fatalf("超时不应写资产，实际 %+v", assetStore.applied)
		}
	})

	t.Run("未知节点错误不透传", func(t *testing.T) {
		nodeID, store, assetStore, peer, auditor, h := newBatchCollectFixture()
		host, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-unknown"))
		peer.resp = tunnel.Envelope{
			Type:    tunnel.TypeHostCollectResult,
			Payload: json.RawMessage(`{"status":"failed","error":"secret-internal-detail"}`),
		}
		rec := doBatchCollect(h.batchCollectHostInfo, admin, batchCollectBody([]string{host.ID.String()}, "root"))
		resp := batchCollectResponseOf(t, rec)
		if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "采集主机信息失败" {
			t.Fatalf("未知错误结果不符合预期: %+v", resp)
		}
		if strings.Contains(rec.Body.String(), "secret-internal-detail") {
			t.Fatalf("响应不应透传未知节点错误: %s", rec.Body.String())
		}
		for _, entry := range auditor.entries {
			detailJSON, _ := json.Marshal(entry.Detail)
			if strings.Contains(string(detailJSON), "secret-internal-detail") {
				t.Fatalf("审计 detail 不应包含未知节点错误: %s", detailJSON)
			}
		}
		if len(assetStore.applied) != 0 {
			t.Fatalf("失败不应写资产，实际 %+v", assetStore.applied)
		}
	})
}

// TestBatchCollectHostInfoAuditFailClosed 验证采集审计失败中止发帧、资产事务内审计失败整笔回滚
func TestBatchCollectHostInfoAuditFailClosed(t *testing.T) {
	nodeID, store, assetStore, peer, _, _ := newBatchCollectFixture()
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}
	host, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-audit"))
	peers := &stubHostOpsPeers{peers: map[uuid.UUID]*stubHostOpsPeer{nodeID: peer}}

	// cmdb.collect 审计失败 → 审计失败且不发帧不写资产
	auditorAllFail := &fakeHostOpsAuditor{fail: errors.New("down")}
	h := NewHostOps(store, assetStore, peers, auditorAllFail)
	resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
		batchCollectBody([]string{host.ID.String()}, "root")))
	if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "审计失败" {
		t.Fatalf("采集审计失败结果不符合预期: %+v", resp)
	}
	if peer.calls != 0 {
		t.Fatalf("审计失败不应发帧，实际发帧 %d 次", peer.calls)
	}
	if len(assetStore.applied) != 0 {
		t.Fatalf("审计失败不应写资产，实际 %d 条", len(assetStore.applied))
	}

	// cmdb.update 审计失败 → 写入资产失败且桩按事务回滚不记录 applied
	auditorUpdateFail := &fakeHostOpsAuditor{fail: errors.New("down"), failAction: "cmdb.update"}
	h2 := NewHostOps(store, assetStore, peers, auditorUpdateFail)
	resp = batchCollectResponseOf(t, doBatchCollect(h2.batchCollectHostInfo, admin,
		batchCollectBody([]string{host.ID.String()}, "root")))
	if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "写入资产失败" {
		t.Fatalf("资产审计失败结果不符合预期: %+v", resp)
	}
	if len(assetStore.applied) != 0 {
		t.Fatalf("资产审计失败应回滚，applied = %+v", assetStore.applied)
	}
	if peer.calls != 1 {
		t.Fatalf("资产审计失败前应完成 1 次采集，实际发帧 %d 次", peer.calls)
	}
	if len(auditorUpdateFail.entries) != 1 || auditorUpdateFail.entries[0].Action != "cmdb.collect" {
		t.Fatalf("应仅记录 cmdb.collect 审计: %+v", auditorUpdateFail.entries)
	}
}

// TestBatchCollectHostInfoNoFieldsOrStoreError 验证无可写字段与资产存储报错的失败映射
func TestBatchCollectHostInfoNoFieldsOrStoreError(t *testing.T) {
	admin := auth.User{ID: uuid.New(), IsPlatformAdmin: true}

	t.Run("无可写入字段", func(t *testing.T) {
		nodeID, store, assetStore, peer, _, h := newBatchCollectFixture()
		host, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-empty"))
		peer.resp = collectOKResponse("h", "linux", nil, nil, nil)
		resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
			batchCollectBody([]string{host.ID.String()}, "root")))
		if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "未采集到可写入字段" {
			t.Fatalf("无可写字段结果不符合预期: %+v", resp)
		}
		if len(assetStore.applied) != 0 {
			t.Fatalf("无可写字段不应调用资产写入，实际 %+v", assetStore.applied)
		}
	})

	t.Run("资产存储报错", func(t *testing.T) {
		nodeID, store, assetStore, _, _, h := newBatchCollectFixture()
		host, _ := addBatchCollectHost(store, nodeID, "root", "root", []byte("cipher-store-err"))
		assetStore.err = errors.New("db down")
		resp := batchCollectResponseOf(t, doBatchCollect(h.batchCollectHostInfo, admin,
			batchCollectBody([]string{host.ID.String()}, "root")))
		if resp.Failed != 1 || resp.Results[0].Status != "failed" || resp.Results[0].Error != "写入资产失败" {
			t.Fatalf("资产存储报错结果不符合预期: %+v", resp)
		}
		if len(assetStore.applied) != 0 {
			t.Fatalf("资产存储报错不应记录 applied，实际 %+v", assetStore.applied)
		}
	})
}
