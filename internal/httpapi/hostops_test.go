// 文件名: hostops_test.go
// 描述: 主机扫描接口单元测试：全局授权门禁、入参校验、帧载荷透传、审计 fail-closed 与节点错误映射
// 作者: 江超欢
// 创建日期: 2026-12-17
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// stubHostOpsStore 内存版 HostOps 存储，覆盖扫描、批量创建与采集所需全部接口
type stubHostOpsStore struct {
	nodes    []inventory.Node
	hosts    map[uuid.UUID]inventory.Host
	accounts map[string]inventory.HostAccount
	grants   map[uuid.UUID][]rbac.Grant
	created  []inventory.Host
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
	a, ok := s.accounts[hostID.String()+"/"+alias]
	if !ok {
		return inventory.HostAccount{}, inventory.ErrNotFound
	}
	return a, nil
}

// ListGrantsForUser 返回预置授权
func (s *stubHostOpsStore) ListGrantsForUser(_ context.Context, userID uuid.UUID) ([]rbac.Grant, error) {
	return s.grants[userID], nil
}

// CreateHostWithAccount 记录创建的主机并在提供回调时调用审计回调
func (s *stubHostOpsStore) CreateHostWithAccount(ctx context.Context, h inventory.Host, _ inventory.HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error) {
	if auditFn != nil {
		if err := auditFn(ctx, nil); err != nil {
			return inventory.Host{}, err
		}
	}
	s.created = append(s.created, h)
	return h, nil
}

// stubHostOpsPeer 记录收到的帧并返回预置响应或错误
type stubHostOpsPeer struct {
	calls       int
	gotEnv      tunnel.Envelope
	lastTimeout time.Duration
	resp        tunnel.Envelope
	err         error
}

// Request 记录请求帧、超时并返回预置结果
func (p *stubHostOpsPeer) Request(_ context.Context, env tunnel.Envelope, timeout time.Duration) (tunnel.Envelope, error) {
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
	entries []audit.Entry
	fail    error
}

// Log 记录审计条目；设置了失败错误时直接返回
func (a *fakeHostOpsAuditor) Log(_ context.Context, e audit.Entry) error {
	if a.fail != nil {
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
	return nodeID, store, peer, auditor, NewHostOps(store, peers, auditor)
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

	rec := doHostScan(h.scanHosts, admin, scanTestBody(nodeID, "192.168.1.1-2", 2222, "root", ciphertext))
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
