// 文件名: sftp_test.go
// 描述: SFTP 编排测试：节点上报大小偏小时仍按实际收到的字节执行单文件上限
// 作者: 江超欢
// 创建日期: 2026-12-11
package sftp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// streamPeer 模拟持续返回分块的节点；上报 Size 固定为 10 字节
type streamPeer struct {
	mu     sync.Mutex
	closes int
	// chunks 已返回的下载分块数，达到上限后带 eof，避免测试无限循环
	chunks int
	subs   []chan tunnel.Envelope

	// openedHostKey 非空时随 sftp_ok 回传 observed_host_key
	openedHostKey string
	// openHostKeyFPs 记录收到的 sftp_open 载荷里的 host_key_fp
	openHostKeyFPs []string
}

// Subscribe 登记会话订阅
func (p *streamPeer) Subscribe(string) (<-chan tunnel.Envelope, func()) {
	ch := make(chan tunnel.Envelope, 8)
	p.mu.Lock()
	p.subs = append(p.subs, ch)
	p.mu.Unlock()
	return ch, func() {}
}

// Send 按帧类型回复；下载永远返回 512 字节且不 eof
func (p *streamPeer) Send(env tunnel.Envelope) error {
	switch env.Type {
	case tunnel.TypeSFTPClose:
		p.mu.Lock()
		p.closes++
		p.mu.Unlock()
	case tunnel.TypeSFTPOpen:
		var req tunnel.SFTPOpenPayload
		_ = json.Unmarshal(env.Payload, &req)
		p.mu.Lock()
		p.openHostKeyFPs = append(p.openHostKeyFPs, req.HostKeyFP)
		openedKey := p.openedHostKey
		p.mu.Unlock()
		ok := tunnel.Envelope{Type: tunnel.TypeSFTPOK, ID: env.ID, SessionID: env.SessionID}
		if openedKey != "" {
			raw, _ := json.Marshal(tunnel.SFTPOKPayload{ObservedHostKey: openedKey})
			ok.Payload = raw
		}
		p.reply(ok)
	case tunnel.TypeSFTPList:
		raw, _ := json.Marshal(tunnel.SFTPListResult{Entries: []tunnel.SFTPEntry{}})
		p.reply(tunnel.Envelope{Type: tunnel.TypeSFTPListResult, ID: env.ID, SessionID: env.SessionID, Payload: raw})
	case tunnel.TypeSFTPDownload:
		p.mu.Lock()
		eof := p.chunks >= 3
		p.chunks++
		p.mu.Unlock()
		data := make([]byte, 512)
		payload, _ := json.Marshal(tunnel.SFTPDownloadChunk{
			DataB64: base64.StdEncoding.EncodeToString(data),
			EOF:     eof,
			Size:    10,
		})
		p.reply(tunnel.Envelope{Type: tunnel.TypeSFTPDownloadChunk, ID: env.ID, SessionID: env.SessionID, Payload: payload})
	}
	return nil
}

// reply 把回复投递到订阅通道
func (p *streamPeer) reply(env tunnel.Envelope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ch := range p.subs {
		ch <- env
	}
}

// closeCount 返回收到的 sftp_close 数
func (p *streamPeer) closeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closes
}

// openKeyFPs 返回收到的 sftp_open host_key_fp 副本
func (p *streamPeer) openKeyFPs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.openHostKeyFPs...)
}

// stubHosts 固定返回一台主机与账户
type stubHosts struct {
	host    inventory.Host
	account inventory.HostAccount

	mu        sync.Mutex
	setKeys   []string
	setKeyErr error
}

// PinHostKey 记录 TOFU 写回的指纹；setKeyErr 非空时模拟写库失败
func (s *stubHosts) PinHostKey(_ context.Context, _ uuid.UUID, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setKeyErr != nil {
		return s.setKeyErr
	}
	s.setKeys = append(s.setKeys, fingerprint)
	return nil
}

// keyWrites 返回已记录的 TOFU 写回指纹副本
func (s *stubHosts) keyWrites() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.setKeys...)
}

// GetHost 返回预置主机
func (s *stubHosts) GetHost(context.Context, uuid.UUID) (inventory.Host, error) {
	return s.host, nil
}

// GetHostAccount 返回预置账户
func (s *stubHosts) GetHostAccount(context.Context, uuid.UUID, string) (inventory.HostAccount, error) {
	return s.account, nil
}

// ListGrantsForUser 平台管理员走短路，不需要授权
func (s *stubHosts) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return nil, nil
}

// stubPeers 固定返回一个节点
type stubPeers struct {
	peer Peer
}

// Peer 返回预置节点
func (s stubPeers) Peer(uuid.UUID) (Peer, bool) {
	return s.peer, true
}

// stubAuditor 丢弃审计
type stubAuditor struct{}

// Log 忽略审计写入
func (stubAuditor) Log(context.Context, audit.Entry) error {
	return nil
}

// recordingAuditor 记录审计条目，failAction 命中时返回错误
type recordingAuditor struct {
	mu         sync.Mutex
	entries    []audit.Entry
	failAction string
}

// Log 记录审计条目；failAction 命中时模拟审计失败
func (a *recordingAuditor) Log(_ context.Context, e audit.Entry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failAction != "" && e.Action == a.failAction {
		return errors.New("audit down")
	}
	a.entries = append(a.entries, e)
	return nil
}

// entryForAction 返回最近一条指定动作的审计条目
func (a *recordingAuditor) entryForAction(action string) (audit.Entry, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var found audit.Entry
	ok := false
	for _, e := range a.entries {
		if e.Action == action {
			found, ok = e, true
		}
	}
	return found, ok
}

// TestDownloadStopsAtActualSizeLimit 验证节点 Size 偏小时仍按实际字节停在注入的上限并关闭会话
func TestDownloadStopsAtActualSizeLimit(t *testing.T) {
	peer := &streamPeer{}
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22}
	svc := NewService(
		&stubHosts{host: host, account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"}},
		stubPeers{peer: peer},
		stubAuditor{},
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		},
	)
	// 注入小上限，避免测试真的读 200MB；生产默认仍为 tunnel.SFTPMaxFileSize
	svc.maxFileSize = 1024

	req := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/download?account=app&path=/data/grow.bin", nil)
	req.SetPathValue("id", host.ID.String())
	rec := httptest.NewRecorder()
	svc.Download(rec, req)

	if rec.Body.Len() > 1024 {
		t.Fatalf("写出 %d 字节，超过注入上限 1024", rec.Body.Len())
	}
	if rec.Body.Len() != 1024 {
		t.Fatalf("写出 %d 字节，期望写满 1024 后停止", rec.Body.Len())
	}
	if peer.closeCount() == 0 {
		t.Fatal("超出上限后未发送 sftp_close")
	}
}

// TestSFTPOpenSendsAndPinsHostKey 校验 sftp_open 下发固定指纹；空指纹时按 TOFU 回写观察值
func TestSFTPOpenSendsAndPinsHostKey(t *testing.T) {
	// 已固定指纹：下发 host_key_fp 且不回写、不写 host.host_key 审计
	peer := &streamPeer{}
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22, SSHHostKey: "SHA256:pinned"}
	hosts := &stubHosts{host: host, account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"}}
	pinnedAuditor := &recordingAuditor{}
	svc := NewService(hosts, stubPeers{peer: peer}, pinnedAuditor,
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		})
	req := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/list?account=app&path=/", nil)
	req.SetPathValue("id", host.ID.String())
	rec := httptest.NewRecorder()
	svc.List(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if fps := peer.openKeyFPs(); len(fps) != 1 || fps[0] != "SHA256:pinned" {
		t.Fatalf("sftp_open host_key_fp = %v, 期望 [SHA256:pinned]", fps)
	}
	if writes := hosts.keyWrites(); len(writes) != 0 {
		t.Fatalf("已固定指纹不应回写，实际写入 %v", writes)
	}
	if _, ok := pinnedAuditor.entryForAction("host.host_key"); ok {
		t.Fatal("已固定指纹不应写 host.host_key 审计")
	}

	// 指纹为空：先写源为 tofu 的审计（actor 为空）再回写 observed_host_key
	emptyHost := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22}
	peer2 := &streamPeer{openedHostKey: "SHA256:observed"}
	hosts2 := &stubHosts{host: emptyHost, account: inventory.HostAccount{HostID: emptyHost.ID, Alias: "app", Username: "tester"}}
	auditor2 := &recordingAuditor{}
	svc2 := NewService(hosts2, stubPeers{peer: peer2}, auditor2,
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		})
	req2 := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+emptyHost.ID.String()+"/sftp/list?account=app&path=/", nil)
	req2.SetPathValue("id", emptyHost.ID.String())
	rec2 := httptest.NewRecorder()
	svc2.List(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec2.Code, rec2.Body.String())
	}
	if writes := hosts2.keyWrites(); len(writes) != 1 || writes[0] != "SHA256:observed" {
		t.Fatalf("TOFU 回写 = %v, 期望 [SHA256:observed]", writes)
	}
	entry, ok := auditor2.entryForAction("host.host_key")
	if !ok {
		t.Fatal("TOFU 回写未写 host.host_key 审计")
	}
	if entry.ActorID != nil || entry.TargetType != "host" || entry.TargetID != emptyHost.ID.String() {
		t.Fatalf("TOFU 审计条目 = %+v", entry)
	}
	detail, ok := entry.Detail.(map[string]any)
	if !ok || detail["fingerprint"] != "SHA256:observed" || detail["source"] != "tofu" {
		t.Fatalf("TOFU 审计 detail = %+v", entry.Detail)
	}

	// 审计失败跳过回写（fail-closed），但不影响 SFTP 操作
	peerAuditFail := &streamPeer{openedHostKey: "SHA256:observed"}
	hostsAuditFail := &stubHosts{host: emptyHost, account: inventory.HostAccount{HostID: emptyHost.ID, Alias: "app", Username: "tester"}}
	auditFail := &recordingAuditor{failAction: "host.host_key"}
	svcAuditFail := NewService(hostsAuditFail, stubPeers{peer: peerAuditFail}, auditFail,
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		})
	reqAuditFail := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+emptyHost.ID.String()+"/sftp/list?account=app&path=/", nil)
	reqAuditFail.SetPathValue("id", emptyHost.ID.String())
	recAuditFail := httptest.NewRecorder()
	svcAuditFail.List(recAuditFail, reqAuditFail)
	if recAuditFail.Code != http.StatusOK {
		t.Fatalf("审计失败不应影响会话，状态码 = %d，响应 %s", recAuditFail.Code, recAuditFail.Body.String())
	}
	if writes := hostsAuditFail.keyWrites(); len(writes) != 0 {
		t.Fatalf("审计失败不应回写，实际写入 %v", writes)
	}

	peer3 := &streamPeer{openedHostKey: "SHA256:observed"}
	hosts3 := &stubHosts{host: emptyHost, account: inventory.HostAccount{HostID: emptyHost.ID, Alias: "app", Username: "tester"}, setKeyErr: errors.New("db down")}
	svc3 := NewService(hosts3, stubPeers{peer: peer3}, &recordingAuditor{},
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		})
	req3 := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+emptyHost.ID.String()+"/sftp/list?account=app&path=/", nil)
	req3.SetPathValue("id", emptyHost.ID.String())
	rec3 := httptest.NewRecorder()
	svc3.List(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("回写失败不应影响会话，状态码 = %d，响应 %s", rec3.Code, rec3.Body.String())
	}
}

// TestSFTPRejectsArchivedHost 验证已归档主机的 SFTP 操作返回 409「主机已归档」且不联系节点
func TestSFTPRejectsArchivedHost(t *testing.T) {
	peer := &streamPeer{}
	now := time.Now()
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22, ArchivedAt: &now}
	svc := NewService(
		&stubHosts{host: host, account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"}},
		stubPeers{peer: peer},
		stubAuditor{},
		func(context.Context) (auth.User, bool) {
			return auth.User{ID: uuid.New(), IsPlatformAdmin: true}, true
		},
	)

	req := httptest.NewRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/download?account=app&path=/data/a.bin", nil)
	req.SetPathValue("id", host.ID.String())
	rec := httptest.NewRecorder()
	svc.Download(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "主机已归档" {
		t.Fatalf("响应体 = %q, 期望 主机已归档", got)
	}
	if peer.closeCount() != 0 {
		t.Fatalf("归档主机不应建立 SFTP 会话，收到 %d 条 sftp_close", peer.closeCount())
	}
}
