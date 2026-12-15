// 文件名: sftp_test.go
// 描述: SFTP 编排测试：节点上报大小偏小时仍按实际收到的字节执行单文件上限
// 作者: 江超欢
// 创建日期: 2026-12-11
package sftp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"strings"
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
		p.reply(tunnel.Envelope{Type: tunnel.TypeSFTPOK, ID: env.ID, SessionID: env.SessionID})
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

// stubHosts 固定返回一台主机与账户
type stubHosts struct {
	host    inventory.Host
	account inventory.HostAccount
}

// GetHost 返回预置主机
func (s stubHosts) GetHost(context.Context, uuid.UUID) (inventory.Host, error) {
	return s.host, nil
}

// GetHostAccount 返回预置账户
func (s stubHosts) GetHostAccount(context.Context, uuid.UUID, string) (inventory.HostAccount, error) {
	return s.account, nil
}

// ListGrantsForUser 平台管理员走短路，不需要授权
func (s stubHosts) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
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

// TestDownloadStopsAtActualSizeLimit 验证节点 Size 偏小时仍按实际字节停在注入的上限并关闭会话
func TestDownloadStopsAtActualSizeLimit(t *testing.T) {
	peer := &streamPeer{}
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22}
	svc := NewService(
		stubHosts{host: host, account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"}},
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

// TestSFTPRejectsArchivedHost 验证已归档主机的 SFTP 操作返回 409「主机已归档」且不联系节点
func TestSFTPRejectsArchivedHost(t *testing.T) {
	peer := &streamPeer{}
	now := time.Now()
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Address: "127.0.0.1", Port: 22, ArchivedAt: &now}
	svc := NewService(
		stubHosts{host: host, account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"}},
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
