// 文件名: sftp_test.go
// 描述: SFTP HTTP 接口测试：授权拒绝、上传下载往返、单文件大小限制与路径穿越拒绝
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/sftp"
	"github.com/coreops/coreops/internal/tunnel"
)

// fakeSFTPPeer 内存节点：按帧类型模拟 SFTP 操作，记录收到的帧数
type fakeSFTPPeer struct {
	mu sync.Mutex
	// sends 收到的帧数，用于断言授权失败时没有下发任何帧
	sends int
	// files 目标文件路径 -> 内容
	files map[string][]byte
	// sizeOverride 非零时下载响应声明该文件大小，用于测试 200MB 限制
	sizeOverride int64

	subMu sync.Mutex
	subs  map[string][]chan tunnel.Envelope
}

// newFakeSFTPPeer 构造内存节点
func newFakeSFTPPeer() *fakeSFTPPeer {
	return &fakeSFTPPeer{files: make(map[string][]byte), subs: make(map[string][]chan tunnel.Envelope)}
}

// Subscribe 登记会话订阅
func (p *fakeSFTPPeer) Subscribe(sessionID string) (<-chan tunnel.Envelope, func()) {
	ch := make(chan tunnel.Envelope, 16)
	p.subMu.Lock()
	p.subs[sessionID] = append(p.subs[sessionID], ch)
	p.subMu.Unlock()
	return ch, func() {
		p.subMu.Lock()
		list := p.subs[sessionID]
		for i, item := range list {
			if item == ch {
				p.subs[sessionID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		p.subMu.Unlock()
	}
}

// deliver 把节点回复投递给该会话订阅者
func (p *fakeSFTPPeer) deliver(sessionID string, env tunnel.Envelope) {
	p.subMu.Lock()
	defer p.subMu.Unlock()
	for _, ch := range p.subs[sessionID] {
		select {
		case ch <- env:
		default:
		}
	}
}

// Send 模拟节点处理帧并立即回复
func (p *fakeSFTPPeer) Send(env tunnel.Envelope) error {
	p.mu.Lock()
	p.sends++
	sizeOverride := p.sizeOverride
	p.mu.Unlock()

	reply := tunnel.Envelope{ID: env.ID, SessionID: env.SessionID}
	switch env.Type {
	case tunnel.TypeSFTPOpen:
		reply.Type = tunnel.TypeSFTPOK
	case tunnel.TypeSFTPClose:
		return nil
	case tunnel.TypeSFTPList:
		reply.Type = tunnel.TypeSFTPListResult
		payload, _ := json.Marshal(tunnel.SFTPListResult{Entries: []tunnel.SFTPEntry{
			{Name: "seed.txt", Size: 4, IsDir: false, ModTime: time.Unix(0, 0).UTC()},
		}})
		reply.Payload = payload
	case tunnel.TypeSFTPDownload:
		var req tunnel.SFTPDownloadRequest
		_ = json.Unmarshal(env.Payload, &req)
		if sizeOverride > 0 {
			reply.Type = tunnel.TypeSFTPDownloadChunk
			payload, _ := json.Marshal(tunnel.SFTPDownloadChunk{Size: sizeOverride, EOF: false})
			reply.Payload = payload
			break
		}
		p.mu.Lock()
		data := p.files[req.Path]
		p.mu.Unlock()
		offset := req.Offset
		if offset > int64(len(data)) {
			offset = int64(len(data))
		}
		end := offset + int64(req.MaxLen)
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		chunk := data[offset:end]
		reply.Type = tunnel.TypeSFTPDownloadChunk
		payload, _ := json.Marshal(tunnel.SFTPDownloadChunk{
			DataB64: base64.StdEncoding.EncodeToString(chunk),
			EOF:     end >= int64(len(data)),
			Size:    int64(len(data)),
		})
		reply.Payload = payload
	case tunnel.TypeSFTPUpload:
		var req tunnel.SFTPUploadRequest
		_ = json.Unmarshal(env.Payload, &req)
		raw, _ := base64.StdEncoding.DecodeString(req.DataB64)
		p.mu.Lock()
		if req.Offset == 0 {
			p.files[req.Path] = nil
		}
		cur := p.files[req.Path]
		if int64(len(cur)) < req.Offset {
			cur = append(cur, make([]byte, req.Offset-int64(len(cur)))...)
		}
		p.files[req.Path] = append(cur[:req.Offset], raw...)
		p.mu.Unlock()
		reply.Type = tunnel.TypeSFTPOK
	default:
		reply.Type = tunnel.TypeSFTPError
	}
	p.deliver(env.SessionID, reply)
	return nil
}

// fakeSFTPPeers 固定返回一个内存节点；offline 为真时模拟节点不在线
type fakeSFTPPeers struct {
	peer    *fakeSFTPPeer
	offline bool
}

// Peer 返回预置节点
func (f fakeSFTPPeers) Peer(uuid.UUID) (sftp.Peer, bool) {
	if f.offline {
		return nil, false
	}
	return f.peer, true
}

// fakeSFTPStore 内存版主机与授权查询
type fakeSFTPStore struct {
	host    inventory.Host
	account inventory.HostAccount
	grants  []rbac.Grant
}

// GetHost 返回预置主机
func (f fakeSFTPStore) GetHost(context.Context, uuid.UUID) (inventory.Host, error) {
	return f.host, nil
}

// GetHostAccount 返回预置账户
func (f fakeSFTPStore) GetHostAccount(context.Context, uuid.UUID, string) (inventory.HostAccount, error) {
	return f.account, nil
}

// ListGrantsForUser 返回预置授权
func (f fakeSFTPStore) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return f.grants, nil
}

// SetHostKey 忽略 TOFU 写回
func (f *fakeSFTPStore) SetHostKey(context.Context, uuid.UUID, string) error { return nil }

// fakeSFTPAuditor 记录审计条目
type fakeSFTPAuditor struct {
	mu      sync.Mutex
	entries []audit.Entry
}

// Log 记录一条审计
func (f *fakeSFTPAuditor) Log(_ context.Context, e audit.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = append(f.entries, e)
	return nil
}

// newSFTPTestService 组装测试用的 SFTP 服务
func newSFTPTestService(t *testing.T, user auth.User, grants []rbac.Grant, peer *fakeSFTPPeer) (*sftp.Service, *fakeSFTPAuditor, inventory.Host) {
	t.Helper()
	return newSFTPTestServiceWithPeers(t, user, grants, fakeSFTPPeers{peer: peer})
}

// newSFTPTestServiceWithPeers 用给定节点集合组装测试用的 SFTP 服务
func newSFTPTestServiceWithPeers(t *testing.T, user auth.User, grants []rbac.Grant, peers fakeSFTPPeers) (*sftp.Service, *fakeSFTPAuditor, inventory.Host) {
	t.Helper()
	host := inventory.Host{ID: uuid.New(), NodeID: uuid.New(), Name: "测试主机", Address: "127.0.0.1", Port: 22}
	store := &fakeSFTPStore{
		host:    host,
		account: inventory.HostAccount{HostID: host.ID, Alias: "app", Username: "tester"},
		grants:  grants,
	}
	auditor := &fakeSFTPAuditor{}
	svc := sftp.NewService(store, peers, auditor, func(context.Context) (auth.User, bool) {
		return user, true
	})
	return svc, auditor, host
}

// sftpRequest 构造带路径参数与登录用户的请求
func sftpRequest(method, target, hostID string, body io.Reader, contentType string) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.SetPathValue("id", hostID)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req
}

// TestSFTPListRejectsWithoutGrant 验证无 host:sftp 授权时返回 403 且不下发节点帧
func TestSFTPListRejectsWithoutGrant(t *testing.T) {
	peer := newFakeSFTPPeer()
	svc, _, host := newSFTPTestService(t, auth.User{ID: uuid.New()}, nil, peer)

	rec := httptest.NewRecorder()
	req := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/list?account=app&path=/data", host.ID.String(), nil, "")
	svc.List(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.sends != 0 {
		t.Fatalf("授权失败时下发了 %d 个节点帧", peer.sends)
	}
}

// TestSFTPUploadThenDownloadRoundTrip 验证 100KB 随机内容经分块上传后可原样下载
func TestSFTPUploadThenDownloadRoundTrip(t *testing.T) {
	peer := newFakeSFTPPeer()
	svc, auditor, host := newSFTPTestService(t, auth.User{ID: uuid.New(), IsPlatformAdmin: true}, nil, peer)

	content := make([]byte, 100*1024)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", "payload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	upload := sftpRequest(http.MethodPost,
		"/api/hosts/"+host.ID.String()+"/sftp/upload?account=app&path=/data", host.ID.String(), &body, mw.FormDataContentType())
	uploadRec := httptest.NewRecorder()
	svc.Upload(uploadRec, upload)
	if uploadRec.Code != http.StatusCreated {
		t.Fatalf("上传状态码 = %d, 期望 201，响应 %s", uploadRec.Code, uploadRec.Body.String())
	}

	download := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/download?account=app&path=/data/payload.bin", host.ID.String(), nil, "")
	downloadRec := httptest.NewRecorder()
	svc.Download(downloadRec, download)
	if downloadRec.Code != http.StatusOK {
		t.Fatalf("下载状态码 = %d, 期望 200，响应 %s", downloadRec.Code, downloadRec.Body.String())
	}
	if !bytes.Equal(downloadRec.Body.Bytes(), content) {
		t.Fatalf("下载内容长度 %d，期望 %d", downloadRec.Body.Len(), len(content))
	}

	auditor.mu.Lock()
	defer auditor.mu.Unlock()
	if len(auditor.entries) != 2 {
		t.Fatalf("审计条目数 = %d, 期望 2", len(auditor.entries))
	}
	if auditor.entries[0].Action != "host.sftp.upload" || auditor.entries[1].Action != "host.sftp.download" {
		t.Fatalf("审计动作 = %q, %q", auditor.entries[0].Action, auditor.entries[1].Action)
	}
}

// TestSFTPDownloadSizeLimit 验证单文件超过 200MB 时返回 413
func TestSFTPDownloadSizeLimit(t *testing.T) {
	peer := newFakeSFTPPeer()
	peer.sizeOverride = tunnel.SFTPMaxFileSize + 1
	svc, _, host := newSFTPTestService(t, auth.User{ID: uuid.New(), IsPlatformAdmin: true}, nil, peer)

	rec := httptest.NewRecorder()
	req := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/download?account=app&path=/data/huge.bin", host.ID.String(), nil, "")
	svc.Download(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("状态码 = %d, 期望 413，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestSFTPRejectsPathTraversal 验证相对路径穿越被拒绝且不下发节点帧
func TestSFTPRejectsPathTraversal(t *testing.T) {
	peer := newFakeSFTPPeer()
	svc, _, host := newSFTPTestService(t, auth.User{ID: uuid.New(), IsPlatformAdmin: true}, nil, peer)

	rec := httptest.NewRecorder()
	req := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/list?account=app&path=../../etc", host.ID.String(), nil, "")
	svc.List(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.sends != 0 {
		t.Fatalf("路径非法时下发了 %d 个节点帧", peer.sends)
	}
}

// TestSFTPRequiresAccount 验证缺少 account 参数时返回 400 且不下发节点帧
func TestSFTPRequiresAccount(t *testing.T) {
	peer := newFakeSFTPPeer()
	svc, _, host := newSFTPTestService(t, auth.User{ID: uuid.New(), IsPlatformAdmin: true}, nil, peer)

	rec := httptest.NewRecorder()
	req := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/list?path=/data", host.ID.String(), nil, "")
	svc.List(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.sends != 0 {
		t.Fatalf("缺少 account 时下发了 %d 个节点帧", peer.sends)
	}
}

// TestSFTPRejectsNodeOffline 验证节点不在线时返回 409 且不下发节点帧
func TestSFTPRejectsNodeOffline(t *testing.T) {
	peer := newFakeSFTPPeer()
	svc, _, host := newSFTPTestServiceWithPeers(t, auth.User{ID: uuid.New(), IsPlatformAdmin: true}, nil,
		fakeSFTPPeers{peer: peer, offline: true})

	rec := httptest.NewRecorder()
	req := sftpRequest(http.MethodGet,
		"/api/hosts/"+host.ID.String()+"/sftp/list?account=app&path=/data", host.ID.String(), nil, "")
	svc.List(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	if peer.sends != 0 {
		t.Fatalf("节点离线时下发了 %d 个节点帧", peer.sends)
	}
}
