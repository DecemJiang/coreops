// 文件名: service.go
// 描述: 中心 SFTP 编排：授权与审计前置，经隧道 sftp_open 建会话后分块收发文件
// 作者: 江超欢
// 创建日期: 2026-12-11
package sftp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// openTimeout 等待节点建立 SFTP 会话的时长
	openTimeout = 10 * time.Second
	// frameTimeout 单个分块往返的时长
	frameTimeout = 30 * time.Second
)

// ErrInvalidPath 路径非法（非绝对路径、含 NUL 或清理后仍含 ..）
var ErrInvalidPath = errors.New("路径不合法")

// Peer SFTP 编排依赖的节点隧道连接能力，便于用内存实现测试
type Peer interface {
	// Send 向节点写出一帧
	Send(env tunnel.Envelope) error
	// Subscribe 订阅指定会话的节点帧
	Subscribe(sessionID string) (<-chan tunnel.Envelope, func())
}

// Peers 按节点 ID 取当前隧道连接；节点不在线时返回 false
type Peers interface {
	Peer(nodeID uuid.UUID) (Peer, bool)
}

// HostStore SFTP 需要的主机、账户与授权查询
type HostStore interface {
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
	// PinHostKey 主机未固定指纹时写入观察值（TOFU，条件更新不覆盖已有值）
	PinHostKey(ctx context.Context, hostID uuid.UUID, fingerprint string) error
}

// Auditor 审计写入；与 audit.Service 的 Log 签名一致
type Auditor interface {
	Log(ctx context.Context, e audit.Entry) error
}

// Service SFTP HTTP handler 集合
type Service struct {
	hosts       HostStore
	peers       Peers
	auditor     Auditor
	currentUser func(context.Context) (auth.User, bool)
	// maxFileSize 单文件上限；生产固定 200MB，测试可注入更小值
	maxFileSize int64
}

// NewService 构造 SFTP 服务；currentUser 从请求上下文取登录用户
func NewService(hosts HostStore, peers Peers, auditor Auditor, currentUser func(context.Context) (auth.User, bool)) *Service {
	return &Service{hosts: hosts, peers: peers, auditor: auditor, currentUser: currentUser, maxFileSize: tunnel.SFTPMaxFileSize}
}

// HubPeers 把中心 Hub 适配为 Peers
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

// CleanPath 规范化 SFTP 路径：要求绝对路径，拒绝 NUL 与清理后仍存在的 ..
func CleanPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", ErrInvalidPath
	}
	cleaned := path.Clean(raw)
	abs := strings.HasPrefix(cleaned, "/") || isDrivePath(cleaned)
	if !abs {
		return "", ErrInvalidPath
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") ||
		strings.Contains(cleaned, "/../") || strings.HasSuffix(cleaned, "/..") {
		return "", ErrInvalidPath
	}
	return cleaned, nil
}

// isDrivePath 判断 Windows 盘符绝对路径（如 C:/data），供跑在 Windows 上的节点使用
func isDrivePath(p string) bool {
	if len(p) < 3 || p[1] != ':' || p[2] != '/' {
		return false
	}
	c := p[0]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// opSession 一次 HTTP 请求对应的节点 SFTP 会话
type opSession struct {
	peer   Peer
	id     string
	frames <-chan tunnel.Envelope
	unsub  func()
}

// prepare 完成登录、参数、授权与节点在线检查；失败时已写好 HTTP 错误
func (s *Service) prepare(w http.ResponseWriter, r *http.Request) (auth.User, inventory.Host, inventory.HostAccount, string, Peer, bool) {
	user, ok := s.currentUser(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	hostID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	// R9：account 必须显式给出，授权按账户别名判定
	alias := r.URL.Query().Get("account")
	if alias == "" {
		http.Error(w, "account required", http.StatusBadRequest)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	host, err := s.hosts.GetHost(r.Context(), hostID)
	if err != nil {
		writeStoreErr(w, err)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	if !s.authorize(w, r, user, host, alias) {
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	if host.ArchivedAt != nil {
		http.Error(w, "主机已归档", http.StatusConflict)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	account, err := s.hosts.GetHostAccount(r.Context(), host.ID, alias)
	if err != nil {
		writeStoreErr(w, err)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	peer, online := s.peers.Peer(host.NodeID)
	if !online {
		writeNodeOffline(w)
		return auth.User{}, inventory.Host{}, inventory.HostAccount{}, "", nil, false
	}
	return user, host, account, alias, peer, true
}

// authorize 以业务域、标签与账户别名做 host:sftp 判定，拒绝时写 403
func (s *Service) authorize(w http.ResponseWriter, r *http.Request, user auth.User, host inventory.Host, alias string) bool {
	if user.IsPlatformAdmin {
		return true
	}
	grants, err := s.hosts.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		writeStoreErr(w, err)
		return false
	}
	req := rbac.Request{
		UserID:       user.ID,
		Action:       rbac.ActionHostSFTP,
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

// openSession 建立节点 SFTP 会话；凭据只以密文下发
func (s *Service) openSession(ctx context.Context, peer Peer, host inventory.Host, account inventory.HostAccount) (*opSession, error) {
	id := uuid.NewString()
	frames, unsub := peer.Subscribe(id)
	payload, err := json.Marshal(tunnel.SFTPOpenPayload{
		SessionID:     id,
		Address:       host.Address,
		Port:          host.Port,
		Username:      account.Username,
		CiphertextB64: base64.StdEncoding.EncodeToString(account.CredentialCiphertext),
		HostKeyFP:     host.SSHHostKey,
	})
	if err != nil {
		unsub()
		return nil, fmt.Errorf("编码 sftp_open 载荷: %w", err)
	}
	env := tunnel.Envelope{Type: tunnel.TypeSFTPOpen, ID: uuid.NewString(), SessionID: id, Payload: payload}
	if err := peer.Send(env); err != nil {
		unsub()
		return nil, fmt.Errorf("发送 sftp_open: %w", err)
	}
	opened, err := waitFrames(frames, openTimeout, tunnel.TypeSFTPOK)
	if err != nil {
		unsub()
		_ = peer.Send(tunnel.Envelope{Type: tunnel.TypeSFTPClose, SessionID: id})
		return nil, err
	}
	if host.SSHHostKey == "" {
		// 首次连接（TOFU）回写观察到的指纹；审计失败则跳过写入（fail-closed），均不影响会话
		var okPayload tunnel.SFTPOKPayload
		if err := json.Unmarshal(opened.Payload, &okPayload); err == nil && okPayload.ObservedHostKey != "" {
			fp := okPayload.ObservedHostKey
			if err := s.auditor.Log(ctx, audit.Entry{
				Action:     "host.host_key",
				TargetType: "host",
				TargetID:   host.ID.String(),
				Detail:     map[string]any{"fingerprint": fp, "source": "tofu"},
			}); err != nil {
				log.Printf("SFTP 主机 %s 指纹审计失败，跳过回写: %v", host.ID, err)
			} else if err := s.hosts.PinHostKey(ctx, host.ID, fp); err != nil {
				log.Printf("SFTP 回写主机 %s 密钥指纹失败: %v", host.ID, err)
			}
		}
	}
	return &opSession{peer: peer, id: id, frames: frames, unsub: unsub}, nil
}

// request 发送请求并等待指定类型的响应
func (o *opSession) request(typ string, payload any, want string) (tunnel.Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return tunnel.Envelope{}, fmt.Errorf("编码 %s 载荷: %w", typ, err)
	}
	if err := o.peer.Send(tunnel.Envelope{
		Type:      typ,
		ID:        uuid.NewString(),
		SessionID: o.id,
		Payload:   raw,
	}); err != nil {
		return tunnel.Envelope{}, err
	}
	return waitFrames(o.frames, frameTimeout, want)
}

// close 关闭节点会话并取消订阅
func (o *opSession) close() {
	_ = o.peer.Send(tunnel.Envelope{Type: tunnel.TypeSFTPClose, SessionID: o.id})
	o.unsub()
}

// waitFrames 等待指定类型的帧；节点错误与通道关闭都返回错误
func waitFrames(frames <-chan tunnel.Envelope, timeout time.Duration, want string) (tunnel.Envelope, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case env, ok := <-frames:
			if !ok {
				return tunnel.Envelope{}, errors.New("节点隧道已关闭")
			}
			if env.Type == tunnel.TypeSFTPError || env.Type == tunnel.TypeError {
				return tunnel.Envelope{}, fmt.Errorf("节点返回错误帧 %s", env.Type)
			}
			if env.Type == want {
				return env, nil
			}
		case <-timer.C:
			return tunnel.Envelope{}, errors.New("等待节点响应超时")
		}
	}
}

// List 处理 GET /api/hosts/{id}/sftp/list?account=&path=
func (s *Service) List(w http.ResponseWriter, r *http.Request) {
	user, host, account, alias, peer, ok := s.prepare(w, r)
	if !ok {
		return
	}
	cleaned, err := CleanPath(r.URL.Query().Get("path"))
	if err != nil {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	if err := s.record(r.Context(), user, "host.sftp.list", host, alias, cleaned); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	sess, err := s.openSession(r.Context(), peer, host, account)
	if err != nil {
		writeNodeErr(w, err)
		return
	}
	defer sess.close()

	resp, err := sess.request(tunnel.TypeSFTPList, tunnel.SFTPListRequest{Path: cleaned}, tunnel.TypeSFTPListResult)
	if err != nil {
		writeNodeErr(w, err)
		return
	}
	var result tunnel.SFTPListResult
	if err := json.Unmarshal(resp.Payload, &result); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	entries := result.Entries
	if entries == nil {
		entries = []tunnel.SFTPEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// Download 处理 GET /api/hosts/{id}/sftp/download?account=&path=
func (s *Service) Download(w http.ResponseWriter, r *http.Request) {
	user, host, account, alias, peer, ok := s.prepare(w, r)
	if !ok {
		return
	}
	cleaned, err := CleanPath(r.URL.Query().Get("path"))
	if err != nil {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	if err := s.record(r.Context(), user, "host.sftp.download", host, alias, cleaned); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	sess, err := s.openSession(r.Context(), peer, host, account)
	if err != nil {
		writeNodeErr(w, err)
		return
	}
	defer sess.close()

	var offset int64
	first := true
	for {
		resp, err := sess.request(tunnel.TypeSFTPDownload, tunnel.SFTPDownloadRequest{
			Path:   cleaned,
			Offset: offset,
			MaxLen: tunnel.SFTPChunkSize,
		}, tunnel.TypeSFTPDownloadChunk)
		if err != nil {
			if first {
				writeNodeErr(w, err)
			}
			return
		}
		var chunk tunnel.SFTPDownloadChunk
		if err := json.Unmarshal(resp.Payload, &chunk); err != nil {
			if first {
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
			return
		}
		if first {
			if chunk.Size > s.maxFileSize {
				http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		raw, err := base64.StdEncoding.DecodeString(chunk.DataB64)
		if err != nil {
			return
		}
		// 节点上报大小可能过期或文件在传输中增长：按实际字节再判一次上限
		if offset+int64(len(raw)) > s.maxFileSize {
			if first {
				http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
			}
			return
		}
		if first {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(cleaned)))
			if chunk.Size >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(chunk.Size, 10))
			}
			first = false
		}
		if len(raw) > 0 {
			if _, err := w.Write(raw); err != nil {
				return
			}
		}
		offset += int64(len(raw))
		if chunk.EOF {
			return
		}
		if len(raw) == 0 {
			return
		}
	}
}

// Upload 处理 POST /api/hosts/{id}/sftp/upload?account=&path=（multipart file）
// path 为目标目录，文件名取自 multipart 的 filename
func (s *Service) Upload(w http.ResponseWriter, r *http.Request) {
	user, host, account, alias, peer, ok := s.prepare(w, r)
	if !ok {
		return
	}
	dir, err := CleanPath(r.URL.Query().Get("path"))
	if err != nil {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	part, err := filePart(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer part.Close()
	name, ok := uploadName(part.FileName())
	if !ok {
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}
	dest := path.Join(dir, name)
	if err := s.record(r.Context(), user, "host.sftp.upload", host, alias, dest); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	sess, err := s.openSession(r.Context(), peer, host, account)
	if err != nil {
		writeNodeErr(w, err)
		return
	}
	defer sess.close()

	buf := make([]byte, tunnel.SFTPChunkSize)
	var offset int64
	for {
		n, readErr := part.Read(buf)
		if n > 0 {
			if offset+int64(n) > s.maxFileSize {
				http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
				return
			}
			if err := uploadChunk(sess, dest, offset, buf[:n], false); err != nil {
				writeNodeErr(w, err)
				return
			}
			offset += int64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
	}
	// 尾块只带 last，触发节点把临时文件重命名为目标
	if err := uploadChunk(sess, dest, offset, nil, true); err != nil {
		writeNodeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"path": dest})
}

// uploadChunk 发送一块并等待 sftp_ok
func uploadChunk(sess *opSession, dest string, offset int64, data []byte, last bool) error {
	_, err := sess.request(tunnel.TypeSFTPUpload, tunnel.SFTPUploadRequest{
		Path:    dest,
		Offset:  offset,
		DataB64: base64.StdEncoding.EncodeToString(data),
		Last:    last,
	}, tunnel.TypeSFTPOK)
	return err
}

// filePart 从 multipart body 流式取出 file 部分，避免整文件落盘
func filePart(r *http.Request) (*multipart.Part, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("invalid multipart body")
	}
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			return nil, errors.New("file part required")
		}
		if err != nil {
			return nil, errors.New("invalid multipart body")
		}
		if part.FormName() == "file" {
			return part, nil
		}
		_ = part.Close()
	}
}

// uploadName 取上传文件名，只保留最后一段并拒绝空名与 . / ..
func uploadName(raw string) (string, bool) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", false
	}
	base := path.Base(strings.ReplaceAll(raw, "\\", "/"))
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", false
	}
	return base, true
}

// record 写操作审计；失败即中止（fail closed）
func (s *Service) record(ctx context.Context, user auth.User, action string, host inventory.Host, alias, p string) error {
	return s.auditor.Log(ctx, audit.Entry{
		ActorID:    &user.ID,
		Action:     action,
		TargetType: "host",
		TargetID:   host.ID.String(),
		Detail: map[string]any{
			"account_alias": alias,
			"node_id":       host.NodeID.String(),
			"path":          p,
		},
	})
}

// writeJSON 输出 JSON 响应
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// writeNodeOffline 返回 409 与 node_offline 错误码
func writeNodeOffline(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_, _ = w.Write([]byte(`{"error":"node_offline"}`))
}

// writeNodeErr 节点侧失败统一按网关错误返回，细节只写日志
func writeNodeErr(w http.ResponseWriter, err error) {
	log.Printf("SFTP 节点操作失败: %v", err)
	http.Error(w, "node error", http.StatusBadGateway)
}

// writeStoreErr 把领域错误映射为 HTTP 状态码
func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, inventory.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
