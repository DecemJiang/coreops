// 文件名: sftp.go
// 描述: 节点 SFTP 帧处理：解密凭据建立 SFTP 会话，列目录、分块下载与小写入临时文件后重命名
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"path"
	"sort"
	"sync"

	"github.com/google/uuid"
	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/sftp"
	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

// sftpSession 一个活动的节点 SFTP 会话；once 保证关闭只执行一次
type sftpSession struct {
	client *ssh.Client
	sc     *pkgsftp.Client
	once   sync.Once

	// upMu 串行化上传状态；中心每块等到回执才发下一块，这里仍加锁防御迟到帧
	upMu sync.Mutex
	// up 当前上传中的临时文件
	up *pkgsftp.File
	// upTmp 临时文件路径
	upTmp string
	// upDest 目标文件路径
	upDest string
	// upWritten 已写入字节数，用于校验分块偏移
	upWritten int64
}

// isSFTPFrame 判断是否为节点 SFTP 帧
func isSFTPFrame(typ string) bool {
	switch typ {
	case tunnel.TypeSFTPOpen, tunnel.TypeSFTPClose, tunnel.TypeSFTPList,
		tunnel.TypeSFTPDownload, tunnel.TypeSFTPUpload:
		return true
	}
	return false
}

// handleSFTP 按帧类型处理 SFTP 请求；建链与文件操作都放独立协程，避免阻塞隧道读循环
func (a *Agent) handleSFTP(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	switch env.Type {
	case tunnel.TypeSFTPOpen:
		go a.openSFTP(a.currentSFTPGen(), send, env)
	case tunnel.TypeSFTPClose:
		a.closeSFTP(env.SessionID)
	default:
		go a.serveSFTP(send, env)
	}
}

// openSFTP 解密凭据、建立 SSH 与 SFTP 会话并回 sftp_ok
func (a *Agent) openSFTP(gen uint64, send func(tunnel.Envelope) error, env tunnel.Envelope) {
	var req tunnel.SFTPOpenPayload
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		replySFTPError(send, env, "invalid_open", "SFTP 打开载荷非法")
		return
	}
	if req.SessionID == "" || req.Address == "" || req.Username == "" ||
		req.Port <= 0 || req.Port > 65535 || req.CiphertextB64 == "" {
		replySFTPError(send, env, "invalid_open", "SFTP 打开参数不完整")
		return
	}
	// 会话 ID 会拼进上传临时文件名，必须是规范 UUID
	if _, err := uuid.Parse(req.SessionID); err != nil {
		replySFTPError(send, env, "invalid_open", "SFTP 会话 ID 非法")
		return
	}

	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		replySFTPError(send, env, "decrypt_failed", "凭据密文非法")
		return
	}
	secret, err := a.DecryptCredential(ciphertext)
	if err != nil {
		log.Printf("节点 SFTP %s 凭据解密失败", req.SessionID)
		replySFTPError(send, env, "decrypt_failed", "凭据解密失败")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), terminalOpenTimeout)
	defer cancel()
	client, observed, err := sshx.Dial(ctx, req.Address, req.Port, req.Username, secret, req.HostKeyFP)
	if err != nil {
		log.Printf("节点 SFTP %s 连接 %s 失败: %v", req.SessionID, req.Address, err)
		if errors.Is(err, sshx.ErrHostKeyMismatch) {
			replySFTPError(send, env, "host_key_mismatch", "主机密钥指纹不匹配")
		} else {
			replySFTPError(send, env, "dial_failed", "连接主机失败")
		}
		return
	}
	sc, err := pkgsftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		log.Printf("节点 SFTP %s 建立子通道失败: %v", req.SessionID, err)
		replySFTPError(send, env, "sftp_failed", "建立 SFTP 失败")
		return
	}

	ts := &sftpSession{client: client, sc: sc}
	a.sftpMu.Lock()
	// 隧道已换代：本次打开属于旧连接，直接关闭
	if a.sftpGen != gen {
		a.sftpMu.Unlock()
		ts.once.Do(ts.closeConns)
		return
	}
	if _, exists := a.sftps[req.SessionID]; exists {
		a.sftpMu.Unlock()
		ts.once.Do(ts.closeConns)
		replySFTPError(send, env, "duplicate_session", "SFTP 会话已存在")
		return
	}
	a.sftps[req.SessionID] = ts
	a.sftpMu.Unlock()

	replySFTP(send, env, tunnel.TypeSFTPOK, tunnel.SFTPOKPayload{ObservedHostKey: observed})
}

// serveSFTP 处理列目录、下载与上传帧
func (a *Agent) serveSFTP(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	ts := a.lookupSFTP(env.SessionID)
	if ts == nil {
		replySFTPError(send, env, "no_session", "SFTP 会话不存在")
		return
	}
	switch env.Type {
	case tunnel.TypeSFTPList:
		a.listSFTP(send, env, ts)
	case tunnel.TypeSFTPDownload:
		a.downloadSFTP(send, env, ts)
	case tunnel.TypeSFTPUpload:
		a.uploadSFTP(send, env, ts)
	}
}

// listSFTP 列出目录并按名称排序
func (a *Agent) listSFTP(send func(tunnel.Envelope) error, env tunnel.Envelope, ts *sftpSession) {
	var req tunnel.SFTPListRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		replySFTPError(send, env, "invalid_request", "列目录载荷非法")
		return
	}
	dir, err := sftp.CleanPath(req.Path)
	if err != nil {
		replySFTPError(send, env, "invalid_path", "路径不合法")
		return
	}
	infos, err := ts.sc.ReadDir(dir)
	if err != nil {
		replySFTPError(send, env, "list_failed", "列目录失败")
		return
	}
	entries := make([]tunnel.SFTPEntry, 0, len(infos))
	for _, info := range infos {
		entries = append(entries, tunnel.SFTPEntry{
			Name:    info.Name(),
			Size:    info.Size(),
			IsDir:   info.IsDir(),
			ModTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	replySFTP(send, env, tunnel.TypeSFTPListResult, tunnel.SFTPListResult{Entries: entries})
}

// downloadSFTP 按 offset/max_len 读取一块；Size 回传文件总大小供中心判定限制
func (a *Agent) downloadSFTP(send func(tunnel.Envelope) error, env tunnel.Envelope, ts *sftpSession) {
	var req tunnel.SFTPDownloadRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		replySFTPError(send, env, "invalid_request", "下载载荷非法")
		return
	}
	file, err := sftp.CleanPath(req.Path)
	if err != nil {
		replySFTPError(send, env, "invalid_path", "路径不合法")
		return
	}
	f, err := ts.sc.Open(file)
	if err != nil {
		replySFTPError(send, env, "open_failed", "打开文件失败")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		replySFTPError(send, env, "open_failed", "不是普通文件")
		return
	}
	size := info.Size()
	if req.Offset < 0 || req.Offset > size {
		replySFTPError(send, env, "invalid_range", "下载偏移非法")
		return
	}
	maxLen := req.MaxLen
	if maxLen <= 0 || maxLen > tunnel.SFTPChunkSize {
		maxLen = tunnel.SFTPChunkSize
	}
	n := size - req.Offset
	if n > int64(maxLen) {
		n = int64(maxLen)
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := f.ReadAt(buf, req.Offset); err != nil {
			replySFTPError(send, env, "read_failed", "读取文件失败")
			return
		}
	}
	// shortcut: 每个分块重新打开文件，大文件会放大 open 次数；M1 以简单为先
	replySFTP(send, env, tunnel.TypeSFTPDownloadChunk, tunnel.SFTPDownloadChunk{
		DataB64: base64.StdEncoding.EncodeToString(buf),
		EOF:     req.Offset+n >= size,
		Size:    size,
	})
}

// uploadSFTP 写入临时文件，last 为真时重命名为目标
func (a *Agent) uploadSFTP(send func(tunnel.Envelope) error, env tunnel.Envelope, ts *sftpSession) {
	var req tunnel.SFTPUploadRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		replySFTPError(send, env, "invalid_request", "上传载荷非法")
		return
	}
	dest, err := sftp.CleanPath(req.Path)
	if err != nil {
		replySFTPError(send, env, "invalid_path", "路径不合法")
		return
	}
	base := path.Base(dest)
	if dest == "/" || base == "." || base == ".." {
		replySFTPError(send, env, "invalid_path", "目标路径不合法")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		replySFTPError(send, env, "invalid_request", "上传数据非法")
		return
	}

	ts.upMu.Lock()
	defer ts.upMu.Unlock()
	if req.Offset != ts.upWritten || ts.upDest != "" && ts.upDest != dest {
		ts.cleanupUploadLocked()
		replySFTPError(send, env, "invalid_offset", "上传偏移不连续")
		return
	}
	if ts.up == nil {
		tmp := path.Join(path.Dir(dest), "."+base+".coreops-"+env.SessionID+".tmp")
		f, err := ts.sc.Create(tmp)
		if err != nil {
			replySFTPError(send, env, "open_failed", "创建临时文件失败")
			return
		}
		ts.up, ts.upTmp, ts.upDest, ts.upWritten = f, tmp, dest, 0
	}
	if len(data) > 0 {
		if _, err := ts.up.Write(data); err != nil {
			ts.cleanupUploadLocked()
			replySFTPError(send, env, "write_failed", "写入文件失败")
			return
		}
		ts.upWritten += int64(len(data))
	}
	if req.Last {
		if err := ts.up.Close(); err != nil {
			ts.cleanupUploadLocked()
			replySFTPError(send, env, "write_failed", "关闭临时文件失败")
			return
		}
		ts.up = nil
		if err := ts.rename(dest); err != nil {
			ts.cleanupUploadLocked()
			replySFTPError(send, env, "rename_failed", "重命名失败")
			return
		}
	}
	replySFTP(send, env, tunnel.TypeSFTPOK, nil)
}

// rename 把临时文件重命名为目标；优先 posix-rename 覆盖，失败时删除目标后重试
func (ts *sftpSession) rename(dest string) error {
	if err := ts.sc.PosixRename(ts.upTmp, dest); err != nil {
		_ = ts.sc.Remove(dest)
		if err := ts.sc.Rename(ts.upTmp, dest); err != nil {
			return err
		}
	}
	ts.upTmp, ts.upDest, ts.upWritten = "", "", 0
	return nil
}

// cleanupUploadLocked 关闭并删除未完成的上传临时文件；调用方需持有 upMu
func (ts *sftpSession) cleanupUploadLocked() {
	if ts.up != nil {
		_ = ts.up.Close()
	}
	if ts.upTmp != "" {
		_ = ts.sc.Remove(ts.upTmp)
	}
	ts.up, ts.upTmp, ts.upDest, ts.upWritten = nil, "", "", 0
}

// closeConns 关闭 SFTP 与 SSH 连接，不处理会话表
func (ts *sftpSession) closeConns() {
	ts.upMu.Lock()
	ts.cleanupUploadLocked()
	ts.upMu.Unlock()
	if ts.sc != nil {
		_ = ts.sc.Close()
	}
	if ts.client != nil {
		_ = ts.client.Close()
	}
}

// lookupSFTP 按会话 ID 取活动 SFTP 会话
func (a *Agent) lookupSFTP(id string) *sftpSession {
	a.sftpMu.Lock()
	defer a.sftpMu.Unlock()
	return a.sftps[id]
}

// currentSFTPGen 读取当前隧道连接代号
func (a *Agent) currentSFTPGen() uint64 {
	a.sftpMu.Lock()
	defer a.sftpMu.Unlock()
	return a.sftpGen
}

// beginSFTP 为新隧道连接换代并清空会话表
func (a *Agent) beginSFTP() {
	a.sftpMu.Lock()
	defer a.sftpMu.Unlock()
	a.sftpGen++
	a.sftps = make(map[string]*sftpSession)
}

// closeSFTPs 隧道断开时换代并关闭全部 SFTP 会话，避免连接泄漏
func (a *Agent) closeSFTPs() {
	a.sftpMu.Lock()
	a.sftpGen++
	sessions := a.sftps
	a.sftps = make(map[string]*sftpSession)
	a.sftpMu.Unlock()

	for _, ts := range sessions {
		ts.once.Do(ts.closeConns)
	}
}

// closeSFTP 处理中心的 sftp_close，关闭并移除会话
func (a *Agent) closeSFTP(id string) {
	a.sftpMu.Lock()
	ts := a.sftps[id]
	delete(a.sftps, id)
	a.sftpMu.Unlock()
	if ts != nil {
		ts.once.Do(ts.closeConns)
	}
}

// replySFTP 发送成功帧，回显请求 ID 并带 session_id 以便中心按订阅路由
func replySFTP(send func(tunnel.Envelope) error, req tunnel.Envelope, typ string, payload any) {
	env := tunnel.Envelope{Type: typ, ID: req.ID, SessionID: req.SessionID}
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			log.Printf("节点 SFTP 编码 %s 载荷失败: %v", typ, err)
			return
		}
		env.Payload = raw
	}
	if err := send(env); err != nil {
		log.Printf("节点 SFTP %s 发送失败: %v", typ, err)
	}
}

// replySFTPError 发送 sftp_error，不把底层错误细节回传中心
func replySFTPError(send func(tunnel.Envelope) error, req tunnel.Envelope, code, message string) {
	log.Printf("节点 SFTP %s 失败: %s", req.Type, code)
	replySFTP(send, req, tunnel.TypeSFTPError, tunnel.SFTPErrorPayload{Code: code, Message: message})
}
