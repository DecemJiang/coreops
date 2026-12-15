// 文件名: terminal.go
// 描述: 节点终端帧处理：解密凭据、建立 SSH shell、双向转发数据并处理窗口调整与关闭
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/recording"
	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// terminalReadChunk 单次读 shell 的上限；每帧最多 32 KiB 再 base64
	terminalReadChunk = 32 * 1024
	// terminalOpenTimeout 建链超时，须小于中心等待 terminal_opened 的 10s
	terminalOpenTimeout = 8 * time.Second
	// recordingAckTimeout 单块录像上传等待中心 ack 的时长
	recordingAckTimeout = 15 * time.Second
	// recordingMaxAge 启动清理本地录像的保留期
	recordingMaxAge = 7 * 24 * time.Hour
)

// terminalDataPayload 终端数据帧，data 为 base64 明文
type terminalDataPayload struct {
	Data string `json:"data"`
}

// terminalResizePayload 浏览器视角的窗口调整载荷
type terminalResizePayload struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

// terminalErrorPayload 打开失败时的错误载荷；session_id 只用于诊断，不放帧头
type terminalErrorPayload struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	SessionID string `json:"session_id,omitempty"`
}

// terminalSession 一个活动终端会话；once 保证收尾只执行一次
type terminalSession struct {
	client  *ssh.Client
	shell   *sshx.Shell
	rec     *recording.Recorder
	recFile *os.File
	once    sync.Once
}

// recordingUploadPayload 录像分块载荷，session_id 只用于中心组装，不参与隧道路由
type recordingUploadPayload struct {
	SessionID string `json:"session_id"`
	Seq       uint64 `json:"seq"`
	Last      bool   `json:"last"`
	DataB64   string `json:"data_b64"`
}

// isTerminalFrame 判断是否为节点终端帧
func isTerminalFrame(typ string) bool {
	switch typ {
	case tunnel.TypeTerminalOpen, tunnel.TypeTerminalData, tunnel.TypeTerminalResize, tunnel.TypeTerminalClose:
		return true
	}
	return false
}

// handleTerminal 按帧类型处理终端请求；send 用于回写节点帧
// terminal_open 放到独立协程执行，避免 SSH 握手阻塞隧道读循环
func (a *Agent) handleTerminal(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	switch env.Type {
	case tunnel.TypeTerminalOpen:
		go a.openTerminal(a.currentTermGen(), send, env)
	case tunnel.TypeTerminalData:
		a.writeTerminal(send, env)
	case tunnel.TypeTerminalResize:
		a.resizeTerminal(env)
	case tunnel.TypeTerminalClose:
		a.closeTerminal(send, env.SessionID)
	}
}

// openTerminal 解密凭据、建立 SSH 连接与 shell，成功后回 terminal_opened 并开始转发输出
func (a *Agent) openTerminal(gen uint64, send func(tunnel.Envelope) error, env tunnel.Envelope) {
	var req tunnel.TerminalOpenPayload
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		a.replyTerminalError(send, env.ID, req.SessionID, "invalid_open", "终端打开载荷非法")
		return
	}
	if req.SessionID == "" || req.Address == "" || req.Username == "" ||
		req.Port <= 0 || req.Port > 65535 || req.CiphertextB64 == "" ||
		req.Cols < 0 || req.Rows < 0 || req.Cols > 10000 || req.Rows > 10000 {
		a.replyTerminalError(send, env.ID, req.SessionID, "invalid_open", "终端打开参数不完整")
		return
	}

	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		a.replyTerminalError(send, env.ID, req.SessionID, "decrypt_failed", "凭据密文非法")
		return
	}
	secret, err := a.DecryptCredential(ciphertext)
	if err != nil {
		// 错误里可能带解密细节，只记类型，不把凭据相关内容传到中心
		log.Printf("节点终端 %s 凭据解密失败", req.SessionID)
		a.replyTerminalError(send, env.ID, req.SessionID, "decrypt_failed", "凭据解密失败")
		return
	}

	cols, rows := uint16(req.Cols), uint16(req.Rows)
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}

	ctx, cancel := context.WithTimeout(context.Background(), terminalOpenTimeout)
	defer cancel()
	client, observed, err := sshx.Dial(ctx, req.Address, req.Port, req.Username, secret, req.HostKeyFP)
	if err != nil {
		log.Printf("节点终端 %s 连接 %s 失败: %v", req.SessionID, req.Address, err)
		if errors.Is(err, sshx.ErrHostKeyMismatch) {
			a.replyTerminalError(send, env.ID, req.SessionID, "host_key_mismatch", "主机密钥指纹不匹配")
		} else {
			a.replyTerminalError(send, env.ID, req.SessionID, "dial_failed", "连接主机失败")
		}
		return
	}
	shell, err := sshx.OpenShell(client, cols, rows)
	if err != nil {
		_ = client.Close()
		log.Printf("节点终端 %s 打开 shell 失败: %v", req.SessionID, err)
		a.replyTerminalError(send, env.ID, req.SessionID, "shell_failed", "打开 shell 失败")
		return
	}

	ts := &terminalSession{client: client, shell: shell}
	a.termMu.Lock()
	// 隧道已换代：本次打开属于旧连接，直接丢弃，避免把 shell 挂到新连接上
	if a.termGen != gen {
		a.termMu.Unlock()
		ts.once.Do(func() { ts.closeConns() })
		return
	}
	// 同一会话 ID 已有活动连接时拒绝重复打开，不改动现有会话
	if _, exists := a.terminals[req.SessionID]; exists {
		a.termMu.Unlock()
		ts.once.Do(func() { ts.closeConns() })
		a.replyTerminalError(send, env.ID, req.SessionID, "duplicate_session", "终端会话已存在")
		return
	}
	// 通过两项检查后才创建录制文件：被拒绝的打开不得截断在用会话的 .cast
	ts.rec, ts.recFile = a.startRecorder(req.SessionID, cols, rows)
	a.terminals[req.SessionID] = ts
	a.termMu.Unlock()

	// terminal_opened 必须回显请求 ID 且不带 session_id，中心据此把响应交给等待方
	openedPayload, _ := json.Marshal(tunnel.TerminalOpenedPayload{ObservedHostKey: observed})
	if err := send(tunnel.Envelope{Type: tunnel.TypeTerminalOpened, ID: env.ID, Payload: openedPayload}); err != nil {
		a.finishTerminal(nil, req.SessionID, ts, false)
		return
	}
	go a.streamTerminal(send, req.SessionID, ts)
}

// streamTerminal 持续读取 shell 输出并发 terminal_data，读结束（EOF/关闭）时只发一次 terminal_exit
func (a *Agent) streamTerminal(send func(tunnel.Envelope) error, id string, ts *terminalSession) {
	buf := make([]byte, terminalReadChunk)
	for {
		n, err := ts.shell.Read(buf)
		if n > 0 {
			// 录制失败不影响转发，只记录错误
			if ts.rec != nil {
				if recErr := ts.rec.Output(buf[:n]); recErr != nil {
					log.Printf("节点终端 %s 录制输出失败: %v", id, recErr)
				}
			}
			payload, marshalErr := json.Marshal(terminalDataPayload{
				Data: base64.StdEncoding.EncodeToString(buf[:n]),
			})
			if marshalErr != nil {
				a.finishTerminal(send, id, ts, true)
				return
			}
			if sendErr := send(tunnel.Envelope{
				Type:      tunnel.TypeTerminalData,
				SessionID: id,
				Payload:   payload,
			}); sendErr != nil {
				a.finishTerminal(nil, id, ts, false)
				return
			}
		}
		if err != nil {
			a.finishTerminal(send, id, ts, true)
			return
		}
	}
}

// writeTerminal 把浏览器 base64 数据写入 shell
func (a *Agent) writeTerminal(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	ts := a.lookupTerminal(env.SessionID)
	if ts == nil {
		return
	}
	var payload terminalDataPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(payload.Data)
	if err != nil || len(raw) == 0 {
		return
	}
	// 输入先录制再写 shell，录制失败不阻断操作
	if ts.rec != nil {
		if recErr := ts.rec.Input(raw); recErr != nil {
			log.Printf("节点终端 %s 录制输入失败: %v", env.SessionID, recErr)
		}
	}
	if _, err := ts.shell.Write(raw); err != nil {
		a.finishTerminal(send, env.SessionID, ts, true)
	}
}

// resizeTerminal 调整远端 PTY 尺寸；失败留给读循环按会话结束收尾
func (a *Agent) resizeTerminal(env tunnel.Envelope) {
	ts := a.lookupTerminal(env.SessionID)
	if ts == nil {
		return
	}
	var payload terminalResizePayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return
	}
	if payload.Cols <= 0 || payload.Rows <= 0 || payload.Cols > 10000 || payload.Rows > 10000 {
		return
	}
	if err := ts.shell.Resize(uint16(payload.Cols), uint16(payload.Rows)); err != nil {
		log.Printf("节点终端 %s 调整窗口失败: %v", env.SessionID, err)
	}
}

// closeTerminal 处理中心的 terminal_close，关闭 shell 并发 terminal_exit
func (a *Agent) closeTerminal(send func(tunnel.Envelope) error, id string) {
	ts := a.lookupTerminal(id)
	if ts == nil {
		return
	}
	a.finishTerminal(send, id, ts, true)
}

// lookupTerminal 按会话 ID 取活动终端
func (a *Agent) lookupTerminal(id string) *terminalSession {
	a.termMu.Lock()
	defer a.termMu.Unlock()
	return a.terminals[id]
}

// currentTermGen 读取当前隧道连接代号，用于丢弃旧连接上迟到的打开结果
func (a *Agent) currentTermGen() uint64 {
	a.termMu.Lock()
	defer a.termMu.Unlock()
	return a.termGen
}

// beginTerminals 为新隧道连接换代并清空会话表
func (a *Agent) beginTerminals() {
	a.termMu.Lock()
	defer a.termMu.Unlock()
	a.termGen++
	a.terminals = make(map[string]*terminalSession)
}

// closeConns 关闭 shell 与 SSH 连接，不处理会话表与退出帧
func (ts *terminalSession) closeConns() {
	_ = ts.shell.Close()
	if ts.client != nil {
		_ = ts.client.Close()
	}
}

// closeRecording 结束录制并关闭文件，返回录制路径；未录制时返回空串
func (ts *terminalSession) closeRecording() string {
	if ts.rec != nil {
		if err := ts.rec.Close(); err != nil {
			log.Printf("终端录制收尾失败: %v", err)
		}
	}
	if ts.recFile == nil {
		return ""
	}
	path := ts.recFile.Name()
	if err := ts.recFile.Close(); err != nil {
		log.Printf("关闭录制文件 %s 失败: %v", path, err)
	}
	return path
}

// finishTerminal 收尾会话：移出会话表、关闭 shell 与 SSH 连接，按需发 terminal_exit；
// sync.Once 保证关闭与退出帧只发生一次
func (a *Agent) finishTerminal(send func(tunnel.Envelope) error, id string, ts *terminalSession, notify bool) {
	ts.once.Do(func() {
		a.termMu.Lock()
		if a.terminals[id] == ts {
			delete(a.terminals, id)
		}
		a.termMu.Unlock()

		ts.closeConns()
		// 先写元数据再上传，上传中途断开也能在重连后整段重发
		if recPath := ts.closeRecording(); recPath != "" {
			a.enqueueRecording(id, recPath)
			// 上传放到独立协程，避免阻塞隧道读循环
			if send != nil {
				go a.uploadRecording(send, id, recPath)
			}
		}
		if notify && send != nil {
			if err := send(tunnel.Envelope{Type: tunnel.TypeTerminalExit, SessionID: id}); err != nil {
				log.Printf("节点终端 %s 退出帧发送失败: %v", id, err)
			}
		}
	})
}

// closeTerminals 隧道断开时换代并关闭全部终端，避免旧连接的 shell 泄漏
func (a *Agent) closeTerminals() {
	a.termMu.Lock()
	a.termGen++
	sessions := a.terminals
	a.terminals = make(map[string]*terminalSession)
	a.termMu.Unlock()

	for id, ts := range sessions {
		// 隧道已断开，无法上传；关闭录制文件并写元数据，重连后由 resumeRecordings 重发
		ts.once.Do(func() {
			ts.closeConns()
			if path := ts.closeRecording(); path != "" {
				a.enqueueRecording(id, path)
			}
		})
	}
}

// replyTerminalError 以 TypeError 回复打开失败；带 ID 让中心按请求关联收到错误，
// session_id 只放在载荷里，不参与会话路由
func (a *Agent) replyTerminalError(send func(tunnel.Envelope) error, id, sessionID, code, message string) {
	payload, err := json.Marshal(terminalErrorPayload{Code: code, Message: message, SessionID: sessionID})
	if err != nil {
		return
	}
	if err := send(tunnel.Envelope{Type: tunnel.TypeError, ID: id, Payload: payload}); err != nil {
		log.Printf("节点终端 %s 错误帧发送失败: %v", sessionID, err)
	}
}

// cleanupRecordings 清理 <DataDir>/rec 下超过保留期仍未上传成功的录像与对应元数据；
// 启动时无活动会话，不会删除正在写/传的文件
func cleanupRecordings(dataDir string, now time.Time) {
	if dataDir == "" {
		return
	}
	dir := filepath.Join(dataDir, "rec")
	entries, err := os.ReadDir(dir)
	if err != nil {
		// 目录不存在或不可读都属正常，不影响启动
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".cast") && !strings.HasSuffix(entry.Name(), ".json")) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) <= recordingMaxAge {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := os.Remove(path); err != nil {
			log.Printf("节点启动清理旧录像 %s 失败: %v", path, err)
		} else {
			// 设计 §6.1 要求过期未上传录像清理不静默，只记录路径不记录内容
			log.Printf("节点启动清理过期未上传录像 %s", path)
		}
		if strings.HasSuffix(entry.Name(), ".cast") {
			metaPath := filepath.Join(dir, strings.TrimSuffix(entry.Name(), ".cast")+".json")
			if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("节点启动清理旧录像元数据 %s 失败: %v", metaPath, err)
			}
		}
	}
}

// startRecorder 为会话创建 <DataDir>/rec/<session_id>.cast；未配置 DataDir 或 ID 非法时跳过录制
func (a *Agent) startRecorder(sessionID string, cols, rows uint16) (*recording.Recorder, *os.File) {
	if a.cfg.DataDir == "" {
		return nil, nil
	}
	// 会话 ID 会拼进文件名，必须是规范 UUID 才能防路径穿越
	if _, err := uuid.Parse(sessionID); err != nil {
		log.Printf("节点终端 %q 会话 ID 非法，跳过录制", sessionID)
		return nil, nil
	}
	dir := filepath.Join(a.cfg.DataDir, "rec")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("节点终端 %s 创建录制目录失败: %v", sessionID, err)
		return nil, nil
	}
	path := filepath.Join(dir, sessionID+".cast")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("节点终端 %s 创建录制文件失败: %v", sessionID, err)
		return nil, nil
	}
	return recording.New(f, cols, rows, time.Now()), f
}

// uploadRecording 按 64 KiB 分块上传录制文件，每块等中心 ack，最后一块 ack 后才删除本地文件
func (a *Agent) uploadRecording(send func(tunnel.Envelope) error, sessionID, path string) {
	if send == nil {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		log.Printf("节点终端 %s 打开录制文件失败: %v", sessionID, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		log.Printf("节点终端 %s 读取录制文件大小失败: %v", sessionID, err)
		return
	}
	size := info.Size()
	buf := make([]byte, recording.UploadChunkSize)
	var (
		seq    uint64 = 1
		offset int64
	)
	for offset < size {
		n, readErr := f.ReadAt(buf, offset)
		if n == 0 {
			log.Printf("节点终端 %s 读取录制文件异常: %v", sessionID, readErr)
			return
		}
		if !a.sendRecordingChunk(send, sessionID, seq, offset+int64(n) >= size, buf[:n]) {
			return
		}
		offset += int64(n)
		seq++
	}
	// 空文件也发一个空尾块，保证中心能结束组装
	if size == 0 && !a.sendRecordingChunk(send, sessionID, seq, true, nil) {
		return
	}
	// 仅在中心确认收齐后删除本地录像与待传元数据；先关文件，Windows 不允许删除打开中的文件
	_ = f.Close()
	if err := os.Remove(path); err != nil {
		log.Printf("节点终端 %s 删除录制文件失败: %v", sessionID, err)
	}
	metaPath := filepath.Join(filepath.Dir(path), sessionID+".json")
	if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("节点终端 %s 删除待传录像元数据失败: %v", sessionID, err)
	}
}

// sendRecordingChunk 上传一块并等待 ack；失败返回 false，调用方保留本地文件
func (a *Agent) sendRecordingChunk(send func(tunnel.Envelope) error, sessionID string, seq uint64, last bool, data []byte) bool {
	payload, err := json.Marshal(recordingUploadPayload{
		SessionID: sessionID,
		Seq:       seq,
		Last:      last,
		DataB64:   base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		log.Printf("节点终端 %s 编码录像分块失败: %v", sessionID, err)
		return false
	}
	id := uuid.NewString()
	ack := a.armRecordingAck(id)
	if err := send(tunnel.Envelope{Type: tunnel.TypeRecordingUpload, ID: id, Payload: payload}); err != nil {
		a.dropRecordingAck(id)
		log.Printf("节点终端 %s 录像分块发送失败: %v", sessionID, err)
		return false
	}
	if !a.waitRecordingAck(id, ack) {
		log.Printf("节点终端 %s 录像分块 %d 等待 ack 超时", sessionID, seq)
		return false
	}
	return true
}

// armRecordingAck 登记一次性 ack 等待通道
func (a *Agent) armRecordingAck(id string) chan struct{} {
	ch := make(chan struct{})
	a.recAckMu.Lock()
	if a.recAcks == nil {
		a.recAcks = make(map[string]chan struct{})
	}
	a.recAcks[id] = ch
	a.recAckMu.Unlock()
	return ch
}

// waitRecordingAck 等待 ack 或超时；超时时移除登记
func (a *Agent) waitRecordingAck(id string, ack <-chan struct{}) bool {
	timer := time.NewTimer(recordingAckTimeout)
	defer timer.Stop()
	select {
	case <-ack:
		return true
	case <-timer.C:
		a.dropRecordingAck(id)
		return false
	}
}

// handleRecordingAck 收到中心 ack 后唤醒等待方
func (a *Agent) handleRecordingAck(id string) {
	a.recAckMu.Lock()
	ch := a.recAcks[id]
	delete(a.recAcks, id)
	a.recAckMu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// dropRecordingAck 取消登记，避免失败分支泄漏
func (a *Agent) dropRecordingAck(id string) {
	a.recAckMu.Lock()
	delete(a.recAcks, id)
	a.recAckMu.Unlock()
}
