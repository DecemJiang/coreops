// 文件名: terminal.go
// 描述: 节点终端帧处理：解密凭据、建立 SSH shell、双向转发数据并处理窗口调整与关闭
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// terminalReadChunk 单次读 shell 的上限；每帧最多 32 KiB 再 base64
	terminalReadChunk = 32 * 1024
	// terminalOpenTimeout 建链超时，须小于中心等待 terminal_opened 的 10s
	terminalOpenTimeout = 8 * time.Second
)

// terminalOpenPayload 节点收到的 terminal_open 载荷；凭据只以密文下发
type terminalOpenPayload struct {
	SessionID     string `json:"session_id"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	CiphertextB64 string `json:"ciphertext_b64"`
	Cols          int    `json:"cols"`
	Rows          int    `json:"rows"`
}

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
	client *ssh.Client
	shell  *sshx.Shell
	once   sync.Once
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
	var req terminalOpenPayload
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
	client, err := sshx.Dial(ctx, req.Address, req.Port, req.Username, secret)
	if err != nil {
		log.Printf("节点终端 %s 连接 %s 失败: %v", req.SessionID, req.Address, err)
		a.replyTerminalError(send, env.ID, req.SessionID, "dial_failed", "连接主机失败")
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
		ts.once.Do(ts.closeConns)
		return
	}
	// 同一会话 ID 已有活动连接时拒绝重复打开，不改动现有会话
	if _, exists := a.terminals[req.SessionID]; exists {
		a.termMu.Unlock()
		ts.once.Do(ts.closeConns)
		a.replyTerminalError(send, env.ID, req.SessionID, "duplicate_session", "终端会话已存在")
		return
	}
	a.terminals[req.SessionID] = ts
	a.termMu.Unlock()

	// terminal_opened 必须回显请求 ID 且不带 session_id，中心据此把响应交给等待方
	if err := send(tunnel.Envelope{Type: tunnel.TypeTerminalOpened, ID: env.ID}); err != nil {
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

	for _, ts := range sessions {
		ts.once.Do(ts.closeConns)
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
