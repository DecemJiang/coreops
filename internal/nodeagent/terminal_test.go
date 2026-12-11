// 文件名: terminal_test.go
// 描述: 节点终端帧处理测试：真实 RSA 凭据解出 SSH 口令，开启回显 shell 并双向收发帧
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"

	"github.com/coreops/coreops/internal/tunnel"
)

// startTerminalEchoServer 启动终端测试 SSH 服务端，收到一行即回写 "echo:<行内容>"
func startTerminalEchoServer(t *testing.T, password string) (string, int) {
	t.Helper()
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, got string) bool { return got == password },
		Handler: func(sess gliderssh.Session) {
			line, err := bufio.NewReader(sess).ReadString('\n')
			if err != nil && line == "" {
				return
			}
			_, _ = fmt.Fprintf(sess, "echo:%s", strings.TrimRight(line, "\r\n"))
		},
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试 SSH 服务端: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// encodeTerminalOpen 组装 terminal_open 帧，凭据用节点公钥按 RSA-OAEP SHA-256 加密
func encodeTerminalOpen(t *testing.T, pub *rsa.PublicKey, host string, port int, password string) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"session_id":     "sess-1",
		"address":        host,
		"port":           port,
		"username":       "tester",
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ciphertext),
		"cols":           80,
		"rows":           24,
	})
	if err != nil {
		t.Fatalf("编码 terminal_open 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeTerminalOpen, ID: "req-1", SessionID: "sess-1", Payload: payload}
}

// waitFrame 在超时内等待指定类型的帧
func waitFrame(t *testing.T, frames <-chan tunnel.Envelope, typ string) tunnel.Envelope {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case env := <-frames:
			if env.Type == typ {
				return env
			}
		case <-deadline:
			t.Fatalf("5s 内未收到 %s 帧", typ)
		}
	}
}

// TestTerminalOpenDecryptFailureRepliesError 验证凭据解不开时回带请求 ID 的错误帧且不建会话
func TestTerminalOpenDecryptFailureRepliesError(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}

	frames := make(chan tunnel.Envelope, 4)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	payload, err := json.Marshal(map[string]any{
		"session_id":     "sess-bad",
		"address":        "127.0.0.1",
		"port":           22,
		"username":       "tester",
		"ciphertext_b64": base64.StdEncoding.EncodeToString([]byte("not-a-valid-ciphertext")),
		"cols":           80,
		"rows":           24,
	})
	if err != nil {
		t.Fatalf("编码 terminal_open 载荷: %v", err)
	}
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalOpen, ID: "req-bad", Payload: payload})

	env := waitFrame(t, frames, tunnel.TypeError)
	if env.ID != "req-bad" {
		t.Fatalf("错误帧 ID = %q, 期望 req-bad", env.ID)
	}
	if env.SessionID != "" {
		t.Fatalf("错误帧不应带 session_id，实际 %q", env.SessionID)
	}
	var info terminalErrorPayload
	if err := json.Unmarshal(env.Payload, &info); err != nil {
		t.Fatalf("解析错误载荷: %v", err)
	}
	if info.SessionID != "sess-bad" || info.Code != "decrypt_failed" {
		t.Fatalf("错误载荷 = %+v", info)
	}
}

// TestTerminalOpenShellRoundTrip 验证凭据解密、建链、双向数据与关闭只结束一次
func TestTerminalOpenShellRoundTrip(t *testing.T) {
	const password = "terminal-secret"
	host, port := startTerminalEchoServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}

	frames := make(chan tunnel.Envelope, 32)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, host, port, password))

	opened := waitFrame(t, frames, tunnel.TypeTerminalOpened)
	if opened.ID != "req-1" {
		t.Fatalf("terminal_opened ID = %q, 期望 req-1", opened.ID)
	}
	if opened.SessionID != "" {
		t.Fatalf("terminal_opened 不应带 session_id，实际 %q", opened.SessionID)
	}

	// 浏览器方向数据帧：payload.data 为 base64 明文
	dataPayload, err := json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("hi\n"))})
	if err != nil {
		t.Fatalf("编码终端数据: %v", err)
	}
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalData, SessionID: "sess-1", Payload: dataPayload})

	// 回显可能被拆成多帧，拼到读到 "echo:hi" 为止
	var echoed strings.Builder
	deadline := time.After(5 * time.Second)
	for !strings.Contains(echoed.String(), "echo:hi") {
		select {
		case env := <-frames:
			if env.Type != tunnel.TypeTerminalData {
				continue
			}
			if env.SessionID != "sess-1" {
				t.Fatalf("terminal_data session_id = %q, 期望 sess-1", env.SessionID)
			}
			var payload struct {
				Data string `json:"data"`
			}
			if err := json.Unmarshal(env.Payload, &payload); err != nil {
				t.Fatalf("解析终端数据: %v", err)
			}
			raw, err := base64.StdEncoding.DecodeString(payload.Data)
			if err != nil {
				t.Fatalf("解码终端数据: %v", err)
			}
			echoed.Write(raw)
		case <-deadline:
			t.Fatalf("5s 内未读到回显，已收到 %q", echoed.String())
		}
	}
	if !strings.Contains(echoed.String(), "echo:hi") {
		t.Fatalf("回显 = %q", echoed.String())
	}

	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: "sess-1"})
	exit := waitFrame(t, frames, tunnel.TypeTerminalExit)
	if exit.SessionID != "sess-1" {
		t.Fatalf("terminal_exit session_id = %q, 期望 sess-1", exit.SessionID)
	}

	// 重复 close 不应再产生 terminal_exit
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: "sess-1"})
	select {
	case env := <-frames:
		if env.Type == tunnel.TypeTerminalExit {
			t.Fatal("重复 terminal_close 产生了第二个 terminal_exit")
		}
	case <-time.After(200 * time.Millisecond):
	}
}
