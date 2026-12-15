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
	"sync"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/tunnel"
)

// startTerminalEchoServer 启动终端测试 SSH 服务端，收到一行即回写 "echo:<行内容>"
func startTerminalEchoServer(t *testing.T, password string) (string, int, string) {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成测试主机密钥: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("构造主机密钥签名器: %v", err)
	}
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
	srv.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试 SSH 服务端: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, ssh.FingerprintSHA256(signer.PublicKey())
}

// encodeTerminalOpen 组装 terminal_open 帧，凭据用节点公钥按 RSA-OAEP SHA-256 加密
func encodeTerminalOpen(t *testing.T, pub *rsa.PublicKey, reqID, sessionID, host string, port int, password, hostKeyFP string) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"session_id":     sessionID,
		"address":        host,
		"port":           port,
		"username":       "tester",
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ciphertext),
		"host_key_fp":    hostKeyFP,
		"cols":           80,
		"rows":           24,
	})
	if err != nil {
		t.Fatalf("编码 terminal_open 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeTerminalOpen, ID: reqID, SessionID: sessionID, Payload: payload}
}

// startBlackhole 启动只接受连接、不做 SSH 握手的服务端，模拟握手卡住的主机
func startBlackhole(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听黑洞服务端: %v", err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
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

// waitData 在超时内读取指定会话的终端数据，直到出现期望内容
func waitData(t *testing.T, frames <-chan tunnel.Envelope, sessionID, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	var got strings.Builder
	for !strings.Contains(got.String(), want) {
		select {
		case env := <-frames:
			if env.Type != tunnel.TypeTerminalData || env.SessionID != sessionID {
				continue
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
			got.Write(raw)
		case <-deadline:
			t.Fatalf("超时未读到 %q，已收到 %q", want, got.String())
		}
	}
}

// TestSlowOpenDoesNotBlockOtherSessions 验证一个卡住的 SSH 握手不会阻塞其他终端的数据处理
func TestSlowOpenDoesNotBlockOtherSessions(t *testing.T) {
	const password = "terminal-secret"
	echoHost, echoPort, _ := startTerminalEchoServer(t, password)
	blackholeHost, blackholePort := startBlackhole(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}
	frames := make(chan tunnel.Envelope, 64)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	// 会话 A 连到不做握手的服务端：分发必须立即返回，真正的握手在后台等待超时
	start := time.Now()
	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-a", "sess-a", blackholeHost, blackholePort, password, ""))
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("terminal_open 分发耗时 %v，阻塞了隧道读循环", elapsed)
	}

	// 会话 B 正常建链并在 A 仍卡住时完成一次数据往返
	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-b", "sess-b", echoHost, echoPort, password, ""))
	opened := waitFrame(t, frames, tunnel.TypeTerminalOpened)
	if opened.ID != "req-b" {
		t.Fatalf("terminal_opened ID = %q, 期望 req-b", opened.ID)
	}

	dataPayload, err := json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("b\n"))})
	if err != nil {
		t.Fatalf("编码终端数据: %v", err)
	}
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalData, SessionID: "sess-b", Payload: dataPayload})
	waitData(t, frames, "sess-b", "echo:b", 2*time.Second)

	t.Cleanup(agent.closeTerminals)
}

// TestDuplicateOpenRejected 验证同一 session_id 重复打开返回错误且不影响已存在的会话
func TestDuplicateOpenRejected(t *testing.T) {
	const password = "terminal-secret"
	host, port, _ := startTerminalEchoServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}
	t.Cleanup(agent.closeTerminals)
	frames := make(chan tunnel.Envelope, 64)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-1", "sess-1", host, port, password, ""))
	if opened := waitFrame(t, frames, tunnel.TypeTerminalOpened); opened.ID != "req-1" {
		t.Fatalf("terminal_opened ID = %q, 期望 req-1", opened.ID)
	}

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-dup", "sess-1", host, port, password, ""))
	dup := waitFrame(t, frames, tunnel.TypeError)
	if dup.ID != "req-dup" {
		t.Fatalf("重复打开错误帧 ID = %q, 期望 req-dup", dup.ID)
	}
	if dup.SessionID != "" {
		t.Fatalf("重复打开错误帧不应带 session_id，实际 %q", dup.SessionID)
	}
	var info terminalErrorPayload
	if err := json.Unmarshal(dup.Payload, &info); err != nil {
		t.Fatalf("解析错误载荷: %v", err)
	}
	if info.Code != "duplicate_session" {
		t.Fatalf("错误码 = %q, 期望 duplicate_session", info.Code)
	}

	// 原会话仍可用：能收发数据且关闭后正常退出
	dataPayload, err := json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("ok\n"))})
	if err != nil {
		t.Fatalf("编码终端数据: %v", err)
	}
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalData, SessionID: "sess-1", Payload: dataPayload})
	waitData(t, frames, "sess-1", "echo:ok", 5*time.Second)

	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalClose, SessionID: "sess-1"})
	if exit := waitFrame(t, frames, tunnel.TypeTerminalExit); exit.SessionID != "sess-1" {
		t.Fatalf("terminal_exit session_id = %q, 期望 sess-1", exit.SessionID)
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
	host, port, _ := startTerminalEchoServer(t, password)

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

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-1", "sess-1", host, port, password, ""))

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

// TestTerminalRejectsHostKeyMismatch 验证主机指纹不匹配时回 host_key_mismatch 且不建立 shell 会话
func TestTerminalRejectsHostKeyMismatch(t *testing.T) {
	const password = "terminal-secret"
	host, port, _ := startTerminalEchoServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}
	t.Cleanup(agent.closeTerminals)
	frames := make(chan tunnel.Envelope, 16)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-mismatch", "sess-mismatch", host, port, password, "SHA256:wrong"))
	env := waitFrame(t, frames, tunnel.TypeError)
	if env.ID != "req-mismatch" {
		t.Fatalf("错误帧 ID = %q, 期望 req-mismatch", env.ID)
	}
	var info terminalErrorPayload
	if err := json.Unmarshal(env.Payload, &info); err != nil {
		t.Fatalf("解析错误载荷: %v", err)
	}
	if info.Code != "host_key_mismatch" {
		t.Fatalf("错误码 = %q, 期望 host_key_mismatch", info.Code)
	}
	if agent.lookupTerminal("sess-mismatch") != nil {
		t.Fatal("指纹不匹配不应创建终端会话")
	}
	select {
	case extra := <-frames:
		if extra.Type == tunnel.TypeTerminalOpened {
			t.Fatal("指纹不匹配不应回 terminal_opened")
		}
	case <-time.After(200 * time.Millisecond):
	}
}

// TestTerminalReportsObservedHostKey 验证未固定指纹时 terminal_opened 带回观察到的指纹
func TestTerminalReportsObservedHostKey(t *testing.T) {
	const password = "terminal-secret"
	host, port, wantFP := startTerminalEchoServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession)}
	t.Cleanup(agent.closeTerminals)
	frames := make(chan tunnel.Envelope, 16)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-tofu", "sess-tofu", host, port, password, ""))
	opened := waitFrame(t, frames, tunnel.TypeTerminalOpened)
	var payload struct {
		ObservedHostKey string `json:"observed_host_key"`
	}
	if err := json.Unmarshal(opened.Payload, &payload); err != nil {
		t.Fatalf("解析 terminal_opened 载荷: %v", err)
	}
	if payload.ObservedHostKey != wantFP {
		t.Fatalf("observed_host_key = %q, 期望 %q", payload.ObservedHostKey, wantFP)
	}
}
