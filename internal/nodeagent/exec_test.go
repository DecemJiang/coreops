// 文件名: exec_test.go
// 描述: 节点命令执行测试：假 SSH 服务端验证命令/脚本执行、输出截断、退出码与失败回报
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/tunnel"
)

// startExecServer 启动命令执行测试 SSH 服务端，按命令字符串返回固定输出与退出码
func startExecServer(t *testing.T, password string) (string, int, string) {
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
			switch raw := sess.RawCommand(); raw {
			case "echo hi; exit 3":
				_, _ = io.WriteString(sess, "hi\n")
				_, _ = io.WriteString(sess.Stderr(), "warn\n")
				_ = sess.Exit(3)
			case "big":
				// 输出 2 MiB，超过单流 1 MiB 截断上限
				chunk := bytes.Repeat([]byte("x"), 64*1024)
				for i := 0; i < 32; i++ {
					if _, err := sess.Write(chunk); err != nil {
						return
					}
				}
			case "bash -s":
				data, _ := io.ReadAll(sess)
				_, _ = sess.Write(append([]byte("ran:"), data...))
			default:
				_ = sess.Exit(127)
			}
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

// encodeCommandDispatch 组装 command_dispatch 帧，凭据用节点公钥按 RSA-OAEP SHA-256 加密
func encodeCommandDispatch(t *testing.T, pub *rsa.PublicKey, reqID, kind, host string, port int, password, hostKeyFP, command, script string, timeoutSec int) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	dispatch := tunnel.CommandDispatch{
		TaskID:        "task-1",
		HostID:        "host-1",
		Kind:          kind,
		Address:       host,
		Port:          port,
		Username:      "tester",
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		HostKeyFP:     hostKeyFP,
		Command:       command,
		ScriptB64:     base64.StdEncoding.EncodeToString([]byte(script)),
		TimeoutSec:    timeoutSec,
	}
	payload, err := json.Marshal(dispatch)
	if err != nil {
		t.Fatalf("编码 command_dispatch 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeCommandDispatch, ID: reqID, Payload: payload}
}

// runCommand 同步执行一次命令分发并返回 command_result 载荷
func runCommand(t *testing.T, agent *Agent, pub *rsa.PublicKey, env tunnel.Envelope) tunnel.CommandResult {
	t.Helper()
	frames := make(chan tunnel.Envelope, 4)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}
	agent.handleCommand(send, env)
	select {
	case got := <-frames:
		if got.Type != tunnel.TypeCommandResult {
			t.Fatalf("帧类型 = %q，期望 command_result", got.Type)
		}
		if got.ID != env.ID {
			t.Fatalf("command_result ID = %q，期望 %q", got.ID, env.ID)
		}
		if got.SessionID != "" {
			t.Fatalf("command_result 不应带 session_id，实际 %q", got.SessionID)
		}
		var res tunnel.CommandResult
		if err := json.Unmarshal(got.Payload, &res); err != nil {
			t.Fatalf("解析 command_result: %v", err)
		}
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("10s 内未收到 command_result 帧")
		return tunnel.CommandResult{}
	}
}

// decodeB64 解码结果中的输出字段
func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("解码输出失败: %v", err)
	}
	return raw
}

// TestExecCommandCapturesOutputAndExitCode 验证命令执行返回 stdout/stderr、退出码与失败状态
func TestExecCommandCapturesOutputAndExitCode(t *testing.T) {
	const password = "exec-secret"
	host, port, wantFP := startExecServer(t, password)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key}

	res := runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-1", "command", host, port, password, wantFP, "echo hi; exit 3", "", 10))
	if res.TaskID != "task-1" || res.HostID != "host-1" {
		t.Fatalf("任务/主机 ID = %q/%q", res.TaskID, res.HostID)
	}
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit_code = %d，期望 3", res.ExitCode)
	}
	if !strings.Contains(string(decodeB64(t, res.StdoutB64)), "hi") {
		t.Fatalf("stdout = %q，应包含 hi", string(decodeB64(t, res.StdoutB64)))
	}
	if !strings.Contains(string(decodeB64(t, res.StderrB64)), "warn") {
		t.Fatalf("stderr = %q，应包含 warn", string(decodeB64(t, res.StderrB64)))
	}
	if res.ObservedHostKey != wantFP {
		t.Fatalf("observed_host_key = %q，期望 %q", res.ObservedHostKey, wantFP)
	}
}

// TestExecTruncatesOutputAt1MiB 验证超过 1 MiB 的输出被截断并标记 truncated
func TestExecTruncatesOutputAt1MiB(t *testing.T) {
	const password = "exec-secret"
	host, port, wantFP := startExecServer(t, password)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key}

	res := runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-big", "command", host, port, password, wantFP, "big", "", 10))
	if res.Status != "succeeded" {
		t.Fatalf("status = %q，期望 succeeded（error=%q）", res.Status, res.Error)
	}
	if !res.Truncated {
		t.Fatal("输出超过 1 MiB 应标记 truncated")
	}
	stdout := decodeB64(t, res.StdoutB64)
	if len(stdout) > 1<<20 {
		t.Fatalf("截断后长度 = %d，应不超过 1 MiB", len(stdout))
	}
}

// TestExecScriptRunsViaStdin 验证脚本经 bash -s 的 stdin 执行且结果成功
func TestExecScriptRunsViaStdin(t *testing.T) {
	const password = "exec-secret"
	host, port, wantFP := startExecServer(t, password)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key}

	res := runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-script", "script", host, port, password, wantFP, "", "echo script-ok\n", 10))
	if res.Status != "succeeded" {
		t.Fatalf("status = %q，期望 succeeded（error=%q）", res.Status, res.Error)
	}
	got := string(decodeB64(t, res.StdoutB64))
	if got != "ran:echo script-ok\n" {
		t.Fatalf("stdout = %q，期望经 stdin 收到脚本内容", got)
	}
}

// TestExecRejectsHostKeyMismatch 验证指纹不匹配时失败且错误信息不含凭据明文
func TestExecRejectsHostKeyMismatch(t *testing.T) {
	const password = "exec-secret"
	host, port, wantFP := startExecServer(t, password)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key}

	res := runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-mismatch", "command", host, port, password, "SHA256:wrong", "echo hi; exit 3", "", 10))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if res.Error == "" {
		t.Fatal("指纹不匹配应返回错误说明")
	}
	if strings.Contains(res.Error, password) {
		t.Fatal("错误信息不应包含凭据明文")
	}
	if res.ObservedHostKey != wantFP {
		t.Fatalf("observed_host_key = %q，期望 %q", res.ObservedHostKey, wantFP)
	}
}

// TestExecUnknownKindFails 验证尚未支持的任务类型返回失败结果
func TestExecUnknownKindFails(t *testing.T) {
	const password = "exec-secret"
	host, port, wantFP := startExecServer(t, password)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key}

	res := runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-unknown", "unknown", host, port, password, wantFP, "", "", 10))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if res.Error == "" {
		t.Fatal("不支持的类型应返回错误说明")
	}

	// 回滚任务缺少备份清单应直接失败
	res = runCommand(t, agent, &key.PublicKey, encodeCommandDispatch(t, &key.PublicKey, "req-empty-rollback", "rollback", host, port, password, wantFP, "", "", 10))
	if res.Status != "failed" || res.Error == "" {
		t.Fatalf("空清单回滚 status = %q error=%q，期望 failed", res.Status, res.Error)
	}
}
