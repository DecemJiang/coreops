// 文件名: scan_test.go
// 描述: 节点主机扫描帧处理测试：验证探测成功指纹、错误口令、单目标超时、非法载荷与解密失败
// 作者: 江超欢
// 创建日期: 2026-12-17
package nodeagent

import (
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

	"github.com/coreops/coreops/internal/tunnel"
)

// encodeHostScanRequest 组装 host_scan 帧，凭据用节点公钥按 RSA-OAEP SHA-256 加密
func encodeHostScanRequest(t *testing.T, pub *rsa.PublicKey, reqID string, targets []string, port int, username, password string, timeoutMS int) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	req := tunnel.HostScanRequest{
		Targets:       targets,
		Port:          port,
		Username:      username,
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		TimeoutMS:     timeoutMS,
	}
	return encodeHostScanPayload(t, reqID, req)
}

// encodeHostScanPayload 序列化指定 HostScanRequest 为隧道帧
func encodeHostScanPayload(t *testing.T, reqID string, req tunnel.HostScanRequest) tunnel.Envelope {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("编码 host_scan 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeHostScan, ID: reqID, Payload: payload}
}

// runHostScan 同步执行一次扫描并返回 host_scan_result 载荷
func runHostScan(t *testing.T, agent *Agent, env tunnel.Envelope) tunnel.HostScanResult {
	t.Helper()
	frames := make(chan tunnel.Envelope, 4)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}
	agent.handleHostScan(send, env)
	select {
	case got := <-frames:
		if got.Type != tunnel.TypeHostScanResult {
			t.Fatalf("帧类型 = %q，期望 host_scan_result", got.Type)
		}
		if got.ID != env.ID {
			t.Fatalf("host_scan_result ID = %q，期望 %q", got.ID, env.ID)
		}
		if got.SessionID != "" {
			t.Fatalf("host_scan_result 不应带 session_id，实际 %q", got.SessionID)
		}
		var res tunnel.HostScanResult
		if err := json.Unmarshal(got.Payload, &res); err != nil {
			t.Fatalf("解析 host_scan_result: %v", err)
		}
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("10s 内未收到 host_scan_result 帧")
		return tunnel.HostScanResult{}
	}
}

// newScanAgent 生成节点凭据密钥并构造测试 Agent
func newScanAgent(t *testing.T) (*Agent, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	return &Agent{encPriv: key}, &key.PublicKey
}

// TestHostScanReturnsFingerprint 验证目标可达且口令正确时返回成功项与主机密钥指纹
func TestHostScanReturnsFingerprint(t *testing.T) {
	const password = "scan-secret"
	host, port, wantFP := startExecServer(t, password)
	agent, pub := newScanAgent(t)

	env := encodeHostScanRequest(t, pub, "scan-ok", []string{host}, port, "tester", password, 1000)
	res := runHostScan(t, agent, env)
	if res.Error != "" {
		t.Fatalf("顶层 error = %q，期望为空", res.Error)
	}
	if len(res.Results) != 1 {
		t.Fatalf("结果数 = %d，期望 1", len(res.Results))
	}
	item := res.Results[0]
	if item.Address != host || !item.OK {
		t.Fatalf("结果项 = %+v，期望地址 %s 且 ok=true", item, host)
	}
	if item.SSHHostKey != wantFP {
		t.Fatalf("ssh_host_key = %q，期望 %q", item.SSHHostKey, wantFP)
	}
}

// TestHostScanWrongPasswordFails 验证错误口令返回失败项且错误信息不泄露密码明文
func TestHostScanWrongPasswordFails(t *testing.T) {
	const goodPassword = "correct-secret"
	const wrongPassword = "wrong-secret"
	host, port, _ := startExecServer(t, goodPassword)
	agent, pub := newScanAgent(t)

	env := encodeHostScanRequest(t, pub, "scan-badpw", []string{host}, port, "tester", wrongPassword, 1000)
	res := runHostScan(t, agent, env)
	if res.Error != "" {
		t.Fatalf("顶层 error = %q，期望为空", res.Error)
	}
	if len(res.Results) != 1 {
		t.Fatalf("结果数 = %d，期望 1", len(res.Results))
	}
	item := res.Results[0]
	if item.OK {
		t.Fatalf("错误口令应返回 ok=false，实际 %+v", item)
	}
	if item.Error == "" {
		t.Fatal("失败项应包含错误说明")
	}
	if strings.Contains(item.Error, wrongPassword) {
		t.Fatalf("错误信息泄露密码明文: %q", item.Error)
	}
}

// TestHostScanHonorsPerTargetTimeout 验证单目标超时生效并快速返回失败项
func TestHostScanHonorsPerTargetTimeout(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听静默端口: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// 接受连接但永不发送 SSH 握手数据，模拟黑洞端口
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	agent, pub := newScanAgent(t)

	env := encodeHostScanRequest(t, pub, "scan-timeout", []string{addr.IP.String()}, addr.Port, "tester", "scan-secret", 100)
	start := time.Now()
	res := runHostScan(t, agent, env)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("扫描耗时 %v，超过 2s", elapsed)
	}
	if res.Error != "" {
		t.Fatalf("顶层 error = %q，期望为空", res.Error)
	}
	if len(res.Results) != 1 || res.Results[0].OK {
		t.Fatalf("结果 = %+v，期望 1 项失败", res.Results)
	}
}

// TestHostScanRejectsInvalidPayload 验证各类非法载荷返回顶层错误且不 panic
func TestHostScanRejectsInvalidPayload(t *testing.T) {
	agent, _ := newScanAgent(t)
	base := tunnel.HostScanRequest{
		Targets:       []string{"127.0.0.1"},
		Port:          22,
		Username:      "tester",
		CiphertextB64: "Zm9v",
		TimeoutMS:     1000,
	}
	tooMany := make([]string, tunnel.HostScanMaxTargets+1)
	for i := range tooMany {
		tooMany[i] = "127.0.0.1"
	}
	cases := map[string]tunnel.HostScanRequest{
		"空 targets": func() tunnel.HostScanRequest { r := base; r.Targets = nil; return r }(),
		"1025 个目标":  func() tunnel.HostScanRequest { r := base; r.Targets = tooMany; return r }(),
		"非法 IP":     func() tunnel.HostScanRequest { r := base; r.Targets = []string{"not-ip"}; return r }(),
		"端口 0":      func() tunnel.HostScanRequest { r := base; r.Port = 0; return r }(),
		"空用户名":      func() tunnel.HostScanRequest { r := base; r.Username = ""; return r }(),
		"空密文":       func() tunnel.HostScanRequest { r := base; r.CiphertextB64 = ""; return r }(),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			env := encodeHostScanPayload(t, "scan-invalid", req)
			res := runHostScan(t, agent, env)
			if res.Error == "" {
				t.Fatalf("非法载荷应返回顶层 error，实际 %+v", res)
			}
		})
	}
}

// TestHostScanDecryptFailure 验证密文无法解密时返回顶层错误且不泄露密文内容
func TestHostScanDecryptFailure(t *testing.T) {
	agent, _ := newScanAgent(t)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("生成随机密文: %v", err)
	}
	cipherB64 := base64.StdEncoding.EncodeToString(raw)
	req := tunnel.HostScanRequest{
		Targets:       []string{"127.0.0.1"},
		Port:          22,
		Username:      "tester",
		CiphertextB64: cipherB64,
		TimeoutMS:     1000,
	}
	env := encodeHostScanPayload(t, "scan-decrypt", req)
	res := runHostScan(t, agent, env)
	if res.Error == "" {
		t.Fatal("解密失败应返回顶层 error")
	}
	if strings.Contains(res.Error, cipherB64) {
		t.Fatalf("错误信息泄露密文: %q", res.Error)
	}
}
