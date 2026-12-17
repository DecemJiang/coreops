// 文件名: collect_test.go
// 描述: 节点主机信息采集测试：验证输出解析、固定指纹采集成功、空指纹拒绝、指纹不匹配与脚本失败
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
	"sync/atomic"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/tunnel"
)

// collectRun 记录假 SSH 服务端收到的命令与 stdin
type collectRun struct {
	cmd   string
	stdin string
}

// startCollectServer 启动主机信息采集测试 SSH 服务端，按指定输出与退出码响应
func startCollectServer(t *testing.T, password, output string, exitCode int) (string, int, string, <-chan collectRun) {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成测试主机密钥: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("构造主机密钥签名器: %v", err)
	}
	runs := make(chan collectRun, 4)
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, got string) bool { return got == password },
		Handler: func(sess gliderssh.Session) {
			data, _ := io.ReadAll(sess)
			runs <- collectRun{cmd: sess.RawCommand(), stdin: string(data)}
			_, _ = io.WriteString(sess, output)
			if exitCode != 0 {
				_ = sess.Exit(exitCode)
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
	return addr.IP.String(), addr.Port, ssh.FingerprintSHA256(signer.PublicKey()), runs
}

// encodeHostCollectRequest 组装 host_collect 帧，凭据用节点公钥按 RSA-OAEP SHA-256 加密
func encodeHostCollectRequest(t *testing.T, pub *rsa.PublicKey, reqID string, req tunnel.HostCollectRequest, password string) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	req.CiphertextB64 = base64.StdEncoding.EncodeToString(ciphertext)
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("编码 host_collect 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeHostCollect, ID: reqID, Payload: payload}
}

// runHostCollect 同步执行一次主机信息采集并返回 host_collect_result 载荷
func runHostCollect(t *testing.T, agent *Agent, env tunnel.Envelope) tunnel.HostCollectResult {
	t.Helper()
	frames := make(chan tunnel.Envelope, 4)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}
	agent.handleHostCollect(send, env)
	select {
	case got := <-frames:
		if got.Type != tunnel.TypeHostCollectResult {
			t.Fatalf("帧类型 = %q，期望 host_collect_result", got.Type)
		}
		if got.ID != env.ID {
			t.Fatalf("host_collect_result ID = %q，期望 %q", got.ID, env.ID)
		}
		if got.SessionID != "" {
			t.Fatalf("host_collect_result 不应带 session_id，实际 %q", got.SessionID)
		}
		var res tunnel.HostCollectResult
		if err := json.Unmarshal(got.Payload, &res); err != nil {
			t.Fatalf("解析 host_collect_result: %v", err)
		}
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("10s 内未收到 host_collect_result 帧")
		return tunnel.HostCollectResult{}
	}
}

// TestParseCollectOutput 表驱动验证采集输出的逐字段解析与缺失字段处理
func TestParseCollectOutput(t *testing.T) {
	cases := []struct {
		name     string
		stdout   string
		hostname string
		osName   string
		cpu      *int
		memMB    *int
		diskGB   *int
	}{
		{
			name:     "完整输出",
			stdout:   "HOST=web-01\nOS=Ubuntu 24.04 LTS\nCPU=8\nMEM=8163040\nDISK=104857600\n",
			hostname: "web-01",
			osName:   "Ubuntu 24.04 LTS",
			cpu:      intPtr(8),
			memMB:    intPtr(7972),
			diskGB:   intPtr(100),
		},
		{
			name:     "部分输出与非法数值",
			stdout:   "HOST=web-01\nDISK=bad\n",
			hostname: "web-01",
		},
		{
			name:   "空输出",
			stdout: "",
		},
		{
			name:   "乱码与非正值",
			stdout: "garbage\x00\nnoeq\nCPU=-1\nMEM=0\nDISK=\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hostname, osName, cpu, memMB, diskGB := parseCollectOutput(tc.stdout)
			if hostname != tc.hostname || osName != tc.osName {
				t.Fatalf("hostname/os = %q/%q，期望 %q/%q", hostname, osName, tc.hostname, tc.osName)
			}
			assertIntPtr(t, "cpu", cpu, tc.cpu)
			assertIntPtr(t, "memMB", memMB, tc.memMB)
			assertIntPtr(t, "diskGB", diskGB, tc.diskGB)
		})
	}
}

// intPtr 返回整型指针，便于表驱动断言
func intPtr(v int) *int { return &v }

// assertIntPtr 断言整型指针的 nil 与数值一致
func assertIntPtr(t *testing.T, name string, got, want *int) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Fatalf("%s = %v，期望 %v", name, got, want)
	}
	if got != nil && *got != *want {
		t.Fatalf("%s = %d，期望 %d", name, *got, *want)
	}
}

// TestHostCollectSuccess 验证正确指纹下经 sh -s stdin 执行固定脚本并解析五字段成功
func TestHostCollectSuccess(t *testing.T) {
	const password = "collect-secret"
	const output = "HOST=web-01\nOS=Ubuntu 24.04 LTS\nCPU=8\nMEM=8163040\nDISK=104857600\n"
	host, port, fp, runs := startCollectServer(t, password, output, 0)
	agent, pub := newScanAgent(t)

	req := tunnel.HostCollectRequest{
		Address:   host,
		Port:      port,
		Username:  "tester",
		HostKeyFP: fp,
		TimeoutMS: 2000,
	}
	res := runHostCollect(t, agent, encodeHostCollectRequest(t, pub, "collect-ok", req, password))
	if res.Status != "ok" {
		t.Fatalf("status = %q（error=%q），期望 ok", res.Status, res.Error)
	}
	if res.Hostname != "web-01" || res.OS != "Ubuntu 24.04 LTS" {
		t.Fatalf("hostname/os = %q/%q", res.Hostname, res.OS)
	}
	assertIntPtr(t, "cpu_cores", res.CPUCores, intPtr(8))
	assertIntPtr(t, "mem_mb", res.MemMB, intPtr(7972))
	assertIntPtr(t, "disk_gb", res.DiskGB, intPtr(100))

	select {
	case run := <-runs:
		if run.cmd != "sh -s" {
			t.Fatalf("远端命令 = %q，期望 sh -s", run.cmd)
		}
		if run.stdin != collectScript {
			t.Fatal("stdin 应为固定的只读采集脚本")
		}
	case <-time.After(time.Second):
		t.Fatal("假 SSH 服务端未收到脚本执行请求")
	}
}

// TestHostCollectRequiresFingerprint 验证空指纹直接失败且不发起 SSH 连接
func TestHostCollectRequiresFingerprint(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试端口: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	agent, pub := newScanAgent(t)

	req := tunnel.HostCollectRequest{
		Address:   addr.IP.String(),
		Port:      addr.Port,
		Username:  "tester",
		HostKeyFP: "",
		TimeoutMS: 1000,
	}
	res := runHostCollect(t, agent, encodeHostCollectRequest(t, pub, "collect-no-fp", req, "collect-secret"))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	time.Sleep(100 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatalf("空指纹不应发起连接，实际接受 %d 次", accepted.Load())
	}
}

// TestHostCollectRejectsHostKeyMismatch 验证指纹不匹配时失败且错误不含凭据明文
func TestHostCollectRejectsHostKeyMismatch(t *testing.T) {
	const password = "collect-secret"
	host, port, _, _ := startCollectServer(t, password, "HOST=web-01\n", 0)
	agent, pub := newScanAgent(t)

	req := tunnel.HostCollectRequest{
		Address:   host,
		Port:      port,
		Username:  "tester",
		HostKeyFP: "SHA256:wrong",
		TimeoutMS: 2000,
	}
	res := runHostCollect(t, agent, encodeHostCollectRequest(t, pub, "collect-mismatch", req, password))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if res.Error == "" {
		t.Fatal("指纹不匹配应返回错误说明")
	}
	if strings.Contains(res.Error, password) {
		t.Fatalf("错误信息泄露密码明文: %q", res.Error)
	}
}

// TestHostCollectHandshakeTimeout 验证目标只接受 TCP 不发 SSH banner 时按 TimeoutMS 及时失败且不挂起
func TestHostCollectHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听静默端口: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	agent, pub := newScanAgent(t)

	req := tunnel.HostCollectRequest{
		Address:   addr.IP.String(),
		Port:      addr.Port,
		Username:  "tester",
		HostKeyFP: "SHA256:expected",
		TimeoutMS: 150,
	}
	start := time.Now()
	res := runHostCollect(t, agent, encodeHostCollectRequest(t, pub, "collect-handshake-timeout", req, "collect-secret"))
	elapsed := time.Since(start)
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if res.Error == "" {
		t.Fatal("超时应返回非空安全错误文案")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("采集耗时 %v，期望 2s 内返回", elapsed)
	}
	if accepted.Load() == 0 {
		t.Fatal("目标应已接受 TCP 连接")
	}
}

// TestHostCollectScriptFailure 验证脚本非零退出时返回 failed
func TestHostCollectScriptFailure(t *testing.T) {
	const password = "collect-secret"
	host, port, fp, _ := startCollectServer(t, password, "HOST=web-01\n", 1)
	agent, pub := newScanAgent(t)

	req := tunnel.HostCollectRequest{
		Address:   host,
		Port:      port,
		Username:  "tester",
		HostKeyFP: fp,
		TimeoutMS: 2000,
	}
	res := runHostCollect(t, agent, encodeHostCollectRequest(t, pub, "collect-exit", req, password))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
}
