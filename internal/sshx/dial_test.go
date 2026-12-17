// 文件名: dial_test.go
// 描述: SSH 主机密钥固定测试：匹配放行、不匹配拒绝并返回观察指纹
// 作者: 江超欢
// 创建日期: 2026-12-15
package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"golang.org/x/crypto/ssh"
)

// startKeyedServer 启动带已知主机密钥的测试 SSH 服务端，返回地址、端口与指纹
func startKeyedServer(t *testing.T) (string, int, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成主机密钥: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("构造主机密钥签名器: %v", err)
	}
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, password string) bool {
			return password == testPassword
		},
		Handler: func(gliderssh.Session) {},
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

// TestDialRejectsHostKeyMismatch 验证指纹不匹配返回 ErrHostKeyMismatch 并回传观察值
func TestDialRejectsHostKeyMismatch(t *testing.T) {
	host, port, wantFP := startKeyedServer(t)
	client, observed, err := Dial(context.Background(), host, port, "tester", testPassword, "SHA256:wrong")
	if client != nil {
		_ = client.Close()
		t.Fatal("指纹不匹配不应返回可用客户端")
	}
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("err = %v, 期望 ErrHostKeyMismatch", err)
	}
	if observed != wantFP {
		t.Fatalf("observed = %q, 期望 %q", observed, wantFP)
	}
}

// TestDialPinsHostKey 验证指纹匹配时连接成功并回传同一指纹
func TestDialPinsHostKey(t *testing.T) {
	host, port, wantFP := startKeyedServer(t)
	client, observed, err := Dial(context.Background(), host, port, "tester", testPassword, wantFP)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	if observed != wantFP {
		t.Fatalf("observed = %q, 期望 %q", observed, wantFP)
	}
}

// TestDialEmptyFingerprintReportsObserved 验证未固定指纹时放行并回传观察值
func TestDialEmptyFingerprintReportsObserved(t *testing.T) {
	host, port, wantFP := startKeyedServer(t)
	client, observed, err := Dial(context.Background(), host, port, "tester", testPassword, "")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	if observed != wantFP {
		t.Fatalf("observed = %q, 期望 %q", observed, wantFP)
	}
}

// TestDialHandshakeDeadline 验证目标只接受 TCP 不发 SSH banner 时按 ctx 期限返回错误
func TestDialHandshakeDeadline(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听静默端口: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	client, _, err := Dial(ctx, addr.IP.String(), addr.Port, "tester", testPassword, "SHA256:abc")
	elapsed := time.Since(start)
	if err == nil {
		_ = client.Close()
		t.Fatal("静默目标握手应超时失败")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("握手超时耗时 %v，期望 2s 内返回", elapsed)
	}
}

// TestDialClearsDeadlineAfterHandshake 验证握手成功后清除 deadline，长连接不受建链超时影响
func TestDialClearsDeadlineAfterHandshake(t *testing.T) {
	host, port, _ := startKeyedServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	client, _, err := Dial(ctx, host, port, "tester", testPassword, "")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()
	time.Sleep(500 * time.Millisecond)

	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("握手后连接不应受建链 deadline 影响: %v", err)
	}
	_ = session.Close()
}
