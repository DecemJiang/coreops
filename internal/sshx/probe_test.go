// 文件名: probe_test.go
// 描述: SSH 探测测试：正确口令返回指纹、错误口令失败且不泄露口令、遵守 ctx 截止时间
// 作者: 江超欢
// 创建日期: 2026-12-17
package sshx

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// TestProbeSuccessReturnsFingerprint 验证正确密码探测返回的主机密钥指纹与期望一致
func TestProbeSuccessReturnsFingerprint(t *testing.T) {
	host, port, wantFP := startKeyedServer(t)
	fp, err := Probe(context.Background(), host, port, "tester", testPassword)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if fp != wantFP {
		t.Fatalf("fingerprint = %q, 期望 %q", fp, wantFP)
	}
}

// TestProbeWrongPasswordFails 验证错误密码返回错误，且错误文本不含正确密码或尝试密码
func TestProbeWrongPasswordFails(t *testing.T) {
	host, port, _ := startKeyedServer(t)
	const tried = "wrong-password-xyz"
	fp, err := Probe(context.Background(), host, port, "tester", tried)
	if err == nil {
		t.Fatalf("错误密码应失败，却返回指纹 %q", fp)
	}
	msg := err.Error()
	if strings.Contains(msg, testPassword) || strings.Contains(msg, tried) {
		t.Fatalf("错误信息泄露口令: %q", msg)
	}
}

// TestProbeHonorsContextTimeout 验证服务端不回数据时 Probe 受 ctx 截止时间约束并快速返回错误
func TestProbeHonorsContextTimeout(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听静默端口: %v", err)
	}
	connCh := make(chan net.Conn, 1)
	go func() {
		if conn, err := ln.Accept(); err == nil {
			connCh <- conn
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case conn := <-connCh:
			_ = conn.Close()
		default:
		}
	})
	addr := ln.Addr().(*net.TCPAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Probe(ctx, addr.IP.String(), addr.Port, "tester", testPassword)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("静默服务端应超时失败")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Probe 耗时 %v，超过 2s", elapsed)
	}
}
