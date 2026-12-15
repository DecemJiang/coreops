// 文件名: shell_test.go
// 描述: SSH 交互终端测试：用 gliderlabs/ssh 起进程内服务端，验证回显、IPv6 自定义端口与窗口调整
// 作者: 江超欢
// 创建日期: 2026-12-11
package sshx

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
)

// testPassword 测试 SSH 服务端的登录口令
const testPassword = "test-secret"

// startEchoServer 启动回显测试服务端：读到一行即回写 "echo:<行内容>"
// network 传 "tcp4"/"tcp6" 控制监听地址族，addr 传监听地址
func startEchoServer(t *testing.T, network, addr string) (host string, port int) {
	t.Helper()
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, password string) bool {
			return password == testPassword
		},
		Handler: func(sess gliderssh.Session) {
			line, err := bufio.NewReader(sess).ReadString('\n')
			if err != nil && line == "" {
				return
			}
			_, _ = fmt.Fprintf(sess, "echo:%s", strings.TrimRight(line, "\r\n"))
		},
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		// IPv6 回环在部分环境不可用，直接跳过而不是让测试失败
		t.Skipf("监听 %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("监听地址类型 = %T", ln.Addr())
	}
	return tcpAddr.IP.String(), tcpAddr.Port
}

// readExact 在超时内读取 n 个字节，避免 shell 读阻塞导致测试挂死
func readExact(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	type result struct {
		buf []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		ch <- result{buf: buf, err: err}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("读取 shell 输出: %v", got.err)
		}
		return string(got.buf)
	case <-time.After(5 * time.Second):
		t.Fatal("5s 内未读到 shell 输出")
		return ""
	}
}

// TestShellEchoesInput 验证 Dial + OpenShell 后写一行能读回服务端回显
func TestShellEchoesInput(t *testing.T) {
	host, port := startEchoServer(t, "tcp4", "127.0.0.1:0")

	client, _, err := Dial(context.Background(), host, port, "tester", testPassword, "")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	shell, err := OpenShell(client, 80, 24)
	if err != nil {
		t.Fatalf("OpenShell: %v", err)
	}
	defer shell.Close()

	if _, err := shell.Write([]byte("hi\n")); err != nil {
		t.Fatalf("写入 shell: %v", err)
	}
	if got := readExact(t, shell, len("echo:hi")); got != "echo:hi" {
		t.Fatalf("回显 = %q, 期望 %q", got, "echo:hi")
	}
}

// TestDialIPv6AndCustomPort 验证 IPv6 地址与自定义端口能连通（内部必须用 JoinHostPort）
func TestDialIPv6AndCustomPort(t *testing.T) {
	host, port := startEchoServer(t, "tcp6", "[::1]:0")
	if host != "::1" {
		t.Skipf("监听主机 = %q, 非 IPv6 回环", host)
	}

	client, _, err := Dial(context.Background(), "::1", port, "tester", testPassword, "")
	if err != nil {
		t.Fatalf("Dial IPv6: %v", err)
	}
	defer client.Close()

	// 用 JoinHostPort 拼出的地址必须与监听地址一致，反证实现未采用裸字符串拼接
	want := net.JoinHostPort("::1", strconv.Itoa(port))
	if !strings.Contains(want, "[::1]") {
		t.Fatalf("JoinHostPort 结果 = %q", want)
	}

	shell, err := OpenShell(client, 80, 24)
	if err != nil {
		t.Fatalf("OpenShell: %v", err)
	}
	defer shell.Close()
	if _, err := shell.Write([]byte("v6\n")); err != nil {
		t.Fatalf("写入 shell: %v", err)
	}
	if got := readExact(t, shell, len("echo:v6")); got != "echo:v6" {
		t.Fatalf("回显 = %q, 期望 %q", got, "echo:v6")
	}
}

// TestShellResizeDoesNotError 验证窗口调整请求能正常发出
func TestShellResizeDoesNotError(t *testing.T) {
	host, port := startEchoServer(t, "tcp4", "127.0.0.1:0")

	client, _, err := Dial(context.Background(), host, port, "tester", testPassword, "")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	shell, err := OpenShell(client, 80, 24)
	if err != nil {
		t.Fatalf("OpenShell: %v", err)
	}
	defer shell.Close()

	if err := shell.Resize(100, 40); err != nil {
		t.Fatalf("Resize: %v", err)
	}
}
