// 文件名: probe.go
// 描述: 节点侧 SSH 探测：用口令验证登录并读取主机密钥指纹后立即断开连接
// 作者: 江超欢
// 创建日期: 2026-12-17
package sshx

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// probeTimeout ctx 未设置截止时间时的探测超时
const probeTimeout = 8 * time.Second

// Probe 使用用户名与口令尝试 SSH 登录并返回主机密钥指纹；
// 成功或失败后均关闭连接，受 ctx 截止时间约束（无则默认 8 秒），错误信息不包含 secret
func Probe(ctx context.Context, address string, port int, username, secret string) (string, error) {
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(probeTimeout)
	}

	var fingerprint string
	cfg := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{ssh.Password(secret)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return nil
		},
		Timeout: probeTimeout,
	}

	conn, err := (&net.Dialer{Timeout: probeTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("连接 SSH %s: %w", addr, err)
	}
	defer conn.Close()
	// 握手同样受截止时间约束，避免服务端静默导致挂起
	if err := conn.SetDeadline(deadline); err != nil {
		return "", fmt.Errorf("设置 SSH %s 超时: %w", addr, err)
	}

	clientConn, _, _, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return "", fmt.Errorf("SSH 探测 %s: %w", addr, err)
	}
	_ = clientConn.Close()
	return fingerprint, nil
}
