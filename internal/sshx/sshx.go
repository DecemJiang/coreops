// 文件名: sshx.go
// 描述: 节点侧 SSH 连接：按主机地址与端口建立客户端连接，M1 记录主机密钥指纹
// 作者: 江超欢
// 创建日期: 2026-12-11
package sshx

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// dialTimeout 建链与握手超时；小于中心等待 terminal_opened 的 10s
const dialTimeout = 8 * time.Second

// Dial 建立 SSH 客户端连接；address 与 port 分开传入，统一用 net.JoinHostPort 拼接
func Dial(ctx context.Context, address string, port int, username, secret string) (*ssh.Client, error) {
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	cfg := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{ssh.Password(secret)},
		// shortcut: host key pinning deferred to M2；M1 接受任意主机密钥，只记录其指纹供审计
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			log.Printf("SSH %s 主机密钥指纹 %s", addr, ssh.FingerprintSHA256(key))
			return nil
		},
		Timeout: dialTimeout,
	}

	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 SSH %s: %w", addr, err)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SSH 握手 %s: %w", addr, err)
	}
	return ssh.NewClient(clientConn, chans, reqs), nil
}
