// 文件名: sshx.go
// 描述: 节点侧 SSH 连接：按主机地址与端口建立客户端连接，M1 记录主机密钥指纹
// 作者: 江超欢
// 创建日期: 2026-12-11
package sshx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrHostKeyMismatch 观察到的主机密钥指纹与期望值不一致
var ErrHostKeyMismatch = errors.New("SSH 主机密钥指纹不匹配")

// dialTimeout 建链与握手超时；小于中心等待 terminal_opened 的 10s
const dialTimeout = 8 * time.Second

// Dial 建立 SSH 客户端连接并返回连接与观察到的指纹；
// wantFingerprint 非空且与远端不一致时返回 ErrHostKeyMismatch
func Dial(ctx context.Context, address string, port int, username, secret, wantFingerprint string) (*ssh.Client, string, error) {
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	var (
		observed      string
		hostKeyFailed bool
	)
	cfg := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{ssh.Password(secret)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			observed = ssh.FingerprintSHA256(key)
			log.Printf("SSH %s 主机密钥指纹 %s", addr, observed)
			if wantFingerprint != "" && observed != wantFingerprint {
				hostKeyFailed = true
				return ErrHostKeyMismatch
			}
			return nil
		},
		Timeout: dialTimeout,
	}

	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", fmt.Errorf("连接 SSH %s: %w", addr, err)
	}
	// ssh.ClientConfig.Timeout 不约束 NewClientConn 握手读，改用连接 deadline 兜底；
	// 取 ctx deadline 与 dialTimeout 中较早者，避免无 banner 目标永久挂起
	deadline := time.Now().Add(dialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("设置 SSH %s 握手超时: %w", addr, err)
	}
	clientConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		// 指纹回调失败时统一包装为 ErrHostKeyMismatch，避免底层握手错误丢失语义
		if hostKeyFailed || errors.Is(err, ErrHostKeyMismatch) {
			return nil, observed, fmt.Errorf("SSH 握手 %s: %w", addr, ErrHostKeyMismatch)
		}
		return nil, observed, fmt.Errorf("SSH 握手 %s: %w", addr, err)
	}
	// 握手完成后清除 deadline，保证终端/SFTP 等长连接不受建链超时影响
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = clientConn.Close()
		return nil, observed, fmt.Errorf("清除 SSH %s 握手超时: %w", addr, err)
	}
	return ssh.NewClient(clientConn, chans, reqs), observed, nil
}
