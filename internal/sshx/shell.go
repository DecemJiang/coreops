// 文件名: shell.go
// 描述: SSH 交互 shell：请求 PTY 后启动 shell，提供读写、窗口调整与关闭
// 作者: 江超欢
// 创建日期: 2026-12-11
package sshx

import (
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

// Shell 一个已开启 PTY 的远端交互 shell
type Shell struct {
	session *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
}

// OpenShell 为客户端打开交互 shell，先请求 PTY 再启动 shell
func OpenShell(client *ssh.Client, cols, rows uint16) (*Shell, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("创建 SSH 会话: %w", err)
	}
	// 管道必须在 Shell 启动前建立；远端通道关闭时 stdout 读到 EOF
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("获取 shell 输入: %w", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("获取 shell 输出: %w", err)
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm-256color", int(rows), int(cols), modes); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("请求 PTY: %w", err)
	}
	if err := session.Shell(); err != nil {
		_ = session.Close()
		return nil, fmt.Errorf("启动 shell: %w", err)
	}
	return &Shell{session: session, stdin: stdin, stdout: stdout}, nil
}

// Read 读取 shell 输出，受会话生命周期管理
func (s *Shell) Read(p []byte) (int, error) {
	return s.stdout.Read(p)
}

// Write 写入 shell 输入，受会话生命周期管理
func (s *Shell) Write(p []byte) (int, error) {
	return s.stdin.Write(p)
}

// Resize 调整远端 PTY 窗口大小
func (s *Shell) Resize(cols, rows uint16) error {
	if err := s.session.WindowChange(int(rows), int(cols)); err != nil {
		return fmt.Errorf("调整终端窗口: %w", err)
	}
	return nil
}

// Close 关闭 shell 会话与输入管道，可重复调用
func (s *Shell) Close() error {
	_ = s.stdin.Close()
	return s.session.Close()
}
