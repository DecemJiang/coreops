// 文件名: exec.go
// 描述: 节点命令执行帧处理：解密凭据、建立 SSH 会话执行命令或脚本并回传结果
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// execOutputLimit 单流 stdout/stderr 保留上限，超过后丢弃并标记截断
	execOutputLimit = 1 << 20
	// execDefaultTimeout 未指定 timeout_sec 时的默认执行超时
	execDefaultTimeout = 300 * time.Second
)

// limitedBuffer 只保留前 limit 字节的输出缓冲；超出部分丢弃并记录截断
// 仍返回 len(p) 让上层持续读空远端输出，避免远端因管道写满阻塞
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

// newLimitedBuffer 创建指定上限的输出缓冲
func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

// Write 追加写入，超过上限后只标记截断不再存储
func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.limit - b.buf.Len()
	if room <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > room {
		b.buf.Write(p[:room])
		b.truncated = true
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

// Bytes 返回已保留的输出副本
func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

// Truncated 返回是否发生过截断
func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// handleCommand 处理中心下发的 command_dispatch 并回 command_result；
// 调用方负责在独立协程中执行，避免长命令阻塞隧道读循环
func (a *Agent) handleCommand(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	start := time.Now()
	var req tunnel.CommandDispatch
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		a.replyCommandResult(send, env.ID, tunnel.CommandResult{
			Status:     "failed",
			Error:      "命令分发载荷非法",
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	res := a.executeCommand(&req, start)
	a.replyCommandResult(send, env.ID, res)
}

// executeCommand 校验参数、解密凭据、建立 SSH 会话并按 kind 执行命令或脚本
func (a *Agent) executeCommand(req *tunnel.CommandDispatch, start time.Time) (res tunnel.CommandResult) {
	res = tunnel.CommandResult{TaskID: req.TaskID, HostID: req.HostID, Status: "failed"}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	if req.Address == "" || req.Port <= 0 || req.Port > 65535 || req.Username == "" || req.CiphertextB64 == "" {
		res.Error = "命令分发参数不完整"
		return
	}
	var (
		runCmd string
		stdin  []byte
	)
	switch req.Kind {
	case "command":
		if req.Command == "" {
			res.Error = "命令内容不能为空"
			return
		}
		runCmd = req.Command
	case "script":
		script, err := base64.StdEncoding.DecodeString(req.ScriptB64)
		if err != nil {
			res.Error = "脚本内容非法"
			return
		}
		// 脚本经 stdin 直传 bash -s，不落临时文件
		runCmd = "bash -s"
		stdin = script
	case "deploy":
		if len(req.Files) == 0 {
			res.Error = "文件列表不能为空"
			return
		}
	case "rollback":
		if len(req.Backups) == 0 {
			res.Error = "备份清单不能为空"
			return
		}
	default:
		res.Error = fmt.Sprintf("不支持的任务类型: %s", req.Kind)
		return
	}

	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		res.Error = "凭据密文非法"
		return
	}
	secret, err := a.DecryptCredential(ciphertext)
	if err != nil {
		// 错误细节可能含凭据相关内容，只记任务/主机标识，不回传给中心
		log.Printf("节点命令 %s/%s 凭据解密失败", req.TaskID, req.HostID)
		res.Error = "凭据解密失败"
		return
	}

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = execDefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	client, observed, err := sshx.Dial(ctx, req.Address, req.Port, req.Username, secret, req.HostKeyFP)
	res.ObservedHostKey = observed
	if err != nil {
		log.Printf("节点命令 %s/%s 连接 %s 失败: %v", req.TaskID, req.HostID, req.Address, err)
		switch {
		case errors.Is(err, sshx.ErrHostKeyMismatch):
			res.Error = "主机密钥指纹不匹配"
		case ctx.Err() != nil:
			res.Error = "命令执行超时"
		default:
			res.Error = "连接主机失败"
		}
		return
	}
	defer client.Close()

	if req.Kind == "deploy" {
		// 超时同样关闭 SSH 连接以中断 SFTP 操作
		stop := context.AfterFunc(ctx, func() { _ = client.Close() })
		entries, err := a.deployFiles(client, req.TaskID, req.HostID, req.Files, req.Backup)
		stop()
		res.Backup = entries
		if err != nil {
			log.Printf("节点命令 %s/%s 文件分发失败: %v", req.TaskID, req.HostID, err)
			if ctx.Err() != nil {
				res.Error = "命令执行超时"
			} else {
				res.Error = "文件分发失败"
			}
			return
		}
		res.Status = "succeeded"
		return
	}
	if req.Kind == "rollback" {
		stop := context.AfterFunc(ctx, func() { _ = client.Close() })
		err := a.rollbackFiles(client, req.Backups)
		stop()
		if err != nil {
			log.Printf("节点命令 %s/%s 回滚失败: %v", req.TaskID, req.HostID, err)
			if ctx.Err() != nil {
				res.Error = "命令执行超时"
			} else {
				res.Error = "回滚失败"
			}
			return
		}
		res.Status = "succeeded"
		return
	}

	session, err := client.NewSession()
	if err != nil {
		log.Printf("节点命令 %s/%s 创建 SSH 会话失败: %v", req.TaskID, req.HostID, err)
		res.Error = "创建 SSH 会话失败"
		return
	}
	defer session.Close()

	stdout := newLimitedBuffer(execOutputLimit)
	stderr := newLimitedBuffer(execOutputLimit)
	session.Stdout = stdout
	session.Stderr = stderr
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}

	done := make(chan error, 1)
	go func() { done <- session.Run(runCmd) }()

	var runErr error
	select {
	case runErr = <-done:
	case <-ctx.Done():
		// 超时主动关闭会话与连接，保证 Run 协程及时返回
		_ = session.Close()
		_ = client.Close()
		<-done
		res.StdoutB64 = base64.StdEncoding.EncodeToString(stdout.Bytes())
		res.StderrB64 = base64.StdEncoding.EncodeToString(stderr.Bytes())
		res.Truncated = stdout.Truncated() || stderr.Truncated()
		res.Error = "命令执行超时"
		return
	}

	res.StdoutB64 = base64.StdEncoding.EncodeToString(stdout.Bytes())
	res.StderrB64 = base64.StdEncoding.EncodeToString(stderr.Bytes())
	res.Truncated = stdout.Truncated() || stderr.Truncated()
	if runErr == nil {
		res.Status = "succeeded"
		return
	}
	var exitErr *ssh.ExitError
	if errors.As(runErr, &exitErr) {
		// 非零退出码仍算执行完成：带输出返回失败状态
		res.ExitCode = exitErr.ExitStatus()
		res.Status = "failed"
		return
	}
	log.Printf("节点命令 %s/%s 执行失败: %v", req.TaskID, req.HostID, runErr)
	res.Error = "执行命令失败"
	return
}

// replyCommandResult 发送 command_result 帧，ID 回显请求且不带 session_id
func (a *Agent) replyCommandResult(send func(tunnel.Envelope) error, id string, res tunnel.CommandResult) {
	payload, err := json.Marshal(res)
	if err != nil {
		log.Printf("编码 command_result 失败: %v", err)
		return
	}
	if err := send(tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: id, Payload: payload}); err != nil {
		log.Printf("command_result 发送失败: %v", err)
	}
}
