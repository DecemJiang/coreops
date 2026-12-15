// 文件名: recording_test.go
// 描述: 节点侧录像测试：重复打开不截断在用文件、启动清理只删过期录像
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/recording"
	"github.com/coreops/coreops/internal/tunnel"
)

// startStickyEchoServer 启动会持续回显行的 SSH 服务端，便于在同一会话上做多次操作
func startStickyEchoServer(t *testing.T, password string) (string, int) {
	t.Helper()
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, got string) bool { return got == password },
		Handler: func(sess gliderssh.Session) {
			scanner := bufio.NewScanner(sess)
			for scanner.Scan() {
				_, _ = fmt.Fprintf(sess, "echo:%s\n", scanner.Text())
			}
		},
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试 SSH 服务端: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// TestDuplicateOpenDoesNotTruncateRecording 校验同一会话重复打开被拒且不截断在用录制文件
func TestDuplicateOpenDoesNotTruncateRecording(t *testing.T) {
	const password = "terminal-secret"
	host, port := startStickyEchoServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	dataDir := t.TempDir()
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession), cfg: Config{DataDir: dataDir}}
	t.Cleanup(agent.closeTerminals)

	frames := make(chan tunnel.Envelope, 64)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	sessionID := uuid.NewString()
	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-1", sessionID, host, port, password, ""))
	if opened := waitFrame(t, frames, tunnel.TypeTerminalOpened); opened.ID != "req-1" {
		t.Fatalf("terminal_opened ID = %q, 期望 req-1", opened.ID)
	}

	dataPayload, err := json.Marshal(map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("hi\n"))})
	if err != nil {
		t.Fatalf("编码终端数据: %v", err)
	}
	agent.handleTerminal(send, tunnel.Envelope{Type: tunnel.TypeTerminalData, SessionID: sessionID, Payload: dataPayload})
	waitData(t, frames, sessionID, "echo:hi", 3*time.Second)

	path := filepath.Join(dataDir, "rec", sessionID+".cast")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取在用录制文件: %v", err)
	}
	if len(before) == 0 {
		t.Fatal("录制文件不应为空")
	}

	// 重复打开同一会话必须被拒绝
	agent.handleTerminal(send, encodeTerminalOpen(t, &key.PublicKey, "req-dup", sessionID, host, port, password, ""))
	dup := waitFrame(t, frames, tunnel.TypeError)
	if dup.ID != "req-dup" {
		t.Fatalf("重复打开错误帧 ID = %q, 期望 req-dup", dup.ID)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("重复打开后读取录制文件: %v", err)
	}
	// 被拒的打开不得截断或覆盖已有内容
	if !bytes.HasPrefix(after, before) || len(after) < len(before) {
		t.Fatalf("录制文件被截断：before=%d 字节 after=%d 字节", len(before), len(after))
	}
}

// TestCleanupRecordingsOnlyRemovesExpired 校验启动清理只删除超过保留期的 .cast
func TestCleanupRecordingsOnlyRemovesExpired(t *testing.T) {
	dataDir := t.TempDir()
	recDir := filepath.Join(dataDir, "rec")
	if err := os.MkdirAll(recDir, 0o750); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(recDir, "old.cast")
	recentPath := filepath.Join(recDir, "recent.cast")
	for _, p := range []string{oldPath, recentPath} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	oldTime := now.Add(-recordingMaxAge - time.Hour)
	recentTime := now.Add(-time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(recentPath, recentTime, recentTime); err != nil {
		t.Fatal(err)
	}

	var logs strings.Builder
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	cleanupRecordings(dataDir, now)

	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("过期录像应被删除，stat err = %v", err)
	}
	if _, err := os.Stat(recentPath); err != nil {
		t.Fatalf("近期录像不应被删除: %v", err)
	}
	// 过期未上传录像的清理不能静默
	if !strings.Contains(logs.String(), oldPath) {
		t.Fatalf("清理过期录像应记录日志，实际日志: %q", logs.String())
	}
}

// TestResumeRecordingsResendsFromSeqOne 校验启动/注册后按元数据整段重发录像，最后一帧 last=true 且 ack 后删除文件
func TestResumeRecordingsResendsFromSeqOne(t *testing.T) {
	dataDir := t.TempDir()
	recDir := filepath.Join(dataDir, "rec")
	if err := os.MkdirAll(recDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sessionID := uuid.NewString()
	// 构造跨多个分块的内容
	content := bytes.Repeat([]byte("x"), recording.UploadChunkSize*2)
	content = append(content, []byte("tail")...)
	castPath := filepath.Join(recDir, sessionID+".cast")
	if err := os.WriteFile(castPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := json.Marshal(pendingRecording{TerminalSessionID: sessionID, LastSeq: 3})
	if err != nil {
		t.Fatalf("编码元数据: %v", err)
	}
	metaPath := filepath.Join(recDir, sessionID+".json")
	if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
		t.Fatal(err)
	}

	agent := &Agent{cfg: Config{DataDir: dataDir}, terminals: make(map[string]*terminalSession)}
	var (
		seqs      []uint64
		lastFlags []bool
		data      []byte
	)
	send := func(env tunnel.Envelope) error {
		if env.Type != tunnel.TypeRecordingUpload {
			t.Fatalf("意外帧类型 %q", env.Type)
		}
		var payload recordingUploadPayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("解析录像分块: %v", err)
		}
		if payload.SessionID != sessionID {
			t.Fatalf("session_id = %q, 期望 %q", payload.SessionID, sessionID)
		}
		raw, err := base64.StdEncoding.DecodeString(payload.DataB64)
		if err != nil {
			t.Fatalf("解码录像分块: %v", err)
		}
		seqs = append(seqs, payload.Seq)
		lastFlags = append(lastFlags, payload.Last)
		data = append(data, raw...)
		// 模拟中心立即 ack
		agent.handleRecordingAck(env.ID)
		return nil
	}

	agent.resumeRecordings(send)

	if len(seqs) != 3 {
		t.Fatalf("分块数 = %d, 期望 3（seq=%v）", len(seqs), seqs)
	}
	for i, seq := range seqs {
		if seq != uint64(i+1) {
			t.Fatalf("第 %d 块 seq = %d, 期望 %d", i, seq, i+1)
		}
		if lastFlags[i] != (i == len(seqs)-1) {
			t.Fatalf("第 %d 块 last = %v, 期望 %v", i, lastFlags[i], i == len(seqs)-1)
		}
	}
	if !bytes.Equal(data, content) {
		t.Fatalf("重发内容长度 = %d, 期望 %d", len(data), len(content))
	}
	if _, err := os.Stat(castPath); !os.IsNotExist(err) {
		t.Fatalf(".cast 应在收到最后 ack 后删除，stat err = %v", err)
	}
	if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
		t.Fatalf(".json 应在收到最后 ack 后删除，stat err = %v", err)
	}
}
