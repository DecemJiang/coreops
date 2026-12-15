// 文件名: sftp_test.go
// 描述: 节点 SFTP 帧处理测试：用 gliderlabs/ssh + pkg/sftp 服务端验证列目录、分块下载、分块上传与路径校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/tunnel"
)

// startSFTPTestServer 启动支持 sftp 子系统的测试 SSH 服务端
func startSFTPTestServer(t *testing.T, password string) (string, int, string) {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成测试主机密钥: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("构造主机密钥签名器: %v", err)
	}
	srv := &gliderssh.Server{
		PasswordHandler: func(_ gliderssh.Context, got string) bool { return got == password },
		SubsystemHandlers: map[string]gliderssh.SubsystemHandler{
			"sftp": func(sess gliderssh.Session) {
				server, err := pkgsftp.NewServer(sess)
				if err != nil {
					return
				}
				defer server.Close()
				_ = server.Serve()
			},
		},
	}
	srv.AddHostKey(signer)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试 SFTP 服务端: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, ssh.FingerprintSHA256(signer.PublicKey())
}

// encodeSFTPOpen 组装 sftp_open 帧，凭据用节点公钥加密
func encodeSFTPOpen(t *testing.T, pub *rsa.PublicKey, reqID, sessionID, host string, port int, password, hostKeyFP string) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	payload, err := json.Marshal(tunnel.SFTPOpenPayload{
		SessionID:     sessionID,
		Address:       host,
		Port:          port,
		Username:      "tester",
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		HostKeyFP:     hostKeyFP,
	})
	if err != nil {
		t.Fatalf("编码 sftp_open 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeSFTPOpen, ID: reqID, SessionID: sessionID, Payload: payload}
}

// waitSFTPFrame 等待指定类型的帧，超时失败
func waitSFTPFrame(t *testing.T, frames <-chan tunnel.Envelope, typ string) tunnel.Envelope {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case env := <-frames:
			if env.Type == typ {
				return env
			}
		case <-deadline:
			t.Fatalf("10s 内未收到 %s 帧", typ)
		}
	}
}

// TestSFTPSessionRoundTrip 验证列目录、分块下载与分块上传
func TestSFTPSessionRoundTrip(t *testing.T) {
	const password = "sftp-secret"
	host, port, _ := startSFTPTestServer(t, password)

	dir := t.TempDir()
	seed := []byte("seed-content")
	if err := os.WriteFile(filepath.Join(dir, "seed.txt"), seed, 0o600); err != nil {
		t.Fatal(err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, terminals: make(map[string]*terminalSession), sftps: make(map[string]*sftpSession)}
	t.Cleanup(agent.closeSFTPs)
	frames := make(chan tunnel.Envelope, 64)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	agent.handleSFTP(send, encodeSFTPOpen(t, &key.PublicKey, "req-open", "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a8b", host, port, password, ""))
	waitSFTPFrame(t, frames, tunnel.TypeSFTPOK)

	// 列目录
	listPayload, _ := json.Marshal(tunnel.SFTPListRequest{Path: filepath.ToSlash(dir)})
	agent.handleSFTP(send, tunnel.Envelope{
		Type: tunnel.TypeSFTPList, ID: "req-list",
		SessionID: "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a8b", Payload: listPayload,
	})
	result := waitSFTPFrame(t, frames, tunnel.TypeSFTPListResult)
	var list tunnel.SFTPListResult
	if err := json.Unmarshal(result.Payload, &list); err != nil {
		t.Fatalf("解析列目录结果: %v", err)
	}
	found := false
	for _, e := range list.Entries {
		if e.Name == "seed.txt" && e.Size == int64(len(seed)) && !e.IsDir {
			found = true
		}
	}
	if !found {
		t.Fatalf("列目录结果缺少 seed.txt: %+v", list.Entries)
	}

	// 分块下载
	content := downloadAll(t, agent, send, frames, "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a8b", filepath.ToSlash(filepath.Join(dir, "seed.txt")))
	if !bytes.Equal(content, seed) {
		t.Fatalf("下载内容 = %q, 期望 %q", content, seed)
	}

	// 分块上传 100KB 随机内容
	upload := make([]byte, 100*1024)
	if _, err := rand.Read(upload); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "upload.bin")
	uploadFile(t, agent, send, frames, "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a8b", filepath.ToSlash(dest), upload)

	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("读取上传结果: %v", err)
	}
	if !bytes.Equal(got, upload) {
		t.Fatalf("上传落盘内容长度 %d，期望 %d", len(got), len(upload))
	}

	// 路径穿越被拒绝
	badPayload, _ := json.Marshal(tunnel.SFTPListRequest{Path: "../../etc"})
	agent.handleSFTP(send, tunnel.Envelope{
		Type: tunnel.TypeSFTPList, ID: "req-bad",
		SessionID: "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a8b", Payload: badPayload,
	})
	bad := waitSFTPFrame(t, frames, tunnel.TypeSFTPError)
	if bad.ID != "req-bad" {
		t.Fatalf("非法路径错误帧 ID = %q, 期望 req-bad", bad.ID)
	}
}

// downloadAll 循环请求下载分块直到 eof，返回完整内容
func downloadAll(t *testing.T, agent *Agent, send func(tunnel.Envelope) error, frames <-chan tunnel.Envelope, sessionID, path string) []byte {
	t.Helper()
	var out []byte
	var offset int64
	for {
		payload, _ := json.Marshal(tunnel.SFTPDownloadRequest{Path: path, Offset: offset, MaxLen: tunnel.SFTPChunkSize})
		agent.handleSFTP(send, tunnel.Envelope{
			Type: tunnel.TypeSFTPDownload, ID: "req-dl-" + strconv.FormatInt(offset, 10),
			SessionID: sessionID, Payload: payload,
		})
		env := waitSFTPFrame(t, frames, tunnel.TypeSFTPDownloadChunk)
		var chunk tunnel.SFTPDownloadChunk
		if err := json.Unmarshal(env.Payload, &chunk); err != nil {
			t.Fatalf("解析下载分块: %v", err)
		}
		raw, err := base64.StdEncoding.DecodeString(chunk.DataB64)
		if err != nil {
			t.Fatalf("解码下载分块: %v", err)
		}
		out = append(out, raw...)
		offset += int64(len(raw))
		if chunk.EOF {
			return out
		}
		if len(raw) == 0 {
			t.Fatal("下载返回空分块但未 eof")
		}
	}
}

// uploadFile 按 64KB 分块上传内容，最后发送空尾块
func uploadFile(t *testing.T, agent *Agent, send func(tunnel.Envelope) error, frames <-chan tunnel.Envelope, sessionID, path string, data []byte) {
	t.Helper()
	var seq int
	for offset := 0; offset < len(data); {
		end := offset + tunnel.SFTPChunkSize
		if end > len(data) {
			end = len(data)
		}
		payload, _ := json.Marshal(tunnel.SFTPUploadRequest{
			Path:    path,
			Offset:  int64(offset),
			DataB64: base64.StdEncoding.EncodeToString(data[offset:end]),
			Last:    false,
		})
		agent.handleSFTP(send, tunnel.Envelope{
			Type: tunnel.TypeSFTPUpload, ID: "req-up-" + strconv.Itoa(seq),
			SessionID: sessionID, Payload: payload,
		})
		waitSFTPFrame(t, frames, tunnel.TypeSFTPOK)
		offset = end
		seq++
	}
	last, _ := json.Marshal(tunnel.SFTPUploadRequest{Path: path, Offset: int64(len(data)), Last: true})
	agent.handleSFTP(send, tunnel.Envelope{
		Type: tunnel.TypeSFTPUpload, ID: "req-up-last", SessionID: sessionID, Payload: last,
	})
	waitSFTPFrame(t, frames, tunnel.TypeSFTPOK)
}

// TestSFTPHostKeyMismatchAndObserved 验证 SFTP 打开时校验固定指纹并在回执带回观察值
func TestSFTPHostKeyMismatchAndObserved(t *testing.T) {
	const password = "sftp-secret"
	host, port, wantFP := startSFTPTestServer(t, password)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	agent := &Agent{encPriv: key, sftps: make(map[string]*sftpSession)}
	t.Cleanup(agent.closeSFTPs)
	frames := make(chan tunnel.Envelope, 16)
	send := func(env tunnel.Envelope) error {
		frames <- env
		return nil
	}

	// 指纹不匹配：回 host_key_mismatch 且不建立会话
	const badSession = "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a11"
	agent.handleSFTP(send, encodeSFTPOpen(t, &key.PublicKey, "req-bad", badSession, host, port, password, "SHA256:wrong"))
	bad := waitSFTPFrame(t, frames, tunnel.TypeSFTPError)
	var errPayload tunnel.SFTPErrorPayload
	if err := json.Unmarshal(bad.Payload, &errPayload); err != nil {
		t.Fatalf("解析 sftp_error 载荷: %v", err)
	}
	if errPayload.Code != "host_key_mismatch" {
		t.Fatalf("错误码 = %q, 期望 host_key_mismatch", errPayload.Code)
	}
	if agent.lookupSFTP(badSession) != nil {
		t.Fatal("指纹不匹配不应创建 SFTP 会话")
	}

	// 指纹为空：sftp_ok 带回观察值
	const okSession = "7f1c5f1e-1e6a-4f2e-9a2b-3c4d5e6f7a22"
	agent.handleSFTP(send, encodeSFTPOpen(t, &key.PublicKey, "req-ok", okSession, host, port, password, ""))
	ok := waitSFTPFrame(t, frames, tunnel.TypeSFTPOK)
	var okPayload tunnel.SFTPOKPayload
	if err := json.Unmarshal(ok.Payload, &okPayload); err != nil {
		t.Fatalf("解析 sftp_ok 载荷: %v", err)
	}
	if okPayload.ObservedHostKey != wantFP {
		t.Fatalf("observed_host_key = %q, 期望 %q", okPayload.ObservedHostKey, wantFP)
	}
}
