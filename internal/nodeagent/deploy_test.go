// 文件名: deploy_test.go
// 描述: 文件分发测试：验证覆盖前备份、缺失文件不备份、路径穿越拒绝、校验和与部分失败回执
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/coreops/coreops/internal/tunnel"
)

// shaHex 计算字符串内容的 sha256 小写十六进制
func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// encodeDeployDispatch 组装 kind=deploy 的 command_dispatch 帧
func encodeDeployDispatch(t *testing.T, pub *rsa.PublicKey, reqID, taskID, hostID, host string, port int, password, hostKeyFP string, files []tunnel.FileSpec, backup bool) tunnel.Envelope {
	t.Helper()
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密测试凭据: %v", err)
	}
	dispatch := tunnel.CommandDispatch{
		TaskID:        taskID,
		HostID:        hostID,
		Kind:          "deploy",
		Address:       host,
		Port:          port,
		Username:      "tester",
		CiphertextB64: base64.StdEncoding.EncodeToString(ciphertext),
		HostKeyFP:     hostKeyFP,
		Files:         files,
		Backup:        backup,
		TimeoutSec:    10,
	}
	payload, err := json.Marshal(dispatch)
	if err != nil {
		t.Fatalf("编码 command_dispatch 载荷: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeCommandDispatch, ID: reqID, Payload: payload}
}

// newDeployAgent 构造只用于文件分发的测试节点
func newDeployAgent(t *testing.T) (*Agent, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成节点凭据密钥: %v", err)
	}
	return &Agent{encPriv: key, cfg: Config{DataDir: t.TempDir()}}, &key.PublicKey
}

// fileSpec 构造单个分发条目
func fileSpec(p, content string) tunnel.FileSpec {
	return tunnel.FileSpec{
		Path:    p,
		DataB64: base64.StdEncoding.EncodeToString([]byte(content)),
		SHA256:  shaHex(content),
	}
}

// TestDeployBacksUpExistingAndSkipsMissing 验证存在文件先备份、缺失文件不产生备份条目
func TestDeployBacksUpExistingAndSkipsMissing(t *testing.T) {
	const password = "deploy-secret"
	host, port, fp := startSFTPTestServer(t, password)
	agent, pub := newDeployAgent(t)

	dir := filepath.ToSlash(t.TempDir())
	aPath := dir + "/a"
	bPath := dir + "/b"
	if err := os.WriteFile(aPath, []byte("old-a"), 0o600); err != nil {
		t.Fatal(err)
	}

	files := []tunnel.FileSpec{fileSpec(aPath, "new-a"), fileSpec(bPath, "new-b")}
	res := runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-deploy-1", "task-1", "host-1", host, port, password, fp, files, true))
	if res.Status != "succeeded" {
		t.Fatalf("status = %q，期望 succeeded（error=%q）", res.Status, res.Error)
	}
	if got, _ := os.ReadFile(aPath); string(got) != "new-a" {
		t.Fatalf("a 内容 = %q，期望 new-a", got)
	}
	if got, _ := os.ReadFile(bPath); string(got) != "new-b" {
		t.Fatalf("b 内容 = %q，期望 new-b", got)
	}
	if len(res.Backup) != 1 {
		t.Fatalf("备份条目数 = %d，期望 1（仅 a）: %+v", len(res.Backup), res.Backup)
	}
	entry := res.Backup[0]
	if entry.Dest != aPath {
		t.Fatalf("dest = %q，期望 %q", entry.Dest, aPath)
	}
	if entry.SHA256 != shaHex("old-a") {
		t.Fatalf("backup sha256 = %q，期望原文件校验和", entry.SHA256)
	}
	wantRel := "task-1/host-1/0-a"
	if entry.Backup != wantRel {
		t.Fatalf("backup = %q，期望 %q", entry.Backup, wantRel)
	}
	saved, err := os.ReadFile(filepath.Join(agent.cfg.DataDir, "backups", filepath.FromSlash(wantRel)))
	if err != nil {
		t.Fatalf("读取本地备份失败: %v", err)
	}
	if string(saved) != "old-a" {
		t.Fatalf("备份内容 = %q，期望 old-a", saved)
	}
}

// TestDeployRejectsPathTraversal 验证相对路径与含 .. 段的路径被拒绝且不写文件
func TestDeployRejectsPathTraversal(t *testing.T) {
	const password = "deploy-secret"
	host, port, fp := startSFTPTestServer(t, password)
	agent, pub := newDeployAgent(t)

	dir := filepath.ToSlash(t.TempDir())
	escapePath := dir + "/../deploy-traversal-should-not-exist"
	files := []tunnel.FileSpec{fileSpec(escapePath, "evil")}
	res := runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-traversal", "task-1", "host-1", host, port, password, fp, files, false))
	if res.Status != "failed" || res.Error != "文件分发失败" {
		t.Fatalf("status = %q error=%q，期望文件分发失败", res.Status, res.Error)
	}
	if _, err := os.Stat(escapePath); !os.IsNotExist(err) {
		t.Fatalf("穿越路径不应写入文件，stat err=%v", err)
	}

	relFiles := []tunnel.FileSpec{fileSpec("../etc/passwd", "evil")}
	res = runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-rel", "task-1", "host-1", host, port, password, fp, relFiles, false))
	if res.Status != "failed" {
		t.Fatalf("相对路径 status = %q，期望 failed", res.Status)
	}

	// 任务标识也参与本地备份路径，不能带路径穿越
	target := dir + "/c"
	if err := os.WriteFile(target, []byte("old-c"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-badid", "../escape", "host-1", host, port, password, fp, []tunnel.FileSpec{fileSpec(target, "new-c")}, true))
	if res.Status != "failed" {
		t.Fatalf("非法任务标识 status = %q，期望 failed", res.Status)
	}
	if got, _ := os.ReadFile(target); string(got) != "old-c" {
		t.Fatalf("非法任务标识不应写入目标，实际 %q", got)
	}
}

// TestDeployChecksumMismatchFailsButKeepsBackup 验证读回校验不一致时失败且已备份条目仍返回
func TestDeployChecksumMismatchFailsButKeepsBackup(t *testing.T) {
	const password = "deploy-secret"
	host, port, fp := startSFTPTestServer(t, password)
	agent, pub := newDeployAgent(t)

	dir := filepath.ToSlash(t.TempDir())
	aPath := dir + "/a"
	if err := os.WriteFile(aPath, []byte("old-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrong := fileSpec(aPath, "new-a")
	wrong.SHA256 = shaHex("different")
	res := runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-mismatch", "task-1", "host-1", host, port, password, fp, []tunnel.FileSpec{wrong}, true))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if len(res.Backup) != 1 || res.Backup[0].Dest != aPath {
		t.Fatalf("校验失败时仍应返回已备份条目，实际 %+v", res.Backup)
	}
}

// TestDeployPartialFailureKeepsBackups 验证后续文件失败时前面已成功的文件备份清单照常返回
func TestDeployPartialFailureKeepsBackups(t *testing.T) {
	const password = "deploy-secret"
	host, port, fp := startSFTPTestServer(t, password)
	agent, pub := newDeployAgent(t)

	dir := filepath.ToSlash(t.TempDir())
	aPath := dir + "/a"
	if err := os.WriteFile(aPath, []byte("old-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []tunnel.FileSpec{fileSpec(aPath, "new-a"), fileSpec("../evil", "bad")}
	res := runCommand(t, agent, pub, encodeDeployDispatch(t, pub, "req-partial", "task-1", "host-1", host, port, password, fp, files, true))
	if res.Status != "failed" {
		t.Fatalf("status = %q，期望 failed", res.Status)
	}
	if len(res.Backup) != 1 || res.Backup[0].Dest != aPath {
		t.Fatalf("部分失败应保留已备份清单，实际 %+v", res.Backup)
	}
	if got, _ := os.ReadFile(aPath); string(got) != "new-a" {
		t.Fatalf("前一个文件应已写入，实际 %q", got)
	}
}
