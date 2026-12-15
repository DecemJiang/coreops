// 文件名: upgrade_test.go
// 描述: 节点自更新测试：校验和校验、版本自检、目录可写自检与二进制替换
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreops/coreops/internal/tunnel"
)

// TestMain 在升级自检测试中复用测试二进制本身作为新版本可执行文件：
// 子进程看到辅助环境变量时直接输出目标版本并退出，不跑任何测试
func TestMain(m *testing.M) {
	if os.Getenv("COREOPS_UPGRADE_HELPER") == "1" {
		fmt.Printf("coreops-node %s\n", os.Getenv("COREOPS_UPGRADE_HELPER_VERSION"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// upgradeFixture 升级测试夹具：带 TLS 的假升级包服务与临时二进制目录
type upgradeFixture struct {
	agent  *Agent
	dir    string
	// current 当前二进制路径，位于 dir 下
	current string
	// sent 记录节点发出的结果帧
	sent []tunnel.Envelope
	// exitCodes 记录注入的退出调用
	exitCodes []int
}

// newUpgradeFixture 启动提供 body 的假升级包服务并构造指向临时二进制的 Agent
func newUpgradeFixture(t *testing.T, body []byte) *upgradeFixture {
	t.Helper()
	ca := newTestCA(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/node/packages/pkg1/file", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	current := filepath.Join(dir, "coreops-node")
	if err := os.WriteFile(current, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatalf("写入当前二进制: %v", err)
	}
	fx := &upgradeFixture{dir: dir, current: current}
	fx.agent = &Agent{
		cfg:       Config{ServerURL: srv.URL, NodeName: "upgrade-test"},
		tlsConfig: &tls.Config{RootCAs: ca.pool(), MinVersion: tls.VersionTLS12},
		executableFn: func() (string, error) {
			return current, nil
		},
		exitFn: func(code int) { fx.exitCodes = append(fx.exitCodes, code) },
	}
	return fx
}

// buildUpgradeEnv 构造 node_upgrade 帧；checksumBody 用于计算下发校验和，便于制造摘要不匹配
func buildUpgradeEnv(t *testing.T, checksumBody []byte, version string) tunnel.Envelope {
	t.Helper()
	sum := sha256.Sum256(checksumBody)
	payload, err := json.Marshal(tunnel.UpgradeDispatch{
		TaskID:       "task-1",
		NodeID:       "node-1",
		Version:      version,
		PackageID:    "pkg1",
		SHA256:       hex.EncodeToString(sum[:]),
		Size:         int64(len(checksumBody)),
		DownloadPath: "/api/node/packages/pkg1/file",
	})
	if err != nil {
		t.Fatalf("编码升级帧: %v", err)
	}
	return tunnel.Envelope{Type: tunnel.TypeNodeUpgrade, ID: "req-1", Payload: payload}
}

// captureSend 返回记录发送帧的 send 函数
func (f *upgradeFixture) captureSend() func(tunnel.Envelope) error {
	return func(env tunnel.Envelope) error {
		f.sent = append(f.sent, env)
		return nil
	}
}

// decodeUpgradeResult 解析唯一的结果帧并校验信封字段
func decodeUpgradeResult(t *testing.T, fx *upgradeFixture, envID string) tunnel.UpgradeResult {
	t.Helper()
	if len(fx.sent) != 1 {
		t.Fatalf("结果帧数量 = %d, 期望 1", len(fx.sent))
	}
	got := fx.sent[0]
	if got.Type != tunnel.TypeNodeUpgradeResult {
		t.Fatalf("结果帧类型 = %q", got.Type)
	}
	if got.ID != envID {
		t.Fatalf("结果帧 ID = %q, 期望 %q", got.ID, envID)
	}
	if got.SessionID != "" {
		t.Fatalf("结果帧不应携带 SessionID: %q", got.SessionID)
	}
	var res tunnel.UpgradeResult
	if err := json.Unmarshal(got.Payload, &res); err != nil {
		t.Fatalf("解析结果载荷: %v", err)
	}
	return res
}

// assertCurrentUntouched 断言当前二进制未改名且仍为原内容，临时文件与 .prev 均不存在
func (f *upgradeFixture) assertCurrentUntouched(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(f.current)
	if err != nil {
		t.Fatalf("读取当前二进制: %v", err)
	}
	if string(data) != "OLD-BINARY" {
		t.Fatalf("当前二进制内容被改动: %q", string(data))
	}
	for _, name := range []string{".coreops-node.new", "coreops-node.prev"} {
		if _, err := os.Stat(filepath.Join(f.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s 不应存在: %v", name, err)
		}
	}
}

// TestUpgradeRejectsBadChecksum 校验和错误时回 failed、删除临时文件且不碰当前二进制
func TestUpgradeRejectsBadChecksum(t *testing.T) {
	body := []byte("tampered package")
	fx := newUpgradeFixture(t, body)
	// 校验和按等长的另一份内容计算，确保走到校验和分支而非大小分支
	env := buildUpgradeEnv(t, []byte("original package"), "2.0.0")

	fx.agent.handleUpgrade(fx.captureSend(), env)

	res := decodeUpgradeResult(t, fx, env.ID)
	if res.Status != "failed" || !strings.Contains(res.Error, "校验和") {
		t.Fatalf("结果 = %+v, 期望 failed 且带错误信息", res)
	}
	if res.TaskID != "task-1" || res.NodeID != "node-1" || res.VersionBefore != Version {
		t.Fatalf("结果字段不符: %+v", res)
	}
	fx.assertCurrentUntouched(t)
	if len(fx.exitCodes) != 0 {
		t.Fatalf("失败路径不应退出: %v", fx.exitCodes)
	}
}

// TestUpgradeKeepsCurrentOnSelfCheckFailure 新文件 --version 输出不匹配时，当前二进制未改名并回 failed
func TestUpgradeKeepsCurrentOnSelfCheckFailure(t *testing.T) {
	body := []byte("#!/bin/sh\necho coreops-node 9.9.9\n")
	fx := newUpgradeFixture(t, body)
	env := buildUpgradeEnv(t, body, "2.0.0")

	fx.agent.handleUpgrade(fx.captureSend(), env)

	res := decodeUpgradeResult(t, fx, env.ID)
	if res.Status != "failed" || !strings.Contains(res.Error, "自检") {
		t.Fatalf("结果 = %+v, 期望自检失败", res)
	}
	fx.assertCurrentUntouched(t)
	if len(fx.exitCodes) != 0 {
		t.Fatalf("失败路径不应退出: %v", fx.exitCodes)
	}
}

// TestUpgradeFailsWhenBinaryDirNotWritable 二进制目录不可写时先自检失败，不下载不碰二进制
func TestUpgradeFailsWhenBinaryDirNotWritable(t *testing.T) {
	body := []byte("package")
	fx := newUpgradeFixture(t, body)
	fx.agent.executableFn = func() (string, error) {
		return filepath.Join(fx.dir, "no-such-dir", "coreops-node"), nil
	}
	env := buildUpgradeEnv(t, body, "2.0.0")

	fx.agent.handleUpgrade(fx.captureSend(), env)

	res := decodeUpgradeResult(t, fx, env.ID)
	if res.Status != "failed" || res.Error != "binary dir not writable" {
		t.Fatalf("结果 = %+v, 期望 binary dir not writable", res)
	}
	if len(fx.exitCodes) != 0 {
		t.Fatalf("失败路径不应退出: %v", fx.exitCodes)
	}
}

// TestUpgradeReplacesBinaryAndExits 新版本自检通过后替换当前二进制、回 replacing 并退出
func TestUpgradeReplacesBinaryAndExits(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("获取测试二进制路径: %v", err)
	}
	body, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("读取测试二进制: %v", err)
	}
	// 复制出的测试二进制作为新版本，--version 时由 TestMain 输出目标版本
	t.Setenv("COREOPS_UPGRADE_HELPER", "1")
	t.Setenv("COREOPS_UPGRADE_HELPER_VERSION", "2.0.0")

	fx := newUpgradeFixture(t, body)
	env := buildUpgradeEnv(t, body, "2.0.0")

	fx.agent.handleUpgrade(fx.captureSend(), env)

	res := decodeUpgradeResult(t, fx, env.ID)
	if res.Status != "replacing" || res.Error != "" {
		t.Fatalf("结果 = %+v, 期望 replacing", res)
	}
	if res.VersionBefore != Version || res.TaskID != "task-1" || res.NodeID != "node-1" {
		t.Fatalf("结果字段不符: %+v", res)
	}
	if len(fx.exitCodes) != 1 || fx.exitCodes[0] != 0 {
		t.Fatalf("退出调用 = %v, 期望 [0]", fx.exitCodes)
	}
	got, err := os.ReadFile(fx.current)
	if err != nil {
		t.Fatalf("读取新二进制: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("替换后的二进制内容不符，长度 %d，期望 %d", len(got), len(body))
	}
	prev, err := os.ReadFile(fx.current + ".prev")
	if err != nil {
		t.Fatalf("读取旧版本备份: %v", err)
	}
	if string(prev) != "OLD-BINARY" {
		t.Fatalf("旧版本备份内容 = %q", string(prev))
	}
	if _, err := os.Stat(filepath.Join(fx.dir, ".coreops-node.new")); !os.IsNotExist(err) {
		t.Fatalf("临时下载文件应已改名: %v", err)
	}
}

// TestReplaceBinarySwapsCurrentAndPrev 直接验证替换逻辑：当前改名为 .prev，新文件就位
func TestReplaceBinarySwapsCurrentAndPrev(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "coreops-node")
	newPath := filepath.Join(dir, ".coreops-node.new")
	if err := os.WriteFile(current, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte("NEW"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := replaceBinary(current, newPath); err != nil {
		t.Fatalf("替换失败: %v", err)
	}
	got, err := os.ReadFile(current)
	if err != nil || string(got) != "NEW" {
		t.Fatalf("当前二进制 = %q, err=%v", string(got), err)
	}
	prev, err := os.ReadFile(current + ".prev")
	if err != nil || string(prev) != "OLD" {
		t.Fatalf("备份文件 = %q, err=%v", string(prev), err)
	}
	if _, err := os.Stat(newPath); !os.IsNotExist(err) {
		t.Fatalf("新文件不应残留: %v", err)
	}
}

// TestReplaceBinaryRestoresCurrentOnInstallFailure 第二步改名失败时恢复旧二进制，避免节点无法启动
func TestReplaceBinaryRestoresCurrentOnInstallFailure(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "coreops-node")
	if err := os.WriteFile(current, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := replaceBinary(current, filepath.Join(dir, "missing-new")); err == nil {
		t.Fatal("期望替换失败")
	}
	got, err := os.ReadFile(current)
	if err != nil || string(got) != "OLD" {
		t.Fatalf("当前二进制未恢复: %q, err=%v", string(got), err)
	}
	if _, err := os.Stat(current + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("恢复后不应残留 .prev: %v", err)
	}
}
