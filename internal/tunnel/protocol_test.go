// 文件名: protocol_test.go
// 描述: 命令/升级帧常量与 JSON 载荷字段名的协议测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package tunnel

import (
	"encoding/json"
	"testing"
)

// TestCommandPayloadJSONKeys 验证命令帧载荷按协议约定的 JSON 字段名编解码
func TestCommandPayloadJSONKeys(t *testing.T) {
	dispatch := CommandDispatch{
		TaskID: "t1", HostID: "h1", Kind: "deploy", Address: "10.0.0.1", Port: 22,
		Username: "root", CiphertextB64: "ct", HostKeyFP: "fp",
		Command: "echo hi", ScriptB64: "czE=",
		Files:  []FileSpec{{Path: "/tmp/a", DataB64: "YQ==", SHA256: "abc"}},
		Backup: true, TimeoutSec: 300,
	}
	raw, err := json.Marshal(dispatch)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for k := range decoded {
		keys[k] = true
	}
	for _, want := range []string{
		"task_id", "host_id", "kind", "address", "port", "username", "ciphertext_b64",
		"host_key_fp", "command", "script_b64", "files", "backup", "timeout_sec",
	} {
		if !keys[want] {
			t.Fatalf("CommandDispatch 缺少 JSON 字段 %q: %s", want, raw)
		}
	}
	var roundTrip CommandDispatch
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if roundTrip.TaskID != dispatch.TaskID || roundTrip.TimeoutSec != dispatch.TimeoutSec ||
		len(roundTrip.Files) != 1 || roundTrip.Files[0].SHA256 != "abc" || !roundTrip.Backup {
		t.Fatalf("CommandDispatch 往返不一致: %+v", roundTrip)
	}

	result := CommandResult{
		TaskID: "t1", HostID: "h1", Status: "failed", ExitCode: 3,
		StdoutB64: "aGk=", StderrB64: "ZXJy", Truncated: true, Error: "boom",
		Backup:          []BackupEntry{{Dest: "/etc/a", Backup: "b/a", SHA256: "abc"}},
		ObservedHostKey: "fp", DurationMS: 1234,
	}
	raw, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	keys = map[string]bool{}
	for k := range decoded {
		keys[k] = true
	}
	for _, want := range []string{
		"task_id", "host_id", "status", "exit_code", "stdout_b64", "stderr_b64",
		"truncated", "error", "backup", "observed_host_key", "duration_ms",
	} {
		if !keys[want] {
			t.Fatalf("CommandResult 缺少 JSON 字段 %q: %s", want, raw)
		}
	}
}

// TestUpgradePayloadJSONKeys 验证升级帧载荷按协议约定的 JSON 字段名编解码
func TestUpgradePayloadJSONKeys(t *testing.T) {
	dispatch := UpgradeDispatch{
		TaskID: "t1", NodeID: "n1", Version: "1.2.3", PackageID: "p1",
		SHA256: "abc", Size: 1024, DownloadPath: "/api/node/packages/p1/file",
	}
	raw, err := json.Marshal(dispatch)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"task_id", "node_id", "version", "package_id", "sha256", "size", "download_path",
	} {
		if _, ok := decoded[want]; !ok {
			t.Fatalf("UpgradeDispatch 缺少 JSON 字段 %q: %s", want, raw)
		}
	}

	result := UpgradeResult{TaskID: "t1", NodeID: "n1", Status: "failed", VersionBefore: "1.0.0", Error: "bad sha"}
	raw, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	decoded = nil
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"task_id", "node_id", "status", "version_before", "error"} {
		if _, ok := decoded[want]; !ok {
			t.Fatalf("UpgradeResult 缺少 JSON 字段 %q: %s", want, raw)
		}
	}
}

// TestCommandDispatchBackupsTag 验证 Backups 字段始终以 backups 键序列化且不带 omitempty
func TestCommandDispatchBackupsTag(t *testing.T) {
	raw, err := json.Marshal(CommandDispatch{Kind: "command"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["backups"]; !ok {
		t.Fatalf("CommandDispatch JSON 缺少 backups 键: %s", raw)
	}
}

// TestCommandFrameConstants 验证新帧类型常量取值
func TestCommandFrameConstants(t *testing.T) {
	cases := map[string]string{
		TypeCommandDispatch:   "command_dispatch",
		TypeCommandResult:     "command_result",
		TypeNodeUpgrade:       "node_upgrade",
		TypeNodeUpgradeResult: "node_upgrade_result",
	}
	for got, want := range cases {
		if got != want {
			t.Fatalf("帧常量 = %q, 期望 %q", got, want)
		}
	}
}
