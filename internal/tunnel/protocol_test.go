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

// TestHostOpsProtocolPayloads 验证主机扫描与采集帧载荷的 JSON 字段名与往返编解码
func TestHostOpsProtocolPayloads(t *testing.T) {
	scanReq := HostScanRequest{
		Targets: []string{"192.168.1.10", "192.168.1.11"}, Port: 22,
		Username: "root", CiphertextB64: "ct", TimeoutMS: 3000,
	}
	raw, err := json.Marshal(scanReq)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostScanRequest", raw, []string{
		"targets", "port", "username", "ciphertext_b64", "timeout_ms",
	})
	var scanReqRT HostScanRequest
	if err := json.Unmarshal(raw, &scanReqRT); err != nil {
		t.Fatal(err)
	}
	if len(scanReqRT.Targets) != 2 || scanReqRT.Targets[1] != "192.168.1.11" ||
		scanReqRT.Port != 22 || scanReqRT.TimeoutMS != 3000 {
		t.Fatalf("HostScanRequest 往返不一致: %+v", scanReqRT)
	}

	okItem := HostScanItem{Address: "192.168.1.10", OK: true, SSHHostKey: "SHA256:abc"}
	raw, err = json.Marshal(okItem)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostScanItem", raw, []string{"address", "ok", "ssh_host_key"})
	var okItemRT HostScanItem
	if err := json.Unmarshal(raw, &okItemRT); err != nil {
		t.Fatal(err)
	}
	if !okItemRT.OK || okItemRT.SSHHostKey != "SHA256:abc" || okItemRT.Error != "" {
		t.Fatalf("HostScanItem 往返不一致: %+v", okItemRT)
	}

	scanResult := HostScanResult{Results: []HostScanItem{okItem}}
	raw, err = json.Marshal(scanResult)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostScanResult", raw, []string{"results"})
	var scanResultRT HostScanResult
	if err := json.Unmarshal(raw, &scanResultRT); err != nil {
		t.Fatal(err)
	}
	if len(scanResultRT.Results) != 1 || scanResultRT.Results[0].Address != okItem.Address {
		t.Fatalf("HostScanResult 往返不一致: %+v", scanResultRT)
	}

	collectReq := HostCollectRequest{
		Address: "192.168.1.10", Port: 22, Username: "root",
		CiphertextB64: "ct", HostKeyFP: "SHA256:abc", TimeoutMS: 15000,
	}
	raw, err = json.Marshal(collectReq)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostCollectRequest", raw, []string{
		"address", "port", "username", "ciphertext_b64", "host_key_fp", "timeout_ms",
	})
	var collectReqRT HostCollectRequest
	if err := json.Unmarshal(raw, &collectReqRT); err != nil {
		t.Fatal(err)
	}
	if collectReqRT != collectReq {
		t.Fatalf("HostCollectRequest 往返不一致: %+v", collectReqRT)
	}

	cpu, mem, disk := 8, 16384, 500
	collectResult := HostCollectResult{
		Status: "ok", Hostname: "web01", OS: "linux",
		CPUCores: &cpu, MemMB: &mem, DiskGB: &disk,
	}
	raw, err = json.Marshal(collectResult)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostCollectResult", raw, []string{
		"status", "hostname", "os", "cpu_cores", "mem_mb", "disk_gb",
	})
	var collectResultRT HostCollectResult
	if err := json.Unmarshal(raw, &collectResultRT); err != nil {
		t.Fatal(err)
	}
	if collectResultRT.Status != "ok" || collectResultRT.Hostname != "web01" ||
		collectResultRT.CPUCores == nil || *collectResultRT.CPUCores != 8 ||
		collectResultRT.MemMB == nil || *collectResultRT.MemMB != 16384 ||
		collectResultRT.DiskGB == nil || *collectResultRT.DiskGB != 500 {
		t.Fatalf("HostCollectResult 往返不一致: %+v", collectResultRT)
	}

	// Status 不带 omitempty，失败时也必须输出 status 键
	raw, err = json.Marshal(HostCollectResult{})
	if err != nil {
		t.Fatal(err)
	}
	assertJSONKeys(t, "HostCollectResult", raw, []string{"status"})
}

// TestHostOpsFrameConstants 验证主机扫描与采集帧类型及协议上限常量取值
func TestHostOpsFrameConstants(t *testing.T) {
	frames := map[string]string{
		TypeHostScan:          "host_scan",
		TypeHostScanResult:    "host_scan_result",
		TypeHostCollect:       "host_collect",
		TypeHostCollectResult: "host_collect_result",
	}
	for got, want := range frames {
		if got != want {
			t.Fatalf("帧常量 = %q, 期望 %q", got, want)
		}
	}
	limits := map[string]int{
		"HostScanMaxTargets":       HostScanMaxTargets,
		"HostScanDefaultTimeoutMS": HostScanDefaultTimeoutMS,
		"HostScanMaxTimeoutMS":     HostScanMaxTimeoutMS,
		"HostCollectTimeoutMS":     HostCollectTimeoutMS,
	}
	wantLimits := map[string]int{
		"HostScanMaxTargets":       1024,
		"HostScanDefaultTimeoutMS": 3000,
		"HostScanMaxTimeoutMS":     10000,
		"HostCollectTimeoutMS":     15000,
	}
	for name, got := range limits {
		if got != wantLimits[name] {
			t.Fatalf("%s = %d, 期望 %d", name, got, wantLimits[name])
		}
	}
}

// assertJSONKeys 断言序列化结果包含全部期望的 JSON 字段名
func assertJSONKeys(t *testing.T, name string, raw []byte, wants []string) {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, want := range wants {
		if _, ok := decoded[want]; !ok {
			t.Fatalf("%s 缺少 JSON 字段 %q: %s", name, want, raw)
		}
	}
}
