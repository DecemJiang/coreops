// 文件名: scheduler_test.go
// 描述: 任务调度器测试：分批并发、失败停止、节点离线、超时与中断恢复
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/tunnel"
)

// schedulerTestUpgrader 测试用 WebSocket 升级器
var schedulerTestUpgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

// fakeNode 内存假控制节点：记录收到的全部帧，并按 handler 回包
type fakeNode struct {
	conn *websocket.Conn

	mu     sync.Mutex
	frames []tunnel.Envelope
}

// handle 返回当前已收到的帧快照
func (f *fakeNode) received() []tunnel.Envelope {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]tunnel.Envelope, len(f.frames))
	copy(out, f.frames)
	return out
}

// attachFakeNode 起 httptest 服务把连接挂到 Hub，并启动客户端读循环回包
func attachFakeNode(t *testing.T, hub *tunnel.Hub, nodeID uuid.UUID, reply func(tunnel.Envelope) *tunnel.Envelope) *fakeNode {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := schedulerTestUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.Attach(nodeID, conn).Wait()
	}))
	t.Cleanup(srv.Close)

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("连接假节点服务: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	fn := &fakeNode{conn: conn}
	go func() {
		for {
			var env tunnel.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			fn.mu.Lock()
			fn.frames = append(fn.frames, env)
			fn.mu.Unlock()
			if reply == nil {
				continue
			}
			if resp := reply(env); resp != nil {
				if err := conn.WriteJSON(*resp); err != nil {
					return
				}
			}
		}
	}()
	waitForScheduler(t, "节点挂载到 Hub", func() bool {
		_, ok := hub.Peer(nodeID)
		return ok
	})
	return fn
}

// waitForScheduler 轮询等待条件成立
func waitForScheduler(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", what)
}

// fakeNodeVersions 内存假节点版本查询，供升级任务轮询使用
type fakeNodeVersions struct {
	mu       sync.Mutex
	versions map[uuid.UUID]string
	statuses map[uuid.UUID]string
}

// newFakeNodeVersions 为指定节点构造初始版本与在线状态
func newFakeNodeVersions(nodeID uuid.UUID, version string) *fakeNodeVersions {
	return &fakeNodeVersions{
		versions: map[uuid.UUID]string{nodeID: version},
		statuses: map[uuid.UUID]string{nodeID: "online"},
	}
}

// set 更新节点版本与状态
func (f *fakeNodeVersions) set(nodeID uuid.UUID, version, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.versions[nodeID] = version
	f.statuses[nodeID] = status
}

// NodeVersion 返回预置的节点版本与状态
func (f *fakeNodeVersions) NodeVersion(_ context.Context, id uuid.UUID) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.versions[id], f.statuses[id], nil
}

// schedulerTestEnv 调度器测试环境，包含已创建的主机与账户
type schedulerTestEnv struct {
	*taskTestEnv
	inv            *inventory.PGStore
	versions       *fakeNodeVersions
	upgradeTimeout time.Duration
}

// newSchedulerTestEnv 复用任务测试环境并初始化 inventory 存储
func newSchedulerTestEnv(t *testing.T) *schedulerTestEnv {
	t.Helper()
	base := newTaskTestEnv(t)
	return &schedulerTestEnv{
		taskTestEnv:    base,
		inv:            inventory.NewPGStore(base.pool),
		versions:       newFakeNodeVersions(base.nodeID, "0.1.0"),
		upgradeTimeout: 2 * time.Second,
	}
}

// createHost 创建主机与 root 账户并登记清理
func (e *schedulerTestEnv) createHost(t *testing.T, id uuid.UUID, address string) inventory.Host {
	t.Helper()
	host, err := e.inv.CreateHost(e.ctx, inventory.Host{
		ID: id, NodeID: e.nodeID, Name: "host-" + id.String()[:8],
		Address: address, Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatalf("创建主机失败: %v", err)
	}
	t.Cleanup(func() {
		_, _ = e.pool.Exec(context.Background(), `delete from hosts where id = $1`, id)
	})
	if err := e.inv.UpsertHostAccount(e.ctx, inventory.HostAccount{
		HostID: id, Alias: "root", Username: "root", AuthType: "password",
		CredentialCiphertext: []byte("cipher-" + id.String()),
	}); err != nil {
		t.Fatalf("创建主机账户失败: %v", err)
	}
	return host
}

// createTask 创建命令任务与给定主机目标
func (e *schedulerTestEnv) createTask(t *testing.T, hostIDs []uuid.UUID, strategy Strategy) Task {
	t.Helper()
	task := Task{
		ID:        uuid.New(),
		Kind:      "command",
		CreatedBy: e.userID,
		Status:    "pending",
		Content:   []byte(`{"command":"echo hi"}`),
		Strategy:  strategy,
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
	targets := make([]Target, 0, len(hostIDs))
	for _, hostID := range hostIDs {
		targets = append(targets, Target{
			TaskID:       task.ID,
			TargetID:     hostID,
			NodeID:       e.nodeID,
			TargetType:   "host",
			AccountAlias: "root",
			Status:       "pending",
		})
	}
	if err := e.store.Create(e.ctx, task, targets); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	return task
}

// waitTaskTerminal 等待任务进入终态并返回最新任务
func (e *schedulerTestEnv) waitTaskTerminal(t *testing.T, id uuid.UUID) Task {
	t.Helper()
	var got Task
	waitForScheduler(t, "任务进入终态", func() bool {
		task, err := e.store.Get(e.ctx, id)
		if err != nil {
			return false
		}
		got = task
		switch task.Status {
		case "succeeded", "failed", "partial", "interrupted", "canceled":
			return true
		}
		return false
	})
	return got
}

// startScheduler 启动调度器并返回取消函数
func startScheduler(t *testing.T, e *schedulerTestEnv, hub *tunnel.Hub) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	sched := NewScheduler(e.store, e.inv, hub, e.versions, audit.New(e.pool), SchedulerConfig{
		Poll:           10 * time.Millisecond,
		UpgradePoll:    10 * time.Millisecond,
		UpgradeTimeout: e.upgradeTimeout,
	})
	go sched.Run(ctx)
	t.Cleanup(cancel)
	return cancel
}

// TestSchedulerBatchesAndStopsOnFailure 3 台同节点，batch=1、on_failure=stop，第 1 台失败后其余 skipped
func TestSchedulerBatchesAndStopsOnFailure(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()

	failHost := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	hostB := uuid.MustParse("00000000-0000-0000-0000-000000000002")
	hostC := uuid.MustParse("00000000-0000-0000-0000-000000000003")
	for i, id := range []uuid.UUID{failHost, hostB, hostC} {
		e.createHost(t, id, fmt.Sprintf("10.0.0.%d", i+1))
	}

	fn := attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		var req tunnel.CommandDispatch
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			t.Errorf("解析 dispatch 失败: %v", err)
			return nil
		}
		res := tunnel.CommandResult{TaskID: req.TaskID, HostID: req.HostID, Status: "succeeded"}
		if req.HostID == failHost.String() {
			res.Status = "failed"
			res.ExitCode = 2
			res.Error = "boom"
		}
		payload, _ := json.Marshal(res)
		return &tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: env.ID, Payload: payload}
	})

	task := e.createTask(t, []uuid.UUID{failHost, hostB, hostC}, Strategy{
		BatchSize: 1, Concurrency: 2, OnFailure: "stop", TimeoutSeconds: 5,
	})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "partial" {
		t.Fatalf("任务状态 = %q, 期望 partial", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[uuid.UUID]Target{}
	for _, target := range targets {
		byID[target.TargetID] = target
	}
	if byID[failHost].Status != "failed" || byID[failHost].ExitCode == nil || *byID[failHost].ExitCode != 2 {
		t.Fatalf("失败目标状态不符: %+v", byID[failHost])
	}
	if byID[hostB].Status != "skipped" || byID[hostC].Status != "skipped" {
		t.Fatalf("其余目标应 skipped: B=%s C=%s", byID[hostB].Status, byID[hostC].Status)
	}
	// 假节点只收到第 1 台的 1 条 dispatch，后续目标不得下发
	if frames := fn.received(); len(frames) != 1 {
		t.Fatalf("收到帧数 = %d, 期望 1", len(frames))
	}
}

// TestSchedulerMarksOfflineNodeTargetsFailed 节点不在线时目标直接 failed，错误为节点离线
func TestSchedulerMarksOfflineNodeTargetsFailed(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()
	hostID := uuid.New()
	e.createHost(t, hostID, "10.0.0.9")

	task := e.createTask(t, []uuid.UUID{hostID}, Strategy{
		BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 5,
	})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "failed" {
		t.Fatalf("任务状态 = %q, 期望 failed", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "failed" || targets[0].ErrorMessage != "节点离线" {
		t.Fatalf("离线目标状态不符: %+v", targets)
	}
}

// TestSchedulerExecutesTargetAndPinsHostKey 校验结果字段落库、TOFU 写回与 task.finish 审计
func TestSchedulerExecutesTargetAndPinsHostKey(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()
	hostID := uuid.New()
	host := e.createHost(t, hostID, "10.0.0.5")

	var gotDispatch tunnel.CommandDispatch
	attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		if env.Type != tunnel.TypeCommandDispatch {
			t.Errorf("收到帧类型 = %q, 期望 command_dispatch", env.Type)
			return nil
		}
		if err := json.Unmarshal(env.Payload, &gotDispatch); err != nil {
			t.Errorf("解析 dispatch: %v", err)
			return nil
		}
		res := tunnel.CommandResult{
			TaskID:          gotDispatch.TaskID,
			HostID:          gotDispatch.HostID,
			Status:          "succeeded",
			ExitCode:        0,
			StdoutB64:       base64.StdEncoding.EncodeToString([]byte("hello")),
			StderrB64:       base64.StdEncoding.EncodeToString([]byte("warn")),
			Truncated:       false,
			DurationMS:      12,
			Backup:          []tunnel.BackupEntry{{Dest: "/tmp/a", Backup: "b/0-a", SHA256: "abc"}},
			ObservedHostKey: "SHA256:observed",
		}
		payload, _ := json.Marshal(res)
		return &tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: env.ID, Payload: payload}
	})

	task := e.createTask(t, []uuid.UUID{hostID}, Strategy{
		BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 7,
	})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "succeeded" {
		t.Fatalf("任务状态 = %q, 期望 succeeded", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("目标数 = %d", len(targets))
	}
	tg := targets[0]
	if tg.Status != "succeeded" || tg.Stdout != "hello" || tg.Stderr != "warn" ||
		tg.ExitCode == nil || *tg.ExitCode != 0 || tg.DurationMS != 12 {
		t.Fatalf("目标结果字段不符: %+v", tg)
	}
	if !strings.Contains(string(tg.Backup), `"/tmp/a"`) {
		t.Fatalf("备份清单未落库: %s", tg.Backup)
	}
	if gotDispatch.Kind != "command" || gotDispatch.Command != "echo hi" ||
		gotDispatch.Username != "root" || gotDispatch.Address != host.Address ||
		gotDispatch.Port != 22 || gotDispatch.TimeoutSec != 7 || gotDispatch.HostKeyFP != "" {
		t.Fatalf("dispatch 载荷不符: %+v", gotDispatch)
	}
	wantCipher := base64.StdEncoding.EncodeToString([]byte("cipher-" + hostID.String()))
	if gotDispatch.CiphertextB64 != wantCipher {
		t.Fatalf("凭据密文编码不符: %q", gotDispatch.CiphertextB64)
	}

	waitForScheduler(t, "主机指纹 TOFU 写回", func() bool {
		h, err := e.inv.GetHost(e.ctx, hostID)
		return err == nil && h.SSHHostKey == "SHA256:observed"
	})
	if host.SSHHostKey != "" {
		t.Fatal("前置条件：主机初始指纹应为空")
	}

	// 校验审计：task.finish 与 host.host_key
	var taskFinishDetail []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = 'task.finish' and target_id = $1`,
		task.ID.String(),
	).Scan(&taskFinishDetail); err != nil {
		t.Fatalf("未找到 task.finish 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(taskFinishDetail, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["status"] != "succeeded" || detail["succeeded"] != float64(1) {
		t.Fatalf("task.finish detail 不符: %v", detail)
	}
	var keyDetail []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = 'host.host_key' and target_id = $1`,
		hostID.String(),
	).Scan(&keyDetail); err != nil {
		t.Fatalf("未找到 host.host_key 审计: %v", err)
	}
	var kd map[string]any
	if err := json.Unmarshal(keyDetail, &kd); err != nil {
		t.Fatal(err)
	}
	if kd["fingerprint"] != "SHA256:observed" || kd["source"] != "tofu" {
		t.Fatalf("host.host_key detail 不符: %v", kd)
	}
}

// TestSchedulerFailedResultDoesNotPinHostKey 验证失败结果即使携带 observed_host_key 也不写审计、不固定指纹
func TestSchedulerFailedResultDoesNotPinHostKey(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()
	hostID := uuid.New()
	e.createHost(t, hostID, "10.0.0.8")

	attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		var req tunnel.CommandDispatch
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			t.Errorf("解析 dispatch 失败: %v", err)
			return nil
		}
		res := tunnel.CommandResult{
			TaskID:          req.TaskID,
			HostID:          req.HostID,
			Status:          "failed",
			ExitCode:        1,
			Error:           "boom",
			ObservedHostKey: "SHA256:failed-observed",
		}
		payload, _ := json.Marshal(res)
		return &tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: env.ID, Payload: payload}
	})

	task := e.createTask(t, []uuid.UUID{hostID}, Strategy{
		BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 5,
	})
	startScheduler(t, e, hub)
	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "failed" {
		t.Fatalf("任务状态 = %q，期望 failed", got.Status)
	}
	host, err := e.inv.GetHost(e.ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if host.SSHHostKey != "" {
		t.Fatalf("失败结果不应固定主机指纹，实际 %q", host.SSHHostKey)
	}
	var auditCount int
	if err := e.pool.QueryRow(e.ctx,
		`select count(*) from audit_logs where action = 'host.host_key' and target_id = $1`, hostID.String(),
	).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 0 {
		t.Fatalf("失败结果不应写 host.host_key 审计，实际 %d 条", auditCount)
	}
}

// TestSchedulerArchivedHostFailsWithoutDispatch 验证任务创建后归档的主机在下发前被判失败且不发帧
func TestSchedulerArchivedHostFailsWithoutDispatch(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()
	hostID := uuid.New()
	e.createHost(t, hostID, "10.0.0.10")
	fn := attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		res := tunnel.CommandResult{Status: "succeeded"}
		payload, _ := json.Marshal(res)
		return &tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: env.ID, Payload: payload}
	})

	task := e.createTask(t, []uuid.UUID{hostID}, Strategy{
		BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 5,
	})
	if err := e.inv.ArchiveHost(e.ctx, hostID); err != nil {
		t.Fatal(err)
	}
	startScheduler(t, e, hub)
	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "failed" {
		t.Fatalf("任务状态 = %q，期望 failed", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "failed" || targets[0].ErrorMessage != "主机已归档" {
		t.Fatalf("归档主机目标结果不符: %+v", targets)
	}
	if frames := fn.received(); len(frames) != 0 {
		t.Fatalf("归档主机不应收到下发帧，实际 %d 条", len(frames))
	}
}

// TestSchedulerRollbackDispatchCarriesBackups 校验回滚任务按目标备份清单下发 rollback 载荷且不携带文件/命令
func TestSchedulerRollbackDispatchCarriesBackups(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()
	hostID := uuid.New()
	e.createHost(t, hostID, "10.0.0.6")

	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/host/0-a","sha256":"abc"}]`)
	rollbackTask := Task{
		ID:        uuid.New(),
		Kind:      "rollback",
		CreatedBy: e.userID,
		Status:    "pending",
		Content:   []byte(fmt.Sprintf(`{"task_id":%q}`, uuid.NewString())),
		Strategy:  Strategy{BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 5},
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
	target := Target{
		TaskID: rollbackTask.ID, TargetID: hostID, NodeID: e.nodeID,
		TargetType: "host", AccountAlias: "root", Status: "pending", Backup: manifest,
	}
	if err := e.store.Create(e.ctx, rollbackTask, []Target{target}); err != nil {
		t.Fatal(err)
	}

	var gotDispatch tunnel.CommandDispatch
	attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		if err := json.Unmarshal(env.Payload, &gotDispatch); err != nil {
			t.Errorf("解析 dispatch: %v", err)
			return nil
		}
		payload, _ := json.Marshal(tunnel.CommandResult{
			TaskID: gotDispatch.TaskID, HostID: gotDispatch.HostID, Status: "succeeded",
		})
		return &tunnel.Envelope{Type: tunnel.TypeCommandResult, ID: env.ID, Payload: payload}
	})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, rollbackTask.ID)
	if got.Status != "succeeded" {
		t.Fatalf("任务状态 = %q，期望 succeeded", got.Status)
	}
	if gotDispatch.Kind != "rollback" || len(gotDispatch.Backups) != 1 ||
		gotDispatch.Backups[0].Dest != "/etc/a" || gotDispatch.Backups[0].Backup != "orig/host/0-a" {
		t.Fatalf("rollback dispatch 载荷不符: %+v", gotDispatch)
	}
	if len(gotDispatch.Files) != 0 || gotDispatch.Command != "" || gotDispatch.ScriptB64 != "" {
		t.Fatalf("rollback dispatch 不应携带文件/命令: %+v", gotDispatch)
	}
	targets, err := e.store.Targets(e.ctx, rollbackTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "succeeded" {
		t.Fatalf("回滚目标结果不符: %+v", targets)
	}
	assertJSONEqual(t, targets[0].Backup, manifest)
}

// TestSchedulerMarksInterruptedOnStart 校验 Run 启动时把 running 任务与目标置 interrupted
func TestSchedulerMarksInterruptedOnStart(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()

	task := Task{
		ID:        uuid.New(),
		Kind:      "command",
		CreatedBy: e.userID,
		Status:    "running",
		Content:   []byte(`{"command":"echo hi"}`),
		Strategy:  Strategy{BatchSize: 10, Concurrency: 2, OnFailure: "continue", TimeoutSeconds: 5},
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
	target := Target{
		TaskID: task.ID, TargetID: uuid.New(), NodeID: e.nodeID,
		TargetType: "host", AccountAlias: "root", Status: "running",
	}
	if err := e.store.Create(e.ctx, task, []Target{target}); err != nil {
		t.Fatal(err)
	}
	startScheduler(t, e, hub)

	waitForScheduler(t, "任务被标记 interrupted", func() bool {
		got, err := e.store.Get(e.ctx, task.ID)
		return err == nil && got.Status == "interrupted"
	})
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "interrupted" {
		t.Fatalf("目标未标记 interrupted: %+v", targets)
	}
}

// upgradeContentJSON 升级任务 content 示例，供调度器解析下发
func upgradeContentJSON(packageID uuid.UUID) []byte {
	return []byte(fmt.Sprintf(
		`{"package_id":%q,"version":"0.2.0","sha256":"abc123","size":1024,"download_path":"/api/node/packages/%s/file"}`,
		packageID, packageID,
	))
}

// createUpgradeTask 创建节点升级任务与节点目标
func (e *schedulerTestEnv) createUpgradeTask(t *testing.T, nodeIDs []uuid.UUID) Task {
	t.Helper()
	task := Task{
		ID:        uuid.New(),
		Kind:      "node_upgrade",
		CreatedBy: e.userID,
		Status:    "pending",
		Content:   upgradeContentJSON(uuid.New()),
		Strategy:  Strategy{BatchSize: 1, Concurrency: 1, OnFailure: "stop", TimeoutSeconds: 120},
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
	targets := make([]Target, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		targets = append(targets, Target{
			TaskID:     task.ID,
			TargetID:   nodeID,
			NodeID:     nodeID,
			TargetType: "node",
			Status:     "pending",
		})
	}
	if err := e.store.Create(e.ctx, task, targets); err != nil {
		t.Fatalf("创建升级任务失败: %v", err)
	}
	return task
}

// TestUpgradeTaskSucceedsWhenNodeReportsNewVersion 节点回 replacing 后重新以新版本上线，任务成功并写 node.upgrade 审计
func TestUpgradeTaskSucceedsWhenNodeReportsNewVersion(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()

	var gotDispatch tunnel.UpgradeDispatch
	attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		if env.Type != tunnel.TypeNodeUpgrade {
			t.Errorf("收到帧类型 = %q, 期望 node_upgrade", env.Type)
			return nil
		}
		if err := json.Unmarshal(env.Payload, &gotDispatch); err != nil {
			t.Errorf("解析升级载荷失败: %v", err)
			return nil
		}
		// 模拟节点退出后以新版本重新注册
		e.versions.set(e.nodeID, "0.2.0", "online")
		payload, _ := json.Marshal(tunnel.UpgradeResult{
			TaskID: gotDispatch.TaskID, NodeID: gotDispatch.NodeID,
			Status: "replacing", VersionBefore: "0.1.0",
		})
		return &tunnel.Envelope{Type: tunnel.TypeNodeUpgradeResult, ID: env.ID, Payload: payload}
	})

	task := e.createUpgradeTask(t, []uuid.UUID{e.nodeID})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "succeeded" {
		t.Fatalf("任务状态 = %q, 期望 succeeded", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "succeeded" || targets[0].TargetType != "node" {
		t.Fatalf("升级目标结果不符: %+v", targets)
	}
	if gotDispatch.Version != "0.2.0" || gotDispatch.SHA256 != "abc123" || gotDispatch.Size != 1024 ||
		gotDispatch.NodeID != e.nodeID.String() || gotDispatch.DownloadPath == "" || gotDispatch.PackageID == "" {
		t.Fatalf("node_upgrade 载荷不符: %+v", gotDispatch)
	}

	// 校验 node.upgrade 审计：目标为节点、detail 含新旧版本与终态
	var detailRaw []byte
	var targetType string
	if err := e.pool.QueryRow(e.ctx,
		`select target_type, detail from audit_logs where action = 'node.upgrade' and target_id = $1`,
		e.nodeID.String(),
	).Scan(&targetType, &detailRaw); err != nil {
		t.Fatalf("查询 node.upgrade 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if targetType != "node" || detail["node_id"] != e.nodeID.String() ||
		detail["old_version"] != "0.1.0" || detail["new_version"] != "0.2.0" ||
		detail["status"] != "succeeded" {
		t.Fatalf("node.upgrade 审计不符: target_type=%s detail=%v", targetType, detail)
	}
}

// TestUpgradeTaskFailsWhenNodeNeverReturns 节点回 replacing 但版本始终未更新，轮询超时失败
func TestUpgradeTaskFailsWhenNodeNeverReturns(t *testing.T) {
	e := newSchedulerTestEnv(t)
	e.upgradeTimeout = 150 * time.Millisecond
	hub := tunnel.NewHub()

	fn := attachFakeNode(t, hub, e.nodeID, func(env tunnel.Envelope) *tunnel.Envelope {
		var d tunnel.UpgradeDispatch
		if err := json.Unmarshal(env.Payload, &d); err != nil {
			t.Errorf("解析升级载荷失败: %v", err)
			return nil
		}
		payload, _ := json.Marshal(tunnel.UpgradeResult{
			TaskID: d.TaskID, NodeID: d.NodeID, Status: "replacing", VersionBefore: "0.1.0",
		})
		return &tunnel.Envelope{Type: tunnel.TypeNodeUpgradeResult, ID: env.ID, Payload: payload}
	})

	task := e.createUpgradeTask(t, []uuid.UUID{e.nodeID})
	startScheduler(t, e, hub)

	got := e.waitTaskTerminal(t, task.ID)
	if got.Status != "failed" {
		t.Fatalf("任务状态 = %q, 期望 failed", got.Status)
	}
	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Status != "failed" ||
		targets[0].ErrorMessage != "节点未在新版本上线，可能需要人工回滚" {
		t.Fatalf("超时升级目标结果不符: %+v", targets)
	}
	if frames := fn.received(); len(frames) != 1 {
		t.Fatalf("收到帧数 = %d, 期望 1", len(frames))
	}

	// 失败也写 node.upgrade 审计
	var detailRaw []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = 'node.upgrade' and target_id = $1`,
		e.nodeID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatalf("查询 node.upgrade 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["status"] != "failed" || detail["old_version"] != "0.1.0" || detail["new_version"] != "0.2.0" {
		t.Fatalf("失败 node.upgrade 审计不符: %v", detail)
	}
}

// TestSchedulerPurgesExpiredTasksOnStart 验证调度器启动时清理过期终态任务，零值保留天数按 180 天
func TestSchedulerPurgesExpiredTasksOnStart(t *testing.T) {
	e := newSchedulerTestEnv(t)
	hub := tunnel.NewHub()

	old := e.newTestTask("command", "succeeded")
	old.CreatedAt = time.Now().UTC().AddDate(0, 0, -200)
	if err := e.store.Create(e.ctx, old, []Target{e.newTestTarget(old.ID, "succeeded")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx,
		`update tasks set finished_at = $2 where id = $1`, old.ID, old.CreatedAt); err != nil {
		t.Fatal(err)
	}

	startScheduler(t, e, hub)
	waitForScheduler(t, "过期任务被清理", func() bool {
		_, err := e.store.Get(e.ctx, old.ID)
		return err == ErrNotFound
	})
}

// TestComputeFinalStatus 无数据库单元测试：终态汇总规则
func TestComputeFinalStatus(t *testing.T) {
	cases := []struct {
		name   string
		status []string
		want   string
	}{
		{"全部成功", []string{"succeeded", "succeeded"}, "succeeded"},
		{"全部失败", []string{"failed", "failed"}, "failed"},
		{"部分成功", []string{"succeeded", "failed"}, "partial"},
		{"stop 后跳过", []string{"failed", "skipped", "skipped"}, "partial"},
		{"含无权目标", []string{"succeeded", "unauthorized"}, "partial"},
		{"全无权限", []string{"unauthorized"}, "failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			targets := make([]Target, 0, len(tc.status))
			for _, st := range tc.status {
				targets = append(targets, Target{Status: st})
			}
			if got := computeFinalStatus(targets); got != tc.want {
				t.Fatalf("computeFinalStatus(%v) = %q, 期望 %q", tc.status, got, tc.want)
			}
		})
	}
}
