// 文件名: service_test.go
// 描述: 任务创建服务的无数据库单元测试：请求校验、base64 长度与审计摘要
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// validCommandRequest 构造一个通过校验的 command 请求
func validCommandRequest() CreateRequest {
	return CreateRequest{
		Kind:    "command",
		Target:  TargetSpec{Tag: "env=prod"},
		Command: "echo hi",
		Strategy: Strategy{
			BatchSize:      10,
			Concurrency:    10,
			OnFailure:      "continue",
			TimeoutSeconds: 300,
		},
	}
}

// TestValidateCreateRequestCommandXorScript 校验 command 与 script_b64 必须恰好一个
func TestValidateCreateRequestCommandXorScript(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*CreateRequest)
		wantErr bool
	}{
		{name: "仅 command", mutate: func(r *CreateRequest) {}},
		{name: "仅 script", mutate: func(r *CreateRequest) {
			r.Command = ""
			r.ScriptB64 = "ZWNobyBoaQ=="
		}},
		{name: "两者都有", mutate: func(r *CreateRequest) { r.ScriptB64 = "ZWNobyBoaQ==" }, wantErr: true},
		{name: "两者都无", mutate: func(r *CreateRequest) { r.Command = "" }, wantErr: true},
		{name: "command 超 64KiB", mutate: func(r *CreateRequest) {
			r.Command = strings.Repeat("a", 64*1024+1)
		}, wantErr: true},
		{name: "未知 kind", mutate: func(r *CreateRequest) { r.Kind = "rollback" }, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validCommandRequest()
			tc.mutate(&req)
			err := validateCreateRequest(&req)
			if tc.wantErr && !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, 期望 ErrInvalid", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("无误期望却返回 err = %v", err)
			}
		})
	}
}

// TestValidateCreateRequestStrategy 校验策略默认值与范围限制
func TestValidateCreateRequestStrategy(t *testing.T) {
	// 零值策略填充默认值
	req := validCommandRequest()
	req.Strategy = Strategy{OnFailure: "continue"}
	if err := validateCreateRequest(&req); err != nil {
		t.Fatalf("默认策略校验失败: %v", err)
	}
	if req.Strategy.TimeoutSeconds != 300 || req.Strategy.BatchSize != 10 || req.Strategy.Concurrency != 10 {
		t.Fatalf("默认策略 = %+v", req.Strategy)
	}

	invalid := []Strategy{
		{BatchSize: 10, Concurrency: 10, OnFailure: "", TimeoutSeconds: 300},
		{BatchSize: 10, Concurrency: 10, OnFailure: "retry", TimeoutSeconds: 300},
		{BatchSize: 10, Concurrency: 10, OnFailure: "continue", TimeoutSeconds: -1},
		{BatchSize: 10, Concurrency: 10, OnFailure: "continue", TimeoutSeconds: 3601},
		{BatchSize: 0, Concurrency: 51, OnFailure: "stop", TimeoutSeconds: 300},
		{BatchSize: -1, Concurrency: 10, OnFailure: "stop", TimeoutSeconds: 300},
	}
	for _, st := range invalid {
		req := validCommandRequest()
		req.Strategy = st
		if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
			t.Fatalf("策略 %+v err = %v, 期望 ErrInvalid", st, err)
		}
	}
}

// TestValidateCreateRequestDeployFiles 校验 deploy 必须有文件且 base64 长度合法
func TestValidateCreateRequestDeployFiles(t *testing.T) {
	req := CreateRequest{
		Kind:     "deploy",
		Target:   TargetSpec{Tag: "env=prod"},
		Strategy: Strategy{OnFailure: "stop"},
	}
	if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("空文件 err = %v, 期望 ErrInvalid", err)
	}
	req.Files = []tunnel.FileSpec{{Path: "/tmp/a", DataB64: "QUJD"}}
	if err := validateCreateRequest(&req); err != nil {
		t.Fatalf("合法 deploy err = %v", err)
	}
	if req.Strategy.TimeoutSeconds != 300 || req.Strategy.BatchSize != 10 || req.Strategy.Concurrency != 10 {
		t.Fatalf("deploy 默认策略 = %+v", req.Strategy)
	}
	req.Files = []tunnel.FileSpec{{Path: "/tmp/a", DataB64: "bad"}}
	if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法 base64 长度 err = %v, 期望 ErrInvalid", err)
	}
}

// TestValidateCreateRequestDeployHashesAndDuplicates 校验未填 sha256 时按内容补齐、大写归一化、
// 非法摘要与重复目标路径被拒绝
func TestValidateCreateRequestDeployHashesAndDuplicates(t *testing.T) {
	newReq := func(files ...tunnel.FileSpec) CreateRequest {
		return CreateRequest{
			Kind:     "deploy",
			Target:   TargetSpec{Tag: "env=prod"},
			Strategy: Strategy{OnFailure: "continue"},
			Files:    files,
		}
	}
	digest := sha256.Sum256([]byte("ABC"))
	want := hex.EncodeToString(digest[:])

	req := newReq(tunnel.FileSpec{Path: "/tmp/a", DataB64: "QUJD"})
	if err := validateCreateRequest(&req); err != nil {
		t.Fatalf("未填 sha256 校验失败: %v", err)
	}
	if req.Files[0].SHA256 != want {
		t.Fatalf("计算 sha256 = %q，期望 %q", req.Files[0].SHA256, want)
	}
	content, err := encodeContent(req)
	if err != nil {
		t.Fatalf("编码任务内容失败: %v", err)
	}
	var encoded struct {
		Files []tunnel.FileSpec `json:"files"`
	}
	if err := json.Unmarshal(content, &encoded); err != nil {
		t.Fatalf("解析任务内容失败: %v", err)
	}
	if len(encoded.Files) != 1 || encoded.Files[0].SHA256 != want {
		t.Fatalf("任务内容未存储计算出的 sha256: %+v", encoded.Files)
	}

	upper := newReq(tunnel.FileSpec{Path: "/tmp/a", DataB64: "QUJD", SHA256: strings.ToUpper(want)})
	if err := validateCreateRequest(&upper); err != nil {
		t.Fatalf("大写 sha256 应被接受: %v", err)
	}
	if upper.Files[0].SHA256 != want {
		t.Fatalf("大写 sha256 未归一化为小写: %q", upper.Files[0].SHA256)
	}

	bad := newReq(tunnel.FileSpec{Path: "/tmp/a", DataB64: "QUJD", SHA256: "xyz"})
	if err := validateCreateRequest(&bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法 sha256 err = %v，期望 ErrInvalid", err)
	}
	badHex := newReq(tunnel.FileSpec{Path: "/tmp/a", DataB64: "QUJD", SHA256: strings.Repeat("z", 64)})
	if err := validateCreateRequest(&badHex); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法十六进制 sha256 err = %v，期望 ErrInvalid", err)
	}

	dup := newReq(
		tunnel.FileSpec{Path: "/tmp/a", DataB64: "QUJD"},
		tunnel.FileSpec{Path: "/tmp//a", DataB64: "REVG"},
	)
	if err := validateCreateRequest(&dup); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "文件目标路径重复") {
		t.Fatalf("重复目标路径 err = %v，期望 ErrInvalid 含「文件目标路径重复」", err)
	}
}

// TestDecodedBase64Len 校验 base64 解码长度计算（含 padding）
func TestDecodedBase64Len(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"", 0, true},
		{"QUJD", 3, true},
		{"QQ==", 1, true},
		{"QUI=", 2, true},
		{"abc", 0, false},
	}
	for _, tc := range cases {
		got, ok := decodedBase64Len(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("decodedBase64Len(%q) = (%d,%v), 期望 (%d,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestCommandSummary 校验审计命令摘要：截断 120 字符、脚本只记 script
func TestCommandSummary(t *testing.T) {
	req := validCommandRequest()
	req.Command = strings.Repeat("命", 130)
	if got := commandSummary(req); len([]rune(got)) != 120 {
		t.Fatalf("摘要长度 = %d, 期望 120", len([]rune(got)))
	}
	req = validCommandRequest()
	req.Command = ""
	req.ScriptB64 = "ZWNobyBoaQ=="
	if got := commandSummary(req); got != "script" {
		t.Fatalf("脚本摘要 = %q, 期望 script", got)
	}
}

// rollbackTestEnv 回滚服务集成测试环境
type rollbackTestEnv struct {
	*taskTestEnv
	inv *inventory.PGStore
	svc *Service
}

// newRollbackTestEnv 复用任务测试库并注册主机/授权清理
func newRollbackTestEnv(t *testing.T) *rollbackTestEnv {
	t.Helper()
	base := newTaskTestEnv(t)
	inv := inventory.NewPGStore(base.pool)
	t.Cleanup(func() {
		ctx := context.Background()
		base.pool.Exec(ctx, `delete from hosts where node_id = $1`, base.nodeID)
		base.pool.Exec(ctx, `delete from grants where subject_id = $1`, base.userID)
	})
	return &rollbackTestEnv{
		taskTestEnv: base,
		inv:         inv,
		svc:         NewService(base.store, inv, nil, nil, audit.New(base.pool)),
	}
}

// addHost 创建测试主机与 root 账户，可选授予 deploy:run
func (e *rollbackTestEnv) addHost(t *testing.T, grantDeploy bool) inventory.Host {
	t.Helper()
	id := uuid.New()
	host, err := e.inv.CreateHost(e.ctx, inventory.Host{
		NodeID:  e.nodeID,
		Name:    "rb-host-" + id.String()[:8],
		Address: fmt.Sprintf("10.%d.%d.%d", id[0]%250+1, id[1]%250+1, id[2]%250+1),
		Port:    22,
		OS:      "linux",
	})
	if err != nil {
		t.Fatalf("创建主机: %v", err)
	}
	if err := e.inv.UpsertHostAccount(e.ctx, inventory.HostAccount{
		HostID: host.ID, Alias: "root", Username: "root", AuthType: "password",
		CredentialCiphertext: []byte{0x01},
	}); err != nil {
		t.Fatalf("写入主机账户: %v", err)
	}
	if grantDeploy {
		if _, err := e.inv.CreateGrant(e.ctx, rbac.Grant{
			SubjectID: e.userID,
			Actions:   []rbac.Action{rbac.ActionDeployRun},
			ScopeType: "host",
			ScopeIDs:  []uuid.UUID{host.ID},
			Effect:    "allow",
		}); err != nil {
			t.Fatalf("写入授权: %v", err)
		}
	}
	return host
}

// createOriginalTask 直接写入一条已结束的原任务及目标
func (e *rollbackTestEnv) createOriginalTask(t *testing.T, kind string, targets []Target) Task {
	t.Helper()
	now := time.Now().UTC()
	orig := Task{
		ID:        uuid.New(),
		Kind:      kind,
		CreatedBy: e.userID,
		Status:    "succeeded",
		Content:   []byte(`{"files":[],"backup":true}`),
		Strategy:  Strategy{BatchSize: 10, Concurrency: 5, OnFailure: "continue", TimeoutSeconds: 300},
		CreatedAt: now.Truncate(time.Microsecond),
	}
	for i := range targets {
		targets[i].TaskID = orig.ID
		if targets[i].TargetType == "" {
			targets[i].TargetType = "host"
		}
		if targets[i].Status == "" {
			targets[i].Status = "succeeded"
		}
		if targets[i].FinishedAt == nil {
			finished := now
			targets[i].FinishedAt = &finished
		}
	}
	if err := e.store.Create(e.ctx, orig, targets); err != nil {
		t.Fatalf("创建原任务: %v", err)
	}
	return orig
}

// TestRollbackCreatesChildTaskWithBackupManifests 验证回滚生成子任务并只保留有备份的目标及其清单
func TestRollbackCreatesChildTaskWithBackupManifests(t *testing.T) {
	e := newRollbackTestEnv(t)
	h1 := e.addHost(t, true)
	h2 := e.addHost(t, true)
	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/h1/0-a","sha256":"abc"}]`)
	orig := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: h1.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
		{TargetID: h2.ID, NodeID: e.nodeID, AccountAlias: "root"},
	})

	created, err := e.svc.Rollback(e.ctx, auth.User{ID: e.userID}, orig.ID)
	if err != nil {
		t.Fatalf("Rollback 失败: %v", err)
	}
	if created.ID == orig.ID || created.Kind != "rollback" || created.CreatedBy != e.userID || created.Status != "pending" {
		t.Fatalf("新任务基础字段不符: %+v", created)
	}
	if created.ParentID == nil || *created.ParentID != orig.ID {
		t.Fatalf("ParentID = %v，期望 %s", created.ParentID, orig.ID)
	}
	var content map[string]string
	if err := json.Unmarshal(created.Content, &content); err != nil {
		t.Fatalf("解析新任务 content: %v", err)
	}
	if content["task_id"] != orig.ID.String() {
		t.Fatalf("content.task_id = %q，期望 %s", content["task_id"], orig.ID)
	}
	if created.Strategy != orig.Strategy {
		t.Fatalf("策略未沿用原任务: %+v", created.Strategy)
	}

	targets, err := e.store.Targets(e.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].TargetID != h1.ID || targets[0].Status != "pending" ||
		targets[0].AccountAlias != "root" || targets[0].NodeID != e.nodeID {
		t.Fatalf("回滚目标不符: %+v", targets)
	}
	assertJSONEqual(t, targets[0].Backup, manifest)

	// 审计一条 task.rollback，记录原任务与目标数
	var detailRaw []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = 'task.rollback' and target_id = $1`,
		orig.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatalf("查询 task.rollback 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["original_task_id"] != orig.ID.String() || detail["targets"] != float64(1) {
		t.Fatalf("审计 detail 不符: %v", detail)
	}
}

// TestRollbackMarksUnauthorizedTargets 验证回滚按当前授权逐台判定，无权限目标落 unauthorized
func TestRollbackMarksUnauthorizedTargets(t *testing.T) {
	e := newRollbackTestEnv(t)
	allowedHost := e.addHost(t, true)
	deniedHost := e.addHost(t, false)
	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/h/0-a","sha256":"abc"}]`)
	orig := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: allowedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
		{TargetID: deniedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
	})

	created, err := e.svc.Rollback(e.ctx, auth.User{ID: e.userID}, orig.ID)
	if err != nil {
		t.Fatalf("Rollback 失败: %v", err)
	}
	targets, err := e.store.Targets(e.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[uuid.UUID]Target{}
	for _, target := range targets {
		byHost[target.TargetID] = target
	}
	if byHost[allowedHost.ID].Status != "pending" {
		t.Fatalf("有权限目标状态 = %q，期望 pending", byHost[allowedHost.ID].Status)
	}
	if got := byHost[deniedHost.ID]; got.Status != "unauthorized" || got.ErrorMessage != "unauthorized" {
		t.Fatalf("无权限目标 = %+v，期望 unauthorized", got)
	}

	// 创建者但所有目标均无 deploy:run 时仍按 Create 语义落 unauthorized 目标行
	allDenied := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: deniedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
	})
	createdAllDenied, err := e.svc.Rollback(e.ctx, auth.User{ID: e.userID}, allDenied.ID)
	if err != nil {
		t.Fatalf("全部无权限时 Rollback 应创建任务: %v", err)
	}
	allDeniedTargets, err := e.store.Targets(e.ctx, createdAllDenied.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(allDeniedTargets) != 1 || allDeniedTargets[0].Status != "unauthorized" ||
		allDeniedTargets[0].ErrorMessage != "unauthorized" {
		t.Fatalf("全部无权限目标 = %+v，期望 unauthorized", allDeniedTargets)
	}
}

// TestRollbackForbiddenForUnrelatedUser 验证不可见原任务的用户回滚返回 ErrForbidden 且不落新任务
func TestRollbackForbiddenForUnrelatedUser(t *testing.T) {
	e := newRollbackTestEnv(t)
	host := e.addHost(t, true)
	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/h/0-a","sha256":"abc"}]`)
	orig := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: host.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
	})

	otherID := uuid.New()
	if _, err := e.pool.Exec(e.ctx,
		`insert into users (id, username, display_name, source) values ($1, $2, '回滚测试', 'local')`,
		otherID, "rb-other-"+otherID.String(),
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.pool.Exec(context.Background(), `delete from users where id = $1`, otherID)
	})

	if _, err := e.svc.Rollback(e.ctx, auth.User{ID: otherID}, orig.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("无关用户回滚 err = %v，期望 ErrForbidden", err)
	}
	var count int
	if err := e.pool.QueryRow(e.ctx, `select count(*) from tasks where parent_task_id = $1`, orig.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("无权回滚仍生成 %d 个子任务", count)
	}
}

// TestRollbackRejectsInvalidAndExpired 验证非 deploy、无备份与备份过期均返回 ErrInvalid 且不落新任务
func TestRollbackRejectsInvalidAndExpired(t *testing.T) {
	e := newRollbackTestEnv(t)
	h1 := e.addHost(t, true)
	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/h/0-a","sha256":"abc"}]`)

	commandTask := e.createOriginalTask(t, "command", []Target{
		{TargetID: h1.ID, NodeID: e.nodeID, AccountAlias: "root"},
	})
	noBackup := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: h1.ID, NodeID: e.nodeID, AccountAlias: "root"},
	})
	old := time.Now().UTC().Add(-8 * 24 * time.Hour)
	expired := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: h1.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest, FinishedAt: &old},
	})
	archivedHost := e.addHost(t, true)
	if err := e.inv.ArchiveHost(e.ctx, archivedHost.ID); err != nil {
		t.Fatalf("归档主机: %v", err)
	}
	archived := e.createOriginalTask(t, "deploy", []Target{
		{TargetID: archivedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Backup: manifest},
	})

	cases := []struct {
		name   string
		taskID uuid.UUID
		want   string
	}{
		{"非 deploy 任务", commandTask.ID, "仅文件分发任务支持回滚"},
		{"无备份", noBackup.ID, "没有可回滚的备份"},
		{"备份过期", expired.ID, "备份已过期"},
		{"主机已归档", archived.ID, "主机已归档"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.svc.Rollback(e.ctx, auth.User{ID: e.userID}, tc.taskID)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v，期望 ErrInvalid 含 %q", err, tc.want)
			}
			var count int
			if err := e.pool.QueryRow(e.ctx, `select count(*) from tasks where parent_task_id = $1`, tc.taskID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("校验失败仍生成 %d 个子任务", count)
			}
		})
	}

	if _, err := e.svc.Rollback(e.ctx, auth.User{ID: e.userID}, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在的任务 err = %v，期望 ErrNotFound", err)
	}
}

// TestRetryOnlyIncludesFailedTargets 验证重试只复制 failed/interrupted 目标并重置状态与输出
func TestRetryOnlyIncludesFailedTargets(t *testing.T) {
	e := newRollbackTestEnv(t)
	h1 := e.addHost(t, true)
	h2 := e.addHost(t, true)
	h3 := e.addHost(t, true)
	exit := 1
	orig := e.createOriginalTask(t, "command", []Target{
		{TargetID: h1.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "succeeded"},
		{TargetID: h2.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed",
			ExitCode: &exit, Stdout: "out", Stderr: "err", OutputTruncated: true,
			DurationMS: 123, ErrorMessage: "exit 1", Backup: []byte(`[{"dest":"/a"}]`)},
		{TargetID: h3.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "interrupted"},
	})

	admin := auth.User{ID: e.userID, IsPlatformAdmin: true}
	created, err := e.svc.Retry(e.ctx, admin, orig.ID)
	if err != nil {
		t.Fatalf("Retry 失败: %v", err)
	}
	if created.ID == orig.ID || created.Kind != "command" || created.CreatedBy != e.userID || created.Status != "pending" {
		t.Fatalf("新任务基础字段不符: %+v", created)
	}
	if created.ParentID == nil || *created.ParentID != orig.ID {
		t.Fatalf("ParentID = %v，期望 %s", created.ParentID, orig.ID)
	}
	if created.Strategy != orig.Strategy {
		t.Fatalf("策略未沿用原任务: %+v", created.Strategy)
	}
	assertJSONEqual(t, created.Content, orig.Content)

	targets, err := e.store.Targets(e.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("重试目标数 = %d，期望 2: %+v", len(targets), targets)
	}
	byHost := map[uuid.UUID]Target{}
	for _, target := range targets {
		byHost[target.TargetID] = target
	}
	for _, hostID := range []uuid.UUID{h2.ID, h3.ID} {
		got := byHost[hostID]
		if got.Status != "pending" || got.AccountAlias != "root" || got.NodeID != e.nodeID ||
			got.TargetType != "host" || got.ExitCode != nil || got.Stdout != "" || got.Stderr != "" ||
			got.OutputTruncated || got.DurationMS != 0 || got.ErrorMessage != "" ||
			len(got.Backup) != 0 || got.StartedAt != nil || got.FinishedAt != nil {
			t.Fatalf("重试目标 %s 未重置: %+v", hostID, got)
		}
	}
	if _, ok := byHost[h1.ID]; ok {
		t.Fatalf("成功目标不应进入重试任务")
	}

	// 审计一条 task.retry，记录原任务、目标数与授权数
	var detailRaw []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = 'task.retry' and target_id = $1`,
		orig.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatalf("查询 task.retry 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["original_task_id"] != orig.ID.String() || detail["targets"] != float64(2) ||
		detail["authorized"] != float64(2) {
		t.Fatalf("审计 detail 不符: %v", detail)
	}
}

// TestRetryReauthorizesAndRejectsInvalid 验证重试按当前授权判定并拒绝非法状态
func TestRetryReauthorizesAndRejectsInvalid(t *testing.T) {
	e := newRollbackTestEnv(t)
	allowedHost := e.addHost(t, true)
	deniedHost := e.addHost(t, false)
	if _, err := e.inv.CreateGrant(e.ctx, rbac.Grant{
		SubjectID: e.userID,
		Actions:   []rbac.Action{rbac.ActionHostExec},
		ScopeType: "host",
		ScopeIDs:  []uuid.UUID{allowedHost.ID},
		Effect:    "allow",
	}); err != nil {
		t.Fatalf("写入授权: %v", err)
	}
	orig := e.createOriginalTask(t, "command", []Target{
		{TargetID: allowedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed"},
		{TargetID: deniedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "interrupted"},
	})
	created, err := e.svc.Retry(e.ctx, auth.User{ID: e.userID}, orig.ID)
	if err != nil {
		t.Fatalf("Retry 失败: %v", err)
	}
	targets, err := e.store.Targets(e.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[uuid.UUID]Target{}
	for _, target := range targets {
		byHost[target.TargetID] = target
	}
	if byHost[allowedHost.ID].Status != "pending" {
		t.Fatalf("有权限目标状态 = %q，期望 pending", byHost[allowedHost.ID].Status)
	}
	if got := byHost[deniedHost.ID]; got.Status != "unauthorized" || got.ErrorMessage != "unauthorized" {
		t.Fatalf("无权限目标 = %+v，期望 unauthorized", got)
	}

	successOnly := e.createOriginalTask(t, "command", []Target{
		{TargetID: allowedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "succeeded"},
	})
	rollbackTask := e.createOriginalTask(t, "rollback", []Target{
		{TargetID: allowedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed"},
	})
	upgradeTask := e.createOriginalTask(t, "node_upgrade", []Target{
		{TargetID: allowedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed"},
	})
	archivedHost := e.addHost(t, true)
	if err := e.inv.ArchiveHost(e.ctx, archivedHost.ID); err != nil {
		t.Fatalf("归档主机: %v", err)
	}
	archivedTask := e.createOriginalTask(t, "command", []Target{
		{TargetID: archivedHost.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed"},
	})
	// 未结束任务：pending 与 running 均拒绝重试
	pendingTask := Task{
		ID: uuid.New(), Kind: "command", CreatedBy: e.userID, Status: "pending",
		Content: []byte(`{"command":"echo hi"}`), Strategy: orig.Strategy,
	}
	if err := e.store.Create(e.ctx, pendingTask, []Target{
		{TaskID: pendingTask.ID, TargetID: allowedHost.ID, NodeID: e.nodeID, TargetType: "host", AccountAlias: "root", Status: "failed"},
	}); err != nil {
		t.Fatal(err)
	}
	runningTask := pendingTask
	runningTask.ID = uuid.New()
	runningTask.Status = "running"
	if err := e.store.Create(e.ctx, runningTask, []Target{
		{TaskID: runningTask.ID, TargetID: allowedHost.ID, NodeID: e.nodeID, TargetType: "host", AccountAlias: "root", Status: "failed"},
	}); err != nil {
		t.Fatal(err)
	}

	otherID := uuid.New()
	if _, err := e.pool.Exec(e.ctx,
		`insert into users (id, username, display_name, source) values ($1, $2, '重试测试', 'local')`,
		otherID, "rt-other-"+otherID.String(),
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.pool.Exec(context.Background(), `delete from users where id = $1`, otherID)
	})

	cases := []struct {
		name   string
		user   auth.User
		taskID uuid.UUID
		want   string
	}{
		{"无可重试目标", auth.User{ID: e.userID}, successOnly.ID, "无可重试目标"},
		{"回滚任务", auth.User{ID: e.userID}, rollbackTask.ID, "仅 command/deploy 任务支持重试"},
		{"节点升级任务", auth.User{ID: e.userID}, upgradeTask.ID, "仅 command/deploy 任务支持重试"},
		{"主机已归档", auth.User{ID: e.userID}, archivedTask.ID, "主机已归档"},
		{"pending 任务", auth.User{ID: e.userID}, pendingTask.ID, "任务尚未结束"},
		{"running 任务", auth.User{ID: e.userID}, runningTask.ID, "任务尚未结束"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.svc.Retry(e.ctx, tc.user, tc.taskID)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v，期望 ErrInvalid 含 %q", err, tc.want)
			}
			var count int
			if err := e.pool.QueryRow(e.ctx, `select count(*) from tasks where parent_task_id = $1`, tc.taskID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("校验失败仍生成 %d 个子任务", count)
			}
		})
	}

	if _, err := e.svc.Retry(e.ctx, auth.User{ID: otherID}, orig.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("无关用户重试 err = %v，期望 ErrForbidden", err)
	}
	if _, err := e.svc.Retry(e.ctx, auth.User{ID: e.userID}, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在的任务 err = %v，期望 ErrNotFound", err)
	}
}

// TestCreateExpandsAllTargetsBeyondDefaultLimit 验证按标签展开目标不受列表默认 100 条分页限制
func TestCreateExpandsAllTargetsBeyondDefaultLimit(t *testing.T) {
	e := newRollbackTestEnv(t)
	const total = 120
	tag := fmt.Sprintf("expand=%d", time.Now().UnixNano())
	for i := 0; i < total; i++ {
		host, err := e.inv.CreateHost(e.ctx, inventory.Host{
			NodeID:  e.nodeID,
			Name:    fmt.Sprintf("expand-host-%d", i),
			Address: fmt.Sprintf("10.88.%d.%d", i/250, i%250+1),
			Port:    22,
			OS:      "linux",
			Tags:    map[string]string{"expand": strings.TrimPrefix(tag, "expand=")},
		})
		if err != nil {
			t.Fatalf("创建主机 %d 失败: %v", i, err)
		}
		if err := e.inv.UpsertHostAccount(e.ctx, inventory.HostAccount{
			HostID: host.ID, Alias: "root", Username: "root", AuthType: "password",
			CredentialCiphertext: []byte{0x01},
		}); err != nil {
			t.Fatalf("写入账户 %d 失败: %v", i, err)
		}
	}
	created, err := e.svc.Create(e.ctx, auth.User{ID: e.userID, IsPlatformAdmin: true}, CreateRequest{
		Kind:     "command",
		Target:   TargetSpec{Tag: tag},
		Command:  "echo hi",
		Strategy: Strategy{OnFailure: "continue"},
	})
	if err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	targets, err := e.store.Targets(e.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != total {
		t.Fatalf("展开目标数 = %d，期望 %d", len(targets), total)
	}
}

// TestRetryRejectsRemovedAccount 验证重试时账户别名已删除返回 ErrInvalid 且不生成子任务
func TestRetryRejectsRemovedAccount(t *testing.T) {
	e := newRollbackTestEnv(t)
	host := e.addHost(t, true)
	orig := e.createOriginalTask(t, "command", []Target{
		{TargetID: host.ID, NodeID: e.nodeID, AccountAlias: "root", Status: "failed"},
	})
	if _, err := e.pool.Exec(e.ctx, `delete from host_accounts where host_id = $1 and alias = 'root'`, host.ID); err != nil {
		t.Fatalf("删除主机账户: %v", err)
	}

	_, err := e.svc.Retry(e.ctx, auth.User{ID: e.userID, IsPlatformAdmin: true}, orig.ID)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "不存在账户别名") {
		t.Fatalf("err = %v，期望 ErrInvalid 含「不存在账户别名」", err)
	}
	var count int
	if err := e.pool.QueryRow(e.ctx, `select count(*) from tasks where parent_task_id = $1`, orig.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("账户不存在仍生成 %d 个子任务", count)
	}
}
