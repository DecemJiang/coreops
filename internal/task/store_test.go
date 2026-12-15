// 文件名: store_test.go
// 描述: task 存储层的 PostgreSQL 集成测试（未配置 TEST_DATABASE_URL 时跳过）
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/db"
)

// taskTestEnv 测试环境：连接池、迁移后的库与已插入的用户/节点
type taskTestEnv struct {
	ctx    context.Context
	pool   *pgxpool.Pool
	store  *Store
	userID uuid.UUID
	nodeID uuid.UUID
}

// newTaskTestEnv 连接测试库并准备用户与节点，未配置 TEST_DATABASE_URL 时跳过
func newTaskTestEnv(t *testing.T) *taskTestEnv {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var userID, siteID, nodeID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, '任务测试', 'local') returning id`,
		"task-test-"+suffix,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "task-site-"+suffix,
	).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, "task-node-"+suffix,
	).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `update tasks set parent_task_id = null where created_by = $1`, userID)
		pool.Exec(ctx, `delete from tasks where created_by = $1`, userID)
		pool.Exec(ctx, `delete from nodes where id = $1`, nodeID)
		pool.Exec(ctx, `delete from sites where id = $1`, siteID)
		pool.Exec(ctx, `delete from users where id = $1`, userID)
	})
	return &taskTestEnv{ctx: ctx, pool: pool, store: NewStore(pool), userID: userID, nodeID: nodeID}
}

// newTestTask 构造一条待创建的任务
func (e *taskTestEnv) newTestTask(kind, status string) Task {
	return Task{
		ID:        uuid.New(),
		Kind:      kind,
		CreatedBy: e.userID,
		Status:    status,
		Content:   []byte(`{"command":"echo hi"}`),
		Strategy:  Strategy{BatchSize: 10, Concurrency: 5, OnFailure: "continue", TimeoutSeconds: 300},
		CreatedAt: time.Now().UTC().Truncate(time.Microsecond),
	}
}

// newTestTarget 构造一条待创建的目标
func (e *taskTestEnv) newTestTarget(taskID uuid.UUID, status string) Target {
	return Target{
		TaskID:       taskID,
		TargetID:     uuid.New(),
		NodeID:       e.nodeID,
		TargetType:   "host",
		AccountAlias: "root",
		Status:       status,
	}
}

// assertJSONEqual 比较两段 JSON 语义是否一致（jsonb 落库后会规范化空白）
func assertJSONEqual(t *testing.T, got, want []byte) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("解析实际 JSON 失败: %v (%s)", err, got)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("解析期望 JSON 失败: %v (%s)", err, want)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("JSON 不一致:\n实际: %s\n期望: %s", got, want)
	}
}

// TestCreateAndGetTask 验证 Create 在单事务写入任务与目标，Get/Targets 字段一致
func TestCreateAndGetTask(t *testing.T) {
	e := newTaskTestEnv(t)

	parent := e.newTestTask("command", "succeeded")
	if err := e.store.Create(e.ctx, parent, nil); err != nil {
		t.Fatalf("创建父任务失败: %v", err)
	}
	task := e.newTestTask("deploy", "pending")
	task.ParentID = &parent.ID
	t1 := e.newTestTarget(task.ID, "pending")
	t2 := e.newTestTarget(task.ID, "unauthorized")
	t2.ErrorMessage = "unauthorized"
	if err := e.store.Create(e.ctx, task, []Target{t1, t2}); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}

	got, err := e.store.Get(e.ctx, task.ID)
	if err != nil {
		t.Fatalf("查询任务失败: %v", err)
	}
	if got.ID != task.ID || got.Kind != task.Kind || got.CreatedBy != task.CreatedBy || got.Status != task.Status {
		t.Fatalf("任务基础字段不一致: got %+v, want %+v", got, task)
	}
	if got.ParentID == nil || *got.ParentID != parent.ID {
		t.Fatalf("ParentID 不一致: got %v, want %v", got.ParentID, parent.ID)
	}
	assertJSONEqual(t, got.Content, task.Content)
	if got.Strategy != task.Strategy {
		t.Fatalf("Strategy 不一致: got %+v, want %+v", got.Strategy, task.Strategy)
	}
	if !got.CreatedAt.Equal(task.CreatedAt) {
		t.Fatalf("CreatedAt 不一致: got %v, want %v", got.CreatedAt, task.CreatedAt)
	}
	if got.StartedAt != nil || got.FinishedAt != nil {
		t.Fatalf("新任务 StartedAt/FinishedAt 应为空: %+v", got)
	}

	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatalf("查询目标失败: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("目标数 = %d, 期望 2", len(targets))
	}
	byID := map[uuid.UUID]Target{}
	for _, target := range targets {
		byID[target.TargetID] = target
	}
	gotT1 := byID[t1.TargetID]
	if gotT1.TaskID != task.ID || gotT1.NodeID != e.nodeID || gotT1.TargetType != "host" ||
		gotT1.AccountAlias != "root" || gotT1.Status != "pending" {
		t.Fatalf("目标 1 字段不一致: %+v", gotT1)
	}
	if gotT1.ExitCode != nil || gotT1.StartedAt != nil || gotT1.FinishedAt != nil || gotT1.OutputTruncated {
		t.Fatalf("目标 1 初始可选字段应为空: %+v", gotT1)
	}
	gotT2 := byID[t2.TargetID]
	if gotT2.Status != "unauthorized" || gotT2.ErrorMessage != "unauthorized" {
		t.Fatalf("目标 2 字段不一致: %+v", gotT2)
	}
}

// TestCreateRollsBackOnTargetError 验证目标写入失败时任务不会落库
func TestCreateRollsBackOnTargetError(t *testing.T) {
	e := newTaskTestEnv(t)
	task := e.newTestTask("command", "pending")
	bad := e.newTestTarget(task.ID, "bogus-status")
	if err := e.store.Create(e.ctx, task, []Target{bad}); err == nil {
		t.Fatal("非法目标状态应导致 Create 失败")
	}
	if _, err := e.store.Get(e.ctx, task.ID); err == nil {
		t.Fatal("目标写入失败后任务不应存在")
	}
}

// TestSetStatusOptimistic 验证 SetStatus 按 from 状态做乐观更新，不匹配时报错
func TestSetStatusOptimistic(t *testing.T) {
	e := newTaskTestEnv(t)
	task := e.newTestTask("command", "pending")
	if err := e.store.Create(e.ctx, task, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetStatus(e.ctx, task.ID, "pending", "running"); err != nil {
		t.Fatalf("SetStatus pending->running 失败: %v", err)
	}
	got, err := e.store.Get(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" || got.StartedAt == nil {
		t.Fatalf("状态或开始时间不符: %+v", got)
	}
	if err := e.store.SetStatus(e.ctx, task.ID, "pending", "succeeded"); err == nil {
		t.Fatal("from 状态不匹配时应返回错误")
	}
	got, err = e.store.Get(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "running" {
		t.Fatalf("失败的乐观更新不应改变状态: %s", got.Status)
	}
	if err := e.store.SetStatus(e.ctx, task.ID, "running", "succeeded"); err != nil {
		t.Fatalf("SetStatus running->succeeded 失败: %v", err)
	}
	got, err = e.store.Get(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "succeeded" || got.FinishedAt == nil {
		t.Fatalf("终态或结束时间不符: %+v", got)
	}
}

// TestSetTargetRunningAndResult 验证目标 running->succeeded/failed 约束与结果字段落库
func TestSetTargetRunningAndResult(t *testing.T) {
	e := newTaskTestEnv(t)
	task := e.newTestTask("command", "running")
	target := e.newTestTarget(task.ID, "pending")
	other := e.newTestTarget(task.ID, "pending")
	if err := e.store.Create(e.ctx, task, []Target{target, other}); err != nil {
		t.Fatal(err)
	}

	// pending 状态不能直接写结果
	pendingResult := target
	pendingResult.Status = "succeeded"
	if err := e.store.SetTargetResult(e.ctx, pendingResult); err == nil {
		t.Fatal("pending -> succeeded 应被拒绝")
	}

	if err := e.store.SetTargetRunning(e.ctx, task.ID, target.TargetID); err != nil {
		t.Fatalf("SetTargetRunning 失败: %v", err)
	}
	// 重复置 running 应失败（仅允许 pending -> running）
	if err := e.store.SetTargetRunning(e.ctx, task.ID, target.TargetID); err == nil {
		t.Fatal("重复 SetTargetRunning 应返回错误")
	}

	exitCode := 3
	result := target
	result.Status = "succeeded"
	result.ExitCode = &exitCode
	result.Stdout = "hello"
	result.Stderr = "warn"
	result.OutputTruncated = true
	result.DurationMS = 1234
	result.ErrorMessage = ""
	result.Backup = []byte(`[{"dest":"/etc/a","backup":"b/a","sha256":"abc"}]`)
	if err := e.store.SetTargetResult(e.ctx, result); err != nil {
		t.Fatalf("SetTargetResult 失败: %v", err)
	}
	// 非 running 状态不允许再次写结果
	if err := e.store.SetTargetResult(e.ctx, result); err == nil {
		t.Fatal("终态 -> succeeded 应被拒绝")
	}

	targets, err := e.store.Targets(e.ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("目标数 = %d, 期望 2", len(targets))
	}
	var got Target
	for _, item := range targets {
		if item.TargetID == target.TargetID {
			got = item
		}
	}
	if got.Status != "succeeded" || got.ExitCode == nil || *got.ExitCode != exitCode ||
		got.Stdout != "hello" || got.Stderr != "warn" || !got.OutputTruncated ||
		got.DurationMS != 1234 || got.ErrorMessage != "" {
		t.Fatalf("目标结果字段不一致: %+v", got)
	}
	if got.StartedAt == nil || got.FinishedAt == nil {
		t.Fatalf("目标时间字段应已填充: %+v", got)
	}
	assertJSONEqual(t, got.Backup, result.Backup)

	// 非法结果状态应被拒绝
	if err := e.store.SetTargetRunning(e.ctx, task.ID, other.TargetID); err != nil {
		t.Fatal(err)
	}
	other.Status = "running"
	if err := e.store.SetTargetResult(e.ctx, other); err == nil {
		t.Fatal("running -> running 应被拒绝")
	}
}

// TestMarkInterrupted 验证 running 任务的 succeeded/running/pending 目标中非终态目标全部置 interrupted
func TestMarkInterrupted(t *testing.T) {
	e := newTaskTestEnv(t)
	runningTask := e.newTestTask("command", "running")
	succeededTarget := e.newTestTarget(runningTask.ID, "succeeded")
	runningTarget := e.newTestTarget(runningTask.ID, "running")
	pendingTarget := e.newTestTarget(runningTask.ID, "pending")
	if err := e.store.Create(e.ctx, runningTask, []Target{succeededTarget, runningTarget, pendingTarget}); err != nil {
		t.Fatal(err)
	}
	doneTask := e.newTestTask("command", "succeeded")
	doneTarget := e.newTestTarget(doneTask.ID, "succeeded")
	if err := e.store.Create(e.ctx, doneTask, []Target{doneTarget}); err != nil {
		t.Fatal(err)
	}

	n, err := e.store.MarkInterrupted(e.ctx)
	if err != nil {
		t.Fatalf("MarkInterrupted 失败: %v", err)
	}
	if n < 1 {
		t.Fatalf("MarkInterrupted 返回 %d，期望至少 1", n)
	}
	got, err := e.store.Get(e.ctx, runningTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "interrupted" || got.FinishedAt == nil {
		t.Fatalf("running 任务应置为 interrupted: %+v", got)
	}
	gotDone, err := e.store.Get(e.ctx, doneTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotDone.Status != "succeeded" {
		t.Fatalf("已完成任务不应被改写: %s", gotDone.Status)
	}
	targets, err := e.store.Targets(e.ctx, runningTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		switch target.TargetID {
		case succeededTarget.TargetID:
			if target.Status != "succeeded" {
				t.Fatalf("已成功目标不应被改写: %+v", target)
			}
		case runningTarget.TargetID, pendingTarget.TargetID:
			if target.Status != "interrupted" || target.FinishedAt == nil {
				t.Fatalf("非终态目标应置为 interrupted: %+v", target)
			}
		}
	}
	failed, err := e.store.FailedTargets(e.ctx, runningTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 2 {
		t.Fatalf("FailedTargets 数量 = %d，期望 2（running 与 pending 均转 interrupted）", len(failed))
	}
}

// TestDeleteExpiredRemovesOnlyTerminalOldTasks 验证只删除过期终态任务并级联删除目标
func TestDeleteExpiredRemovesOnlyTerminalOldTasks(t *testing.T) {
	e := newTaskTestEnv(t)
	now := time.Now().UTC()
	oldFinished := now.AddDate(0, 0, -200)

	oldDone := e.newTestTask("command", "succeeded")
	oldDone.CreatedAt = oldFinished
	if err := e.store.Create(e.ctx, oldDone, []Target{e.newTestTarget(oldDone.ID, "succeeded")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `update tasks set finished_at = $2 where id = $1`, oldDone.ID, oldFinished); err != nil {
		t.Fatal(err)
	}

	newDone := e.newTestTask("command", "failed")
	if err := e.store.Create(e.ctx, newDone, []Target{e.newTestTarget(newDone.ID, "failed")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `update tasks set finished_at = $2 where id = $1`, newDone.ID, now); err != nil {
		t.Fatal(err)
	}

	oldPending := e.newTestTask("command", "pending")
	oldPending.CreatedAt = oldFinished
	if err := e.store.Create(e.ctx, oldPending, []Target{e.newTestTarget(oldPending.ID, "pending")}); err != nil {
		t.Fatal(err)
	}
	oldRunning := e.newTestTask("command", "running")
	oldRunning.CreatedAt = oldFinished
	if err := e.store.Create(e.ctx, oldRunning, []Target{e.newTestTarget(oldRunning.ID, "running")}); err != nil {
		t.Fatal(err)
	}
	// 兜底 finished_at 为空时按 created_at 判断：旧终态任务也应清理
	oldCanceledNoFinish := e.newTestTask("command", "canceled")
	oldCanceledNoFinish.CreatedAt = oldFinished
	if err := e.store.Create(e.ctx, oldCanceledNoFinish, nil); err != nil {
		t.Fatal(err)
	}

	n, err := e.store.DeleteExpired(e.ctx, now.AddDate(0, 0, -180))
	if err != nil {
		t.Fatalf("DeleteExpired 失败: %v", err)
	}
	if n != 2 {
		t.Fatalf("DeleteExpired 返回 %d, 期望 2", n)
	}
	for _, id := range []uuid.UUID{oldDone.ID, oldCanceledNoFinish.ID} {
		if _, err := e.store.Get(e.ctx, id); err == nil {
			t.Fatalf("过期终态任务 %s 应被删除", id)
		}
	}
	for _, id := range []uuid.UUID{newDone.ID, oldPending.ID, oldRunning.ID} {
		if _, err := e.store.Get(e.ctx, id); err != nil {
			t.Fatalf("任务 %s 不应被删除: %v", id, err)
		}
	}
	targets, err := e.store.Targets(e.ctx, oldDone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 0 {
		t.Fatalf("过期任务目标应级联删除，剩余 %d", len(targets))
	}
}

// TestDeleteExpiredNullsParentRefOfFreshChild 验证过期父任务被引用时仍可清理，子任务保留且父引用置空
func TestDeleteExpiredNullsParentRefOfFreshChild(t *testing.T) {
	e := newTaskTestEnv(t)
	now := time.Now().UTC()
	oldFinished := now.AddDate(0, 0, -200)

	parent := e.newTestTask("command", "succeeded")
	parent.CreatedAt = oldFinished
	if err := e.store.Create(e.ctx, parent, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `update tasks set finished_at = $2 where id = $1`, parent.ID, oldFinished); err != nil {
		t.Fatal(err)
	}
	child := e.newTestTask("command", "pending")
	child.ParentID = &parent.ID
	if err := e.store.Create(e.ctx, child, []Target{e.newTestTarget(child.ID, "pending")}); err != nil {
		t.Fatal(err)
	}

	n, err := e.store.DeleteExpired(e.ctx, now.AddDate(0, 0, -180))
	if err != nil {
		t.Fatalf("DeleteExpired 失败: %v", err)
	}
	if n != 1 {
		t.Fatalf("DeleteExpired 返回 %d, 期望 1", n)
	}
	if _, err := e.store.Get(e.ctx, parent.ID); err == nil {
		t.Fatal("过期父任务应被删除")
	}
	gotChild, err := e.store.Get(e.ctx, child.ID)
	if err != nil {
		t.Fatalf("子任务不应被删除: %v", err)
	}
	if gotChild.ParentID != nil {
		t.Fatalf("子任务 parent_task_id 应置空: %v", gotChild.ParentID)
	}
}

// TestPendingTasksListAndFailedTargets 验证 PendingTasks、List 与 FailedTargets 过滤
func TestPendingTasksListAndFailedTargets(t *testing.T) {
	e := newTaskTestEnv(t)
	pending := e.newTestTask("command", "pending")
	pending.CreatedAt = time.Now().UTC().Add(-2 * time.Second).Truncate(time.Microsecond)
	if err := e.store.Create(e.ctx, pending, []Target{
		e.newTestTarget(pending.ID, "failed"),
		e.newTestTarget(pending.ID, "interrupted"),
		e.newTestTarget(pending.ID, "succeeded"),
	}); err != nil {
		t.Fatal(err)
	}
	running := e.newTestTask("command", "running")
	if err := e.store.Create(e.ctx, running, nil); err != nil {
		t.Fatal(err)
	}

	pendingTasks, err := e.store.PendingTasks(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	hasPending, hasRunning := false, false
	for _, item := range pendingTasks {
		if item.ID == pending.ID {
			hasPending = true
		}
		if item.ID == running.ID {
			hasRunning = true
		}
	}
	if !hasPending || hasRunning {
		t.Fatalf("PendingTasks 过滤不符: hasPending=%v hasRunning=%v", hasPending, hasRunning)
	}

	failed, err := e.store.FailedTargets(e.ctx, pending.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(failed) != 2 {
		t.Fatalf("FailedTargets 数量 = %d, 期望 2", len(failed))
	}
	for _, target := range failed {
		if target.Status != "failed" && target.Status != "interrupted" {
			t.Fatalf("FailedTargets 返回了非失败目标: %+v", target)
		}
	}

	list, err := e.store.List(e.ctx, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range list {
		if item.ID == pending.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("List 未包含刚创建的任务")
	}

	if _, err := e.store.Get(e.ctx, uuid.New()); err == nil {
		t.Fatal("查询不存在的任务应返回错误")
	}
}
