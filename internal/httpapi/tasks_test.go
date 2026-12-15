// 文件名: tasks_test.go
// 描述: 任务创建接口测试：逐台授权、账户解析、归档排除与审计 fail-closed
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodepkg"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/task"
	"github.com/coreops/coreops/internal/tunnel"
)

// taskTestFixture 任务接口测试环境：资源与清理
type taskTestFixture struct {
	ctx    context.Context
	pool   *pgxpool.Pool
	inv    *inventory.PGStore
	siteID uuid.UUID
	nodeID uuid.UUID
	hosts  []uuid.UUID
}

// newTaskTestFixture 创建站点、节点与主机，注册逆序清理
func newTaskTestFixture(t *testing.T, hostCount int) *taskTestFixture {
	t.Helper()
	ctx, pool := integrationPool(t)
	inv := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	site, err := inv.CreateSite(ctx, "task-site-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := inv.CreateNode(ctx, site.ID, "task-node-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	f := &taskTestFixture{ctx: ctx, pool: pool, inv: inv, siteID: site.ID, nodeID: node.ID}
	for i := 0; i < hostCount; i++ {
		h, err := inv.CreateHost(ctx, inventory.Host{
			NodeID:  node.ID,
			Name:    fmt.Sprintf("task-host-%s-%d", suffix, i),
			Address: fmt.Sprintf("10.77.%d.%d", i, time.Now().Nanosecond()%200+1),
			Port:    22,
			OS:      "linux",
		})
		if err != nil {
			t.Fatal(err)
		}
		f.hosts = append(f.hosts, h.ID)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	return f
}

// addAccount 为主机写入一个账户（仅元信息，测试凭据为任意字节）
func (f *taskTestFixture) addAccount(t *testing.T, hostID uuid.UUID, alias string) {
	t.Helper()
	if err := f.inv.UpsertHostAccount(f.ctx, inventory.HostAccount{
		HostID: hostID, Alias: alias, Username: "root", AuthType: "password",
		CredentialCiphertext: []byte{0x01, 0x02, 0x03},
	}); err != nil {
		t.Fatal(err)
	}
}

// taskCreateResp 任务创建响应体
type taskCreateResp struct {
	ID      uuid.UUID `json:"id"`
	Kind    string    `json:"kind"`
	Status  string    `json:"status"`
	Targets []struct {
		TargetID     uuid.UUID `json:"target_id"`
		TargetType   string    `json:"target_type"`
		Status       string    `json:"status"`
		AccountAlias string    `json:"account_alias"`
		ErrorMessage string    `json:"error_message"`
	} `json:"targets"`
}

// TestTasksEndpointRequiresAuth 校验未登录提交任务或回滚返回 401（无需数据库）
func TestTasksEndpointRequiresAuth(t *testing.T) {
	mux := http.NewServeMux()
	NewTasks(task.NewService(nil, nil, nil, nil, nil)).Register(mux, nil)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", nil, `{}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 = %d, 期望 401", rec.Code)
	}
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+uuid.NewString()+"/rollback", nil, ``)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("回滚状态码 = %d, 期望 401", rec.Code)
	}
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+uuid.NewString()+"/retry", nil, ``)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("重试状态码 = %d, 期望 401", rec.Code)
	}
}

// TestCreateTaskRejectsUnauthorizedHosts 集成：目标 [H1,H2] 中仅 H1 有授权
// 任务仍成功创建，H1 为 pending，H2 落 unauthorized 行，审计仅一条 task.create
func TestCreateTaskRejectsUnauthorizedHosts(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	f.addAccount(t, h1, "root")
	f.addAccount(t, h2, "root")

	userID := insertTestUser(t, f.pool, false)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, userID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, userID)
	})
	insertTestGrant(t, f.pool, userID, []rbac.Action{rbac.ActionHostExec}, "host", []uuid.UUID{h1})

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, userID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	body := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q,%q]},"command":"echo hi","strategy":{"batch_size":10,"concurrency":5,"on_failure":"continue","timeout_seconds":300}}`, h1, h2)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", cookie, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应: %v (%s)", err, rec.Body.String())
	}
	if len(resp.Targets) != 2 {
		t.Fatalf("目标数 = %d, 期望 2", len(resp.Targets))
	}
	byHost := map[uuid.UUID]int{}
	for i, target := range resp.Targets {
		byHost[target.TargetID] = i
	}
	t1 := resp.Targets[byHost[h1]]
	if t1.Status != "pending" || t1.AccountAlias != "root" || t1.ErrorMessage != "" {
		t.Fatalf("H1 目标 = %+v", t1)
	}
	t2 := resp.Targets[byHost[h2]]
	if t2.Status != "unauthorized" || t2.ErrorMessage != "unauthorized" || t2.AccountAlias != "root" {
		t.Fatalf("H2 目标 = %+v", t2)
	}

	// 审计只有一条 task.create，detail 记录聚合值与账户别名
	rows, err := f.pool.Query(f.ctx,
		`select detail from audit_logs where action = 'task.create' and target_id = $1`, resp.ID.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var detail map[string]any
		if err := rows.Scan(&detail); err != nil {
			t.Fatal(err)
		}
		if detail["kind"] != "command" || detail["targets"] != float64(2) || detail["authorized"] != float64(1) {
			t.Fatalf("审计 detail = %v", detail)
		}
		if detail["command_summary"] != "echo hi" {
			t.Fatalf("审计 command_summary = %v", detail["command_summary"])
		}
		accounts, _ := detail["accounts"].([]any)
		if len(accounts) != 1 || accounts[0] != "root" {
			t.Fatalf("审计 accounts = %v", detail["accounts"])
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("task.create 审计条数 = %d, 期望 1", count)
	}
}

// TestCreateTaskRequiresSingleCredentialOrAlias 集成：主机多账户未指定别名返回 400，指定后成功
func TestCreateTaskRequiresSingleCredentialOrAlias(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	h1 := f.hosts[0]
	f.addAccount(t, h1, "app")
	f.addAccount(t, h1, "ops")

	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, adminID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, adminID)
	})

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	noAlias := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q]},"command":"echo hi","strategy":{"on_failure":"continue"}}`, h1)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", cookie, noAlias)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("多账户未指定别名状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	var taskCount int
	if err := f.pool.QueryRow(f.ctx, `select count(*) from tasks where created_by = $1`, adminID).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if taskCount != 0 {
		t.Fatalf("校验失败仍落任务 %d 条", taskCount)
	}

	unknown := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q]},"command":"echo hi","account_alias":"missing","strategy":{"on_failure":"continue"}}`, h1)
	rec = doJSON(mux, http.MethodPost, "/api/tasks", cookie, unknown)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未知别名状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	withAlias := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q]},"command":"echo hi","account_alias":"ops","strategy":{"on_failure":"continue"}}`, h1)
	rec = doJSON(mux, http.MethodPost, "/api/tasks", cookie, withAlias)
	if rec.Code != http.StatusCreated {
		t.Fatalf("指定别名状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	if len(resp.Targets) != 1 || resp.Targets[0].AccountAlias != "ops" || resp.Targets[0].Status != "pending" {
		t.Fatalf("目标 = %+v", resp.Targets)
	}
}

// TestCreateTaskExpansionExcludesArchivedHost 集成：按标签展开排除归档主机，显式指定归档主机返回 400
func TestCreateTaskExpansionExcludesArchivedHost(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	f.addAccount(t, h1, "root")
	f.addAccount(t, h2, "root")
	// 使用唯一标签，避免共享测试库中其他主机的 env=prod 混入展开结果
	tag := fmt.Sprintf("tasktest=%d", time.Now().UnixNano())
	if _, err := f.pool.Exec(f.ctx,
		`update hosts set tags = jsonb_build_object(split_part($3, '=', 1), split_part($3, '=', 2)) where id in ($1,$2)`,
		h1, h2, tag); err != nil {
		t.Fatal(err)
	}
	if err := f.inv.ArchiveHost(f.ctx, h2); err != nil {
		t.Fatal(err)
	}

	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, adminID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, adminID)
	})
	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	byTag := fmt.Sprintf(`{"kind":"command","target":{"tag":%q},"command":"echo hi","strategy":{"on_failure":"continue"}}`, tag)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", cookie, byTag)
	if rec.Code != http.StatusCreated {
		t.Fatalf("按标签创建状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应: %v", err)
	}
	if len(resp.Targets) != 1 || resp.Targets[0].TargetID != h1 {
		t.Fatalf("按标签展开目标 = %+v, 期望只含 %s", resp.Targets, h1)
	}

	explicit := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q]},"command":"echo hi","strategy":{"on_failure":"continue"}}`, h2)
	rec = doJSON(mux, http.MethodPost, "/api/tasks", cookie, explicit)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("显式归档主机状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
}

// createTaskDirect 直接写入一条任务及逐台目标，返回任务 ID
func (f *taskTestFixture) createTaskDirect(t *testing.T, creator uuid.UUID, targets []task.Target) uuid.UUID {
	t.Helper()
	id := uuid.New()
	tk := task.Task{
		ID:        id,
		Kind:      "command",
		CreatedBy: creator,
		Status:    "succeeded",
		Content:   []byte(`{"command":"echo hi"}`),
		Strategy:  task.Strategy{BatchSize: 10, Concurrency: 5, OnFailure: "continue", TimeoutSeconds: 300},
	}
	for i := range targets {
		targets[i].TaskID = id
		if targets[i].TargetType == "" {
			targets[i].TargetType = "host"
		}
		if targets[i].AccountAlias == "" {
			targets[i].AccountAlias = "root"
		}
	}
	if err := task.NewStore(f.pool).Create(f.ctx, tk, targets); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestTaskVisibleToCreatorAndScopedAuditor 集成：创建者与覆盖目标主机的 audit:view 可见，详情不含输出，输出接口返回内容
func TestTaskVisibleToCreatorAndScopedAuditor(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	creatorID := insertTestUser(t, f.pool, false)
	auditorID := insertTestUser(t, f.pool, false)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, creatorID)
	})
	insertTestGrant(t, f.pool, auditorID, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{h2})
	taskID := f.createTaskDirect(t, creatorID, []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded", Stdout: "out-h1", Stderr: "err-h1", OutputTruncated: true},
		{TargetID: h2, NodeID: f.nodeID, Status: "succeeded", Stdout: "out-h2"},
	})

	sessions := auth.NewSessions(f.pool, time.Hour)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	creatorCookie := newTestSession(t, sessions, creatorID)
	auditorCookie := newTestSession(t, sessions, auditorID)

	// 创建者：详情 200，不包含 stdout/stderr 字段
	rec := doJSON(mux, http.MethodGet, "/api/tasks/"+taskID.String(), creatorCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("创建者详情状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	var detail map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, `"stdout"`) || strings.Contains(raw, `"stderr"`) {
		t.Fatalf("详情不应含输出字段: %s", raw)
	}
	targets, _ := detail["targets"].([]any)
	if len(targets) != 2 {
		t.Fatalf("详情目标数 = %d，期望 2", len(targets))
	}

	// 创建者：输出 200
	rec = doJSON(mux, http.MethodGet, "/api/tasks/"+taskID.String()+"/targets/"+h1.String()+"/output", creatorCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("创建者输出状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Stdout    string `json:"stdout"`
		Stderr    string `json:"stderr"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Stdout != "out-h1" || out.Stderr != "err-h1" || !out.Truncated {
		t.Fatalf("输出 = %+v", out)
	}

	// 范围内审计员：详情与输出均 200
	for _, path := range []string{
		"/api/tasks/" + taskID.String(),
		"/api/tasks/" + taskID.String() + "/targets/" + h2.String() + "/output",
	} {
		rec = doJSON(mux, http.MethodGet, path, auditorCookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("审计员 GET %s 状态码 = %d，响应 %s", path, rec.Code, rec.Body.String())
		}
	}

	// 列表：创建者与审计员都能看到该任务
	for name, cookie := range map[string]*http.Cookie{"创建者": creatorCookie, "审计员": auditorCookie} {
		rec = doJSON(mux, http.MethodGet, "/api/tasks?limit=200", cookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s列表状态码 = %d，响应 %s", name, rec.Code, rec.Body.String())
		}
		var listed []struct {
			ID uuid.UUID `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range listed {
			if item.ID == taskID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s列表未包含任务 %s", name, taskID)
		}
	}

	// 非法分页参数返回 400
	for _, q := range []string{"limit=x", "limit=0", "offset=-1", "limit=201"} {
		rec = doJSON(mux, http.MethodGet, "/api/tasks?"+q, creatorCookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("查询 %s 状态码 = %d，期望 400", q, rec.Code)
		}
	}
}

// TestTaskOutputForbiddenForUnrelatedUser 集成：无关用户查看详情与输出均 403，不存在的任务 404
func TestTaskOutputForbiddenForUnrelatedUser(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	h1 := f.hosts[0]
	creatorID := insertTestUser(t, f.pool, false)
	otherID := insertTestUser(t, f.pool, false)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, creatorID)
	})
	// 仅授予对别的主机范围的 audit:view，不应覆盖本任务
	otherHost := insertTestHost(t, f.pool, f.nodeID, nil, fmt.Sprintf("%d", time.Now().UnixNano()))
	insertTestGrant(t, f.pool, otherID, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{otherHost})
	taskID := f.createTaskDirect(t, creatorID, []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded", Stdout: "secret"},
	})

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, otherID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	for _, path := range []string{
		"/api/tasks/" + taskID.String(),
		"/api/tasks/" + taskID.String() + "/targets/" + h1.String() + "/output",
	} {
		rec := doJSON(mux, http.MethodGet, path, cookie, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("无关用户 GET %s 状态码 = %d，期望 403，响应 %s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("403 响应泄露输出: %s", rec.Body.String())
		}
	}

	// 任务不存在返回 404
	rec := doJSON(mux, http.MethodGet, "/api/tasks/"+uuid.New().String(), cookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在任务状态码 = %d，期望 404", rec.Code)
	}
	// 目标不在任务内返回 404（创建者视角）
	muxCreator := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(muxCreator, sessions)
	creatorCookie := newTestSession(t, sessions, creatorID)
	rec = doJSON(muxCreator, http.MethodGet, "/api/tasks/"+taskID.String()+"/targets/"+uuid.New().String()+"/output", creatorCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在目标状态码 = %d，期望 404", rec.Code)
	}
}

// TestTaskVisibleToGlobalAuditorAndNodeTask 集成：节点任务（无主机目标）仅创建者、管理员与全局 audit:view 可见
func TestTaskVisibleToGlobalAuditorAndNodeTask(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	h1 := f.hosts[0]
	creatorID := insertTestUser(t, f.pool, false)
	scopedID := insertTestUser(t, f.pool, false)
	globalID := insertTestUser(t, f.pool, false)
	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, creatorID)
	})
	insertTestGrant(t, f.pool, scopedID, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{h1})
	insertTestGrant(t, f.pool, globalID, []rbac.Action{rbac.ActionAuditView}, "global", nil)

	// 节点升级任务：target_type=node，target_id=node_id
	taskID := f.createTaskDirect(t, creatorID, []task.Target{
		{TargetID: f.nodeID, NodeID: f.nodeID, TargetType: "node", Status: "succeeded"},
	})
	_ = taskID
	sessions := auth.NewSessions(f.pool, time.Hour)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	path := "/api/tasks/" + taskID.String()

	if rec := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, scopedID), ""); rec.Code != http.StatusForbidden {
		t.Fatalf("主机范围审计员访问节点任务状态码 = %d，期望 403", rec.Code)
	}
	if rec := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, globalID), ""); rec.Code != http.StatusOK {
		t.Fatalf("全局审计员访问节点任务状态码 = %d，期望 200", rec.Code)
	}
	if rec := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, adminID), ""); rec.Code != http.StatusOK {
		t.Fatalf("平台管理员访问节点任务状态码 = %d，期望 200", rec.Code)
	}
}

// TestRollbackTaskEndpoint 集成：回滚返回 201 新任务；非 deploy/无备份/过期返回 400，不存在返回 404
func TestRollbackTaskEndpoint(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	f.addAccount(t, h1, "root")
	f.addAccount(t, h2, "root")

	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, adminID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, adminID)
	})
	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	store := task.NewStore(f.pool)

	now := time.Now().UTC()
	manifest := []byte(`[{"dest":"/etc/a","backup":"orig/h1/0-a","sha256":"abc"}]`)
	orig := task.Task{
		ID: uuid.New(), Kind: "deploy", CreatedBy: adminID, Status: "succeeded",
		Content:  []byte(`{"files":[],"backup":true}`),
		Strategy: task.Strategy{BatchSize: 10, Concurrency: 5, OnFailure: "continue", TimeoutSeconds: 300},
	}
	if err := store.Create(f.ctx, orig, []task.Target{
		{TaskID: orig.ID, TargetID: h1, NodeID: f.nodeID, TargetType: "host", AccountAlias: "root", Status: "succeeded", Backup: manifest, FinishedAt: &now},
		{TaskID: orig.ID, TargetID: h2, NodeID: f.nodeID, TargetType: "host", AccountAlias: "root", Status: "succeeded", FinishedAt: &now},
	}); err != nil {
		t.Fatal(err)
	}

	rec := doJSON(mux, http.MethodPost, "/api/tasks/"+orig.ID.String()+"/rollback", cookie, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("回滚状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID       uuid.UUID  `json:"id"`
		Kind     string     `json:"kind"`
		ParentID *uuid.UUID `json:"parent_task_id"`
		Status   string     `json:"status"`
		Targets  []struct {
			TargetID uuid.UUID `json:"target_id"`
			Status   string    `json:"status"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析回滚响应: %v (%s)", err, rec.Body.String())
	}
	if resp.ID == uuid.Nil || resp.Kind != "rollback" || resp.Status != "pending" ||
		resp.ParentID == nil || *resp.ParentID != orig.ID ||
		len(resp.Targets) != 1 || resp.Targets[0].TargetID != h1 || resp.Targets[0].Status != "pending" {
		t.Fatalf("回滚响应不符: %+v", resp)
	}

	// 非 deploy 原任务返回 400
	commandID := f.createTaskDirect(t, adminID, []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"},
	})
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+commandID.String()+"/rollback", cookie, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非 deploy 回滚状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 无备份清单返回 400
	noBackup := task.Task{
		ID: uuid.New(), Kind: "deploy", CreatedBy: adminID, Status: "succeeded",
		Content:  []byte(`{"files":[],"backup":true}`),
		Strategy: orig.Strategy,
	}
	if err := store.Create(f.ctx, noBackup, []task.Target{
		{TaskID: noBackup.ID, TargetID: h1, NodeID: f.nodeID, TargetType: "host", AccountAlias: "root", Status: "succeeded", FinishedAt: &now},
	}); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+noBackup.ID.String()+"/rollback", cookie, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "没有可回滚的备份") {
		t.Fatalf("无备份回滚状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 备份过期返回 400
	old := now.Add(-8 * 24 * time.Hour)
	expired := task.Task{
		ID: uuid.New(), Kind: "deploy", CreatedBy: adminID, Status: "succeeded",
		Content:  []byte(`{"files":[],"backup":true}`),
		Strategy: orig.Strategy,
	}
	if err := store.Create(f.ctx, expired, []task.Target{
		{TaskID: expired.ID, TargetID: h1, NodeID: f.nodeID, TargetType: "host", AccountAlias: "root", Status: "succeeded", Backup: manifest, FinishedAt: &old},
	}); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+expired.ID.String()+"/rollback", cookie, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "备份已过期") {
		t.Fatalf("过期回滚状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 不可见原任务的用户返回 403
	otherID := insertTestUser(t, f.pool, false)
	otherCookie := newTestSession(t, sessions, otherID)
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+orig.ID.String()+"/rollback", otherCookie, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无关用户回滚状态码 = %d，期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	// 不存在返回 404
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+uuid.NewString()+"/rollback", cookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在任务回滚状态码 = %d，期望 404", rec.Code)
	}
}

// TestCreateTaskAuditFailureAbortsCreate 集成：审计写库失败返回 500 且不创建任务
func TestCreateTaskAuditFailureAbortsCreate(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	h1 := f.hosts[0]
	f.addAccount(t, h1, "root")

	adminID := insertTestUser(t, f.pool, true)
	dead, err := db.Connect(f.ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(dead))).Register(mux, sessions)

	body := fmt.Sprintf(`{"kind":"command","target":{"host_ids":[%q]},"command":"echo hi","strategy":{"on_failure":"continue"}}`, h1)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", cookie, body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("状态码 = %d, 期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	var taskCount int
	if err := f.pool.QueryRow(f.ctx, `select count(*) from tasks where created_by = $1`, adminID).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if taskCount != 0 {
		t.Fatalf("审计失败仍落任务 %d 条", taskCount)
	}
}

// TestRetryTaskEndpoint 集成：重试返回 201 新任务；无可重试目标/非 command|deploy 返回 400，无关用户 403，不存在 404
func TestRetryTaskEndpoint(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	f.addAccount(t, h1, "root")
	f.addAccount(t, h2, "root")

	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, adminID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, adminID)
	})
	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	store := task.NewStore(f.pool)

	now := time.Now().UTC()
	exit := 1
	createdTask := func(kind string, targets []task.Target) task.Task {
		t.Helper()
		tk := task.Task{
			ID: uuid.New(), Kind: kind, CreatedBy: adminID, Status: "failed",
			Content:  []byte(`{"command":"echo hi"}`),
			Strategy: task.Strategy{BatchSize: 10, Concurrency: 5, OnFailure: "continue", TimeoutSeconds: 300},
		}
		for i := range targets {
			targets[i].TaskID = tk.ID
			if targets[i].TargetType == "" {
				targets[i].TargetType = "host"
			}
			if targets[i].AccountAlias == "" {
				targets[i].AccountAlias = "root"
			}
			targets[i].FinishedAt = &now
		}
		if err := store.Create(f.ctx, tk, targets); err != nil {
			t.Fatal(err)
		}
		return tk
	}
	orig := createdTask("command", []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"},
		{TargetID: h2, NodeID: f.nodeID, Status: "failed", ExitCode: &exit, Stdout: "err-out", ErrorMessage: "exit 1"},
	})

	rec := doJSON(mux, http.MethodPost, "/api/tasks/"+orig.ID.String()+"/retry", cookie, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("重试状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析重试响应: %v (%s)", err, rec.Body.String())
	}
	if resp.ID == uuid.Nil || resp.ID == orig.ID || resp.Kind != "command" || resp.Status != "pending" {
		t.Fatalf("重试响应不符: %+v", resp)
	}
	if len(resp.Targets) != 1 || resp.Targets[0].TargetID != h2 || resp.Targets[0].Status != "pending" ||
		resp.Targets[0].AccountAlias != "root" || resp.Targets[0].ErrorMessage != "" {
		t.Fatalf("重试响应目标不符: %+v", resp.Targets)
	}
	var parentID *uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `select parent_task_id from tasks where id = $1`, resp.ID).Scan(&parentID); err != nil {
		t.Fatal(err)
	}
	if parentID == nil || *parentID != orig.ID {
		t.Fatalf("parent_task_id = %v，期望 %s", parentID, orig.ID)
	}

	// 无可重试目标返回 400
	successOnly := createdTask("command", []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"},
	})
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+successOnly.ID.String()+"/retry", cookie, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "无可重试目标") {
		t.Fatalf("无可重试目标状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 非 command/deploy 任务返回 400
	rollbackTask := createdTask("rollback", []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "failed"},
	})
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+rollbackTask.ID.String()+"/retry", cookie, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("回滚任务重试状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 原任务尚未结束时返回 400
	runningTask := createdTask("command", []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "failed"},
	})
	if _, err := f.pool.Exec(f.ctx, `update tasks set status = 'running' where id = $1`, runningTask.ID); err != nil {
		t.Fatal(err)
	}
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+runningTask.ID.String()+"/retry", cookie, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "任务尚未结束") {
		t.Fatalf("运行中任务重试状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 不可见原任务的用户返回 403
	otherID := insertTestUser(t, f.pool, false)
	otherCookie := newTestSession(t, sessions, otherID)
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+orig.ID.String()+"/retry", otherCookie, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无关用户重试状态码 = %d，期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	// 不存在返回 404
	rec = doJSON(mux, http.MethodPost, "/api/tasks/"+uuid.NewString()+"/retry", cookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在任务重试状态码 = %d，期望 404", rec.Code)
	}
}

// TestCreateDeployTaskFillsSHA256AndRejectsMalformed 集成：未填 sha256 时按内容补齐并存储，非法摘要返回 400
func TestCreateDeployTaskFillsSHA256AndRejectsMalformed(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	h1 := f.hosts[0]
	f.addAccount(t, h1, "root")
	adminID := insertTestUser(t, f.pool, true)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `update tasks set parent_task_id = null where created_by = $1`, adminID)
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, adminID)
	})
	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	body := fmt.Sprintf(`{"kind":"deploy","target":{"host_ids":[%q]},"files":[{"path":"/tmp/a","data_b64":"QUJD","sha256":""}],"backup":false,"strategy":{"on_failure":"continue"}}`, h1)
	rec := doJSON(mux, http.MethodPost, "/api/tasks", cookie, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("deploy 创建状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var contentRaw []byte
	if err := f.pool.QueryRow(f.ctx, `select content from tasks where id = $1`, resp.ID).Scan(&contentRaw); err != nil {
		t.Fatal(err)
	}
	var content struct {
		Files []tunnel.FileSpec `json:"files"`
	}
	if err := json.Unmarshal(contentRaw, &content); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("ABC"))
	want := hex.EncodeToString(sum[:])
	if len(content.Files) != 1 || content.Files[0].SHA256 != want {
		t.Fatalf("content.files[0].sha256 = %+v，期望 %q", content.Files, want)
	}

	badBody := fmt.Sprintf(`{"kind":"deploy","target":{"host_ids":[%q]},"files":[{"path":"/tmp/a","data_b64":"QUJD","sha256":"bad"}],"strategy":{"on_failure":"continue"}}`, h1)
	rec = doJSON(mux, http.MethodPost, "/api/tasks", cookie, badBody)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 sha256 状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	dupBody := fmt.Sprintf(`{"kind":"deploy","target":{"host_ids":[%q]},"files":[{"path":"/tmp/a","data_b64":"QUJD"},{"path":"/tmp//a","data_b64":"REVG"}],"strategy":{"on_failure":"continue"}}`, h1)
	rec = doJSON(mux, http.MethodPost, "/api/tasks", cookie, dupBody)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "文件目标路径重复") {
		t.Fatalf("重复目标路径状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestTaskListFiltersBeforePagination 集成：其他用户更多任务存在时，用户旧任务仍出现在第一页且 offset 分页正确
func TestTaskListFiltersBeforePagination(t *testing.T) {
	f := newTaskTestFixture(t, 1)
	creatorID := insertTestUser(t, f.pool, false)
	otherID := insertTestUser(t, f.pool, false)
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by in ($1, $2)`, creatorID, otherID)
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	setTime := func(id uuid.UUID, offset time.Duration) {
		if _, err := f.pool.Exec(f.ctx, `update tasks set created_at = $2 where id = $1`, id, base.Add(offset)); err != nil {
			t.Fatal(err)
		}
	}
	cOld := f.createTaskDirect(t, creatorID, nil)
	setTime(cOld, 0)
	cMid := f.createTaskDirect(t, creatorID, nil)
	setTime(cMid, 3*time.Second)
	cNew := f.createTaskDirect(t, creatorID, nil)
	setTime(cNew, 10*time.Second)
	for i := 0; i < 5; i++ {
		other := f.createTaskDirect(t, otherID, nil)
		setTime(other, time.Duration(i+1)*time.Second)
	}

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, creatorID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)

	fetch := func(offset int) []uuid.UUID {
		rec := doJSON(mux, http.MethodGet, fmt.Sprintf("/api/tasks?limit=2&offset=%d", offset), cookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("offset=%d 状态码 = %d，响应 %s", offset, rec.Code, rec.Body.String())
		}
		var listed []struct {
			ID uuid.UUID `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
			t.Fatal(err)
		}
		ids := make([]uuid.UUID, 0, len(listed))
		for _, item := range listed {
			ids = append(ids, item.ID)
		}
		return ids
	}
	page1 := fetch(0)
	if len(page1) != 2 || page1[0] != cNew || page1[1] != cMid {
		t.Fatalf("第一页 = %v，期望 [%s %s]", page1, cNew, cMid)
	}
	page2 := fetch(2)
	if len(page2) != 1 || page2[0] != cOld {
		t.Fatalf("第二页 = %v，期望 [%s]", page2, cOld)
	}
}

// TestTaskListGlobalAllowWithScopedDeny 集成：全局 audit:view allow 与主机范围 deny 共存时，
// 被 deny 主机的任务不出现在列表，其他主机任务与创建者自己的任务仍可见
func TestTaskListGlobalAllowWithScopedDeny(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	creatorID := insertTestUser(t, f.pool, false)
	auditorID := insertTestUser(t, f.pool, false)
	insertTestGrant(t, f.pool, auditorID, []rbac.Action{rbac.ActionAuditView}, "global", nil)
	if _, err := f.pool.Exec(f.ctx, `
		insert into grants (subject_id, actions, scope_type, scope_ids, scope_tags, effect)
		values ($1, $2, 'host', $3, '{}'::jsonb, 'deny')`,
		auditorID, []string{string(rbac.ActionAuditView)}, []uuid.UUID{h1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by in ($1, $2)`, creatorID, auditorID)
	})
	deniedTask := f.createTaskDirect(t, creatorID, []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"},
	})
	allowedTask := f.createTaskDirect(t, creatorID, []task.Target{
		{TargetID: h2, NodeID: f.nodeID, Status: "succeeded"},
	})
	ownTask := f.createTaskDirect(t, auditorID, []task.Target{
		{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"},
	})

	sessions := auth.NewSessions(f.pool, time.Hour)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	rec := doJSON(mux, http.MethodGet, "/api/tasks?limit=200", newTestSession(t, sessions, auditorID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	var listed []struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	seen := map[uuid.UUID]bool{}
	for _, item := range listed {
		seen[item.ID] = true
	}
	if seen[deniedTask] {
		t.Fatalf("被主机 deny 的任务 %s 不应出现在列表", deniedTask)
	}
	if !seen[allowedTask] {
		t.Fatalf("其他主机任务 %s 应可见", allowedTask)
	}
	if !seen[ownTask] {
		t.Fatalf("创建者自己的任务 %s 应可见", ownTask)
	}
	// 详情同样无权，列表与详情权限保持一致
	rec = doJSON(mux, http.MethodGet, "/api/tasks/"+deniedTask.String(), newTestSession(t, sessions, auditorID), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("被 deny 任务详情状态码 = %d，期望 403", rec.Code)
	}
}

// TestTaskListScopedAuditorPagination 集成：范围审计员在大量不可见任务存在时仍按可见集合正确分页
func TestTaskListScopedAuditorPagination(t *testing.T) {
	f := newTaskTestFixture(t, 2)
	h1, h2 := f.hosts[0], f.hosts[1]
	creatorID := insertTestUser(t, f.pool, false)
	auditorID := insertTestUser(t, f.pool, false)
	insertTestGrant(t, f.pool, auditorID, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{h2})
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from tasks where created_by = $1`, creatorID)
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	setTime := func(id uuid.UUID, offset time.Duration) {
		if _, err := f.pool.Exec(f.ctx, `update tasks set created_at = $2 where id = $1`, id, base.Add(offset)); err != nil {
			t.Fatal(err)
		}
	}
	a1 := f.createTaskDirect(t, creatorID, []task.Target{{TargetID: h2, NodeID: f.nodeID, Status: "succeeded"}})
	setTime(a1, 1*time.Second)
	a2 := f.createTaskDirect(t, creatorID, []task.Target{{TargetID: h2, NodeID: f.nodeID, Status: "succeeded"}})
	setTime(a2, 2*time.Second)
	a3 := f.createTaskDirect(t, creatorID, []task.Target{{TargetID: h2, NodeID: f.nodeID, Status: "succeeded"}})
	setTime(a3, 3*time.Second)
	for i := 0; i < 5; i++ {
		denied := f.createTaskDirect(t, creatorID, []task.Target{{TargetID: h1, NodeID: f.nodeID, Status: "succeeded"}})
		setTime(denied, time.Duration(i+10)*time.Second)
	}

	sessions := auth.NewSessions(f.pool, time.Hour)
	cookie := newTestSession(t, sessions, auditorID)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, nil, audit.New(f.pool))).Register(mux, sessions)
	fetch := func(offset int) []uuid.UUID {
		rec := doJSON(mux, http.MethodGet, fmt.Sprintf("/api/tasks?limit=2&offset=%d", offset), cookie, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("offset=%d 状态码 = %d，响应 %s", offset, rec.Code, rec.Body.String())
		}
		var listed []struct {
			ID uuid.UUID `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
			t.Fatal(err)
		}
		ids := make([]uuid.UUID, 0, len(listed))
		for _, item := range listed {
			ids = append(ids, item.ID)
		}
		return ids
	}
	page1 := fetch(0)
	if len(page1) != 2 || page1[0] != a3 || page1[1] != a2 {
		t.Fatalf("范围审计员第一页 = %v，期望 [%s %s]", page1, a3, a2)
	}
	page2 := fetch(2)
	if len(page2) != 1 || page2[0] != a1 {
		t.Fatalf("范围审计员第二页 = %v，期望 [%s]", page2, a1)
	}
}

// TestCreateNodeUpgradeTask 集成：平台管理员提交节点升级任务，落库内容/策略/目标并写 task.create；非管理员 403
func TestCreateNodeUpgradeTask(t *testing.T) {
	f := newTaskTestFixture(t, 0)
	adminID := insertTestUser(t, f.pool, true)
	nonAdminID := insertTestUser(t, f.pool, false)
	t.Cleanup(func() {
		b := context.Background()
		f.pool.Exec(b, `update tasks set parent_task_id = null where created_by in ($1, $2)`, adminID, nonAdminID)
		f.pool.Exec(b, `delete from tasks where created_by in ($1, $2)`, adminID, nonAdminID)
	})
	pkgStore := nodepkg.NewStore(f.pool, t.TempDir())
	pkg, err := pkgStore.Save(f.ctx, "2.0.0", "linux-amd64", strings.NewReader("new-binary"), adminID)
	if err != nil {
		t.Fatalf("准备升级包: %v", err)
	}
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `delete from node_packages where id = $1`, pkg.ID)
	})

	sessions := auth.NewSessions(f.pool, time.Hour)
	mux := http.NewServeMux()
	NewTasks(task.NewService(task.NewStore(f.pool), f.inv, &tunnel.Hub{}, pkgStore, audit.New(f.pool))).Register(mux, sessions)

	body := fmt.Sprintf(`{"kind":"node_upgrade","package_id":%q,"node_ids":[%q]}`, pkg.ID, f.nodeID)

	// 非平台管理员被拒绝且不落任务
	rec := doJSON(mux, http.MethodPost, "/api/tasks", newTestSession(t, sessions, nonAdminID), body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非管理员创建升级任务状态码 = %d，期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	var nonAdminCount int
	if err := f.pool.QueryRow(f.ctx, `select count(*) from tasks where created_by = $1`, nonAdminID).Scan(&nonAdminCount); err != nil {
		t.Fatal(err)
	}
	if nonAdminCount != 0 {
		t.Fatalf("非管理员仍创建了 %d 个任务", nonAdminCount)
	}

	// 平台管理员创建成功
	rec = doJSON(mux, http.MethodPost, "/api/tasks", newTestSession(t, sessions, adminID), body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("管理员创建升级任务状态码 = %d，期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var resp taskCreateResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应: %v (%s)", err, rec.Body.String())
	}
	if resp.Kind != "node_upgrade" || resp.Status != "pending" || len(resp.Targets) != 1 {
		t.Fatalf("升级任务响应不符: %+v", resp)
	}
	if tg := resp.Targets[0]; tg.TargetID != f.nodeID || tg.TargetType != "node" || tg.Status != "pending" {
		t.Fatalf("升级目标不符: %+v", tg)
	}

	// 任务 content 与固定策略
	var contentRaw, strategyRaw []byte
	if err := f.pool.QueryRow(f.ctx,
		`select content, strategy from tasks where id = $1`, resp.ID,
	).Scan(&contentRaw, &strategyRaw); err != nil {
		t.Fatal(err)
	}
	var content map[string]any
	if err := json.Unmarshal(contentRaw, &content); err != nil {
		t.Fatal(err)
	}
	if content["package_id"] != pkg.ID.String() || content["version"] != "2.0.0" ||
		content["sha256"] != pkg.SHA256 || content["size"] != float64(pkg.Size) ||
		content["download_path"] != "/api/node/packages/"+pkg.ID.String()+"/file" {
		t.Fatalf("升级任务 content 不符: %v", content)
	}
	var strategy task.Strategy
	if err := json.Unmarshal(strategyRaw, &strategy); err != nil {
		t.Fatal(err)
	}
	if strategy.BatchSize != 1 || strategy.Concurrency != 1 || strategy.OnFailure != "stop" || strategy.TimeoutSeconds != 120 {
		t.Fatalf("升级任务策略不符: %+v", strategy)
	}

	// 审计 task.create: kind/targets/version
	var detailRaw []byte
	if err := f.pool.QueryRow(f.ctx,
		`select detail from audit_logs where action = 'task.create' and target_id = $1`, resp.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatalf("查询 task.create 审计: %v", err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["kind"] != "node_upgrade" || detail["targets"] != float64(1) || detail["version"] != "2.0.0" {
		t.Fatalf("task.create detail 不符: %v", detail)
	}
}
