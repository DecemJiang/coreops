// 文件名: query_test.go
// 描述: 审计查询过滤、分页与快照流式导出（JSONL/CSV）测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package audit

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// readOnlyAuditPool 创建只读事务连接池：SELECT 快照查询可成功，但审计写入会被数据库拒绝
func readOnlyAuditPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatalf("解析测试数据库连接串失败: %v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET default_transaction_read_only = on`)
		return err
	}
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("创建只读连接池失败: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping 只读连接池失败: %v", err)
	}
	return pool
}

// insertTestUser 插入唯一用户名的测试用户，并在测试结束时清理该用户（审计行不删除）
func insertTestUser(t *testing.T, pool *pgxpool.Pool, username string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	ctx := context.Background()
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, username, source) VALUES ($1, $2, 'local')`, id, username); err != nil {
		t.Fatalf("插入测试用户失败: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id); err != nil {
			t.Logf("清理测试用户失败: %v", err)
		}
	})
	return id
}

// assertHex64 校验哈希为 64 位小写 hex
func assertHex64(t *testing.T, name, value string) {
	t.Helper()
	if len(value) != 64 || strings.ToLower(value) != value {
		t.Fatalf("%s 不是 64 位小写 hex: %q", name, value)
	}
	if _, err := hex.DecodeString(value); err != nil {
		t.Fatalf("%s 不是合法 hex: %v", name, err)
	}
}

// TestAuditQueryFiltersAndPagination 校验各类过滤条件、半开时间区间与分页排序
func TestAuditQueryFiltersAndPagination(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	marker := "auditq-" + uuid.NewString()
	action := "test.query." + marker
	hostID := uuid.New()
	username := "auditq-user-" + uuid.NewString()
	actor := insertTestUser(t, pool, username)

	// 三条记录：第 1 条通过 detail.host_id 关联主机，第 2 条 target_type=host，第 3 条无 actor
	entries := []Entry{
		{ActorID: &actor, Action: action, TargetType: "host", TargetID: marker,
			Detail: map[string]any{"host_id": hostID.String(), "n": 1}},
		{ActorID: &actor, Action: action, TargetType: "host", TargetID: hostID.String(),
			Detail: map[string]any{"target_id": hostID.String()}},
		{Action: action, TargetType: "test", TargetID: marker + "-x",
			Detail: map[string]any{"n": 3}},
	}
	for i, e := range entries {
		if err := svc.Log(ctx, e); err != nil {
			t.Fatalf("写入第 %d 条审计失败: %v", i, err)
		}
	}

	// 按 action 精确过滤：3 条，id DESC
	page, err := svc.Query(ctx, QueryFilter{Action: action})
	if err != nil {
		t.Fatalf("按 action 查询失败: %v", err)
	}
	if page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("按 action 查询 total=%d len=%d, 期望 3/3", page.Total, len(page.Items))
	}
	if page.Items[0].ID <= page.Items[1].ID || page.Items[1].ID <= page.Items[2].ID {
		t.Fatalf("结果未按 id DESC 排序: %d,%d,%d", page.Items[0].ID, page.Items[1].ID, page.Items[2].ID)
	}
	// id DESC：第 3 条（无 actor）在最前，前两条带 actor
	if page.Items[0].ActorUsername != "" || page.Items[0].ActorID != nil {
		t.Fatalf("无 actor 的记录 actor_username 应为空: %q", page.Items[0].ActorUsername)
	}
	if page.Items[1].ActorUsername != username || page.Items[2].ActorUsername != username {
		t.Fatalf("actor_username 未正确关联: %+v", page.Items)
	}
	for _, it := range page.Items {
		assertHex64(t, "prev_hash", it.PrevHash)
		assertHex64(t, "hash", it.Hash)
		if len(it.Detail) == 0 || it.Detail[0] != '{' {
			t.Fatalf("detail 应为 JSON 对象: %s", string(it.Detail))
		}
	}

	// 按 target_id 过滤：仅第 3 条
	page, err = svc.Query(ctx, QueryFilter{Action: action, TargetID: marker + "-x"})
	if err != nil {
		t.Fatalf("按 target_id 查询失败: %v", err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].TargetID != marker+"-x" {
		t.Fatalf("按 target_id 过滤结果不符: total=%d len=%d", page.Total, len(page.Items))
	}

	// 按 host_id 过滤：匹配 target_type='host' 与 detail.host_id 两种记录
	page, err = svc.Query(ctx, QueryFilter{Action: action, HostID: &hostID})
	if err != nil {
		t.Fatalf("按 host_id 查询失败: %v", err)
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("按 host_id 过滤 total=%d len=%d, 期望 2/2", page.Total, len(page.Items))
	}

	// 按 actor username 精确过滤：仅前两条
	page, err = svc.Query(ctx, QueryFilter{Action: action, Actor: username})
	if err != nil {
		t.Fatalf("按 actor 查询失败: %v", err)
	}
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("按 actor 过滤 total=%d len=%d, 期望 2/2", page.Total, len(page.Items))
	}

	// 分页：Limit=2 Offset=1 返回 2 条，仍按 id DESC
	paged, err := svc.Query(ctx, QueryFilter{Action: action, Limit: 2, Offset: 1})
	if err != nil {
		t.Fatalf("分页查询失败: %v", err)
	}
	if paged.Total != 3 || len(paged.Items) != 2 {
		t.Fatalf("分页结果 total=%d len=%d, 期望 3/2", paged.Total, len(paged.Items))
	}
	// 与全量 id DESC 结果切片 [1:3] 比较
	all, err := svc.Query(ctx, QueryFilter{Action: action})
	if err != nil {
		t.Fatalf("全量查询失败: %v", err)
	}
	if paged.Items[0].ID != all.Items[1].ID || paged.Items[1].ID != all.Items[2].ID {
		t.Fatalf("分页结果与全量切片不一致: %d,%d", paged.Items[0].ID, paged.Items[1].ID)
	}

	// 半开区间边界：写入单条记录并读取其精确 ts
	boundAction := "test.bound." + marker
	if err := svc.Log(ctx, Entry{Action: boundAction, TargetType: "test", TargetID: marker,
		Detail: map[string]any{"marker": marker}}); err != nil {
		t.Fatalf("写入边界记录失败: %v", err)
	}
	var ts time.Time
	if err := pool.QueryRow(ctx,
		`SELECT ts FROM audit_logs WHERE action = $1 AND target_id = $2`, boundAction, marker).Scan(&ts); err != nil {
		t.Fatalf("读取边界记录 ts 失败: %v", err)
	}
	// To=ts 排除该行
	before, err := svc.Query(ctx, QueryFilter{Action: boundAction, To: &ts})
	if err != nil {
		t.Fatalf("To=ts 查询失败: %v", err)
	}
	if before.Total != 0 || len(before.Items) != 0 {
		t.Fatalf("To=ts 应排除边界行, total=%d", before.Total)
	}
	// From=ts 包含该行
	after, err := svc.Query(ctx, QueryFilter{Action: boundAction, From: &ts})
	if err != nil {
		t.Fatalf("From=ts 查询失败: %v", err)
	}
	if after.Total != 1 || len(after.Items) != 1 {
		t.Fatalf("From=ts 应包含边界行, total=%d", after.Total)
	}
	// From==To 返回空
	empty, err := svc.Query(ctx, QueryFilter{Action: action, From: &ts, To: &ts})
	if err != nil {
		t.Fatalf("From==To 查询失败: %v", err)
	}
	if empty.Total != 0 || len(empty.Items) != 0 || empty.Items == nil {
		t.Fatalf("From==To 应返回非 nil 空切片: total=%d items=%v", empty.Total, empty.Items)
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"items":[]`)) {
		t.Fatalf("空结果 JSON 应为 items:[]: %s", string(raw))
	}
}

// TestAuditStartExportSnapshotExcludesSelf 校验导出快照上界排除导出日志自身与其后新增记录
func TestAuditStartExportSnapshotExcludesSelf(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	marker := "auditq-export-" + uuid.NewString()
	preAction := "test.pre." + marker
	afterAction := "test.after." + marker
	if err := svc.Log(ctx, Entry{Action: preAction, TargetType: "test", TargetID: marker,
		Detail: map[string]any{"marker": marker}}); err != nil {
		t.Fatalf("写入导出前记录失败: %v", err)
	}

	// 用导出前记录的数据库 ts 推导 From，避免主机与数据库时钟偏差
	var preTS time.Time
	if err := pool.QueryRow(ctx,
		`SELECT ts FROM audit_logs WHERE action = $1 AND target_id = $2`, preAction, marker).Scan(&preTS); err != nil {
		t.Fatalf("读取导出前记录 ts 失败: %v", err)
	}
	from := preTS.Add(-time.Second)
	actor := uuid.New()
	upToID, err := svc.StartExport(ctx, &actor, QueryFilter{From: &from}, "jsonl")
	if err != nil {
		t.Fatalf("StartExport 失败: %v", err)
	}
	if upToID <= 0 {
		t.Fatalf("upToID 应为正数: %d", upToID)
	}

	// 导出日志 id 应大于 upToID，且 detail.up_to_id 等于 upToID
	var exportID int64
	var upToText string
	if err := pool.QueryRow(ctx,
		`SELECT id, detail->>'up_to_id' FROM audit_logs
		 WHERE action = 'audit.export' AND actor_id = $1 ORDER BY id DESC LIMIT 1`,
		actor).Scan(&exportID, &upToText); err != nil {
		t.Fatalf("查询 audit.export 日志失败: %v", err)
	}
	if exportID <= upToID {
		t.Fatalf("audit.export 日志 id=%d 应大于 upToID=%d", exportID, upToID)
	}
	if upToText != strconv.FormatInt(upToID, 10) {
		t.Fatalf("audit.export detail.up_to_id=%q, 期望 %d", upToText, upToID)
	}

	// 导出后新增记录
	if err := svc.Log(ctx, Entry{Action: afterAction, TargetType: "test", TargetID: marker}); err != nil {
		t.Fatalf("写入导出后记录失败: %v", err)
	}

	var buf bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{From: &from}, "jsonl", upToID, &buf); err != nil {
		t.Fatalf("WriteExport 失败: %v", err)
	}
	foundPre := false
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var v LogView
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("解析导出行失败: %v line=%s", err, line)
		}
		if v.ID > upToID {
			t.Fatalf("导出包含 id=%d 超过 upToID=%d", v.ID, upToID)
		}
		// 仅断言本次导出的 audit.export 行不出现，允许共享库中其它并发导出日志
		if v.ID == exportID {
			t.Fatalf("导出不应包含本次 audit.export 记录 id=%d", exportID)
		}
		if v.Action == afterAction {
			t.Fatalf("导出不应包含导出后新增记录: %+v", v)
		}
		if v.Action == preAction && v.TargetID == marker {
			foundPre = true
		}
	}
	if !foundPre {
		t.Fatalf("导出未包含导出前的测试记录 %s", preAction)
	}
}

// TestAuditWriteExportFormats 校验 JSONL 与 CSV 导出字段、哈希与表头格式
func TestAuditWriteExportFormats(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	marker := "auditq-fmt-" + uuid.NewString()
	action := "test.format." + marker
	username := "auditq-fmt-" + uuid.NewString()
	actor := insertTestUser(t, pool, username)

	if err := svc.Log(ctx, Entry{ActorID: &actor, Action: action, TargetType: "test", TargetID: marker,
		Detail: map[string]any{"k": "v", "num": 1}}); err != nil {
		t.Fatalf("写入带 actor 记录失败: %v", err)
	}
	if err := svc.Log(ctx, Entry{Action: action, TargetType: "test", TargetID: marker,
		Detail: map[string]any{"num": 2}}); err != nil {
		t.Fatalf("写入无 actor 记录失败: %v", err)
	}

	// JSONL
	upToID, err := svc.StartExport(ctx, nil, QueryFilter{Action: action}, "jsonl")
	if err != nil {
		t.Fatalf("StartExport(jsonl) 失败: %v", err)
	}
	var jsonl bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{Action: action}, "jsonl", upToID, &jsonl); err != nil {
		t.Fatalf("WriteExport(jsonl) 失败: %v", err)
	}
	lines := strings.Split(strings.TrimRight(jsonl.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL 行数=%d, 期望 2: %q", len(lines), jsonl.String())
	}
	var views []LogView
	for _, line := range lines {
		var v LogView
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatalf("解析 JSONL 行失败: %v", err)
		}
		if v.Action != action || v.TargetType != "test" || v.TargetID != marker {
			t.Fatalf("JSONL 字段不符: %+v", v)
		}
		assertHex64(t, "prev_hash", v.PrevHash)
		assertHex64(t, "hash", v.Hash)
		if len(v.Detail) == 0 || v.Detail[0] != '{' {
			t.Fatalf("JSONL detail 应为对象: %s", string(v.Detail))
		}
		views = append(views, v)
	}
	if views[0].ID >= views[1].ID {
		t.Fatalf("JSONL 应按 id ASC 导出: %d,%d", views[0].ID, views[1].ID)
	}
	if views[0].ActorID == nil || *views[0].ActorID != actor || views[0].ActorUsername != username {
		t.Fatalf("第 1 条 actor 信息不符: %+v", views[0])
	}
	if views[1].ActorID != nil || views[1].ActorUsername != "" {
		t.Fatalf("第 2 条应无 actor: %+v", views[1])
	}

	// CSV
	upToID, err = svc.StartExport(ctx, &actor, QueryFilter{Action: action}, "csv")
	if err != nil {
		t.Fatalf("StartExport(csv) 失败: %v", err)
	}
	var csvBuf bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{Action: action}, "csv", upToID, &csvBuf); err != nil {
		t.Fatalf("WriteExport(csv) 失败: %v", err)
	}
	records, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败: %v", err)
	}
	const header = "id,ts,actor_id,actor_username,action,target_type,target_id,detail,prev_hash,hash"
	if len(records) != 3 {
		t.Fatalf("CSV 记录数=%d, 期望 3（含表头）", len(records))
	}
	if strings.Join(records[0], ",") != header {
		t.Fatalf("CSV 表头不符: %q", strings.Join(records[0], ","))
	}
	for i, row := range records[1:] {
		if len(row) != 10 {
			t.Fatalf("CSV 第 %d 行字段数=%d, 期望 10", i+1, len(row))
		}
		if _, err := time.Parse(time.RFC3339Nano, row[1]); err != nil {
			t.Fatalf("CSV ts 非 RFC3339Nano: %q", row[1])
		}
		assertHex64(t, "prev_hash", row[8])
		assertHex64(t, "hash", row[9])
		var detail map[string]any
		if err := json.Unmarshal([]byte(row[7]), &detail); err != nil {
			t.Fatalf("CSV detail 不是合法 JSON: %v", err)
		}
	}
	if records[1][2] != actor.String() || records[1][3] != username {
		t.Fatalf("CSV 第 1 行 actor 字段不符: %v", records[1])
	}
	if records[2][2] != "" || records[2][3] != "" {
		t.Fatalf("CSV 第 2 行 actor 字段应为空: %v", records[2])
	}
}

// TestAuditStartExportAuditFailureWritesNothing 校验 nil pool 时各入口返回统一错误且不输出数据
func TestAuditStartExportAuditFailureWritesNothing(t *testing.T) {
	svc := New(nil)
	ctx := context.Background()

	if _, err := svc.Query(ctx, QueryFilter{}); err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("Query nil pool 错误不符: %v", err)
	}
	upToID, err := svc.StartExport(ctx, nil, QueryFilter{}, "jsonl")
	if err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("StartExport nil pool 错误不符: %v", err)
	}
	if upToID != 0 {
		t.Fatalf("StartExport 失败时 upToID 应为 0: %d", upToID)
	}
	var buf bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{}, "jsonl", 0, &buf); err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("WriteExport nil pool 错误不符: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("失败时不应写入任何数据: %q", buf.String())
	}

	// nil 接收者同样返回统一错误而不 panic
	var nilSvc *Service
	if _, err := nilSvc.Query(ctx, QueryFilter{}); err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("nil 接收者 Query 错误不符: %v", err)
	}
	if _, err := nilSvc.StartExport(ctx, nil, QueryFilter{}, "jsonl"); err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("nil 接收者 StartExport 错误不符: %v", err)
	}
	if err := nilSvc.WriteExport(ctx, QueryFilter{}, "jsonl", 0, &buf); err == nil || !strings.Contains(err.Error(), "审计服务不可用") {
		t.Fatalf("nil 接收者 WriteExport 错误不符: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("nil 接收者失败时不应写入任何数据: %q", buf.String())
	}
}

// TestAuditStartExportReadOnlyPoolFailsAtWrite 校验快照查询成功后审计写入失败返回错误、upToID=0 且不输出数据
func TestAuditStartExportReadOnlyPoolFailsAtWrite(t *testing.T) {
	pool := testPool(t)
	roPool := readOnlyAuditPool(t)
	ctx := context.Background()

	marker := "audit-ro-" + uuid.NewString()
	action := "test.query.ro." + marker
	svc := New(pool)
	if err := svc.Log(ctx, Entry{
		Action:     action,
		TargetType: "test",
		TargetID:   marker,
		Detail:     map[string]any{"marker": marker},
	}); err != nil {
		t.Fatalf("写入标记审计失败: %v", err)
	}

	roSvc := New(roPool)
	// 只读连接池可以完成 StartExport 内部的 SELECT MAX(id) 快照查询
	if _, err := roSvc.Query(ctx, QueryFilter{Action: action}); err != nil {
		t.Fatalf("只读连接池查询失败: %v", err)
	}

	upToID, err := roSvc.StartExport(ctx, nil, QueryFilter{Action: action}, "jsonl")
	if err == nil {
		t.Fatal("只读连接池下 StartExport 应因审计写入失败返回错误")
	}
	if upToID != 0 {
		t.Fatalf("StartExport 失败时 upToID 应为 0: %d", upToID)
	}
	if strings.Contains(err.Error(), "审计服务不可用") || strings.Contains(err.Error(), "查询审计快照上界") {
		t.Fatalf("StartExport 应失败在快照查询之后的审计写入路径: %v", err)
	}
	if msg := strings.ToLower(err.Error()); !strings.Contains(err.Error(), "只读") && !strings.Contains(msg, "read-only") {
		t.Fatalf("StartExport 错误应来自只读事务写入失败: %v", err)
	}

	// 失败后调用方若继续使用返回的 upToID=0 导出，也不应写出任何数据
	var buf bytes.Buffer
	if err := roSvc.WriteExport(ctx, QueryFilter{Action: action}, "jsonl", upToID, &buf); err != nil {
		t.Fatalf("upToID=0 只读导出失败: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("审计写入失败时不应写出数据: %q", buf.String())
	}

	// 审计写入失败不得产生 audit.export 记录
	var exports int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'audit.export' and detail->>'action' = $1`, action,
	).Scan(&exports); err != nil {
		t.Fatal(err)
	}
	if exports != 0 {
		t.Fatalf("审计写入失败仍产生 %d 条 audit.export 记录", exports)
	}
}

// TestAuditWriteExportEmptyTableBoundary 校验 upToID=0 时 JSONL 空输出、CSV 仅表头，未知格式报错
func TestAuditWriteExportEmptyTableBoundary(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	var jsonl bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{}, "jsonl", 0, &jsonl); err != nil {
		t.Fatalf("upToID=0 JSONL 导出失败: %v", err)
	}
	if jsonl.Len() != 0 {
		t.Fatalf("upToID=0 JSONL 应输出空: %q", jsonl.String())
	}

	var csvBuf bytes.Buffer
	if err := svc.WriteExport(ctx, QueryFilter{}, "csv", 0, &csvBuf); err != nil {
		t.Fatalf("upToID=0 CSV 导出失败: %v", err)
	}
	records, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("解析空 CSV 失败: %v", err)
	}
	const header = "id,ts,actor_id,actor_username,action,target_type,target_id,detail,prev_hash,hash"
	if len(records) != 1 || strings.Join(records[0], ",") != header {
		t.Fatalf("upToID=0 CSV 应仅表头: %v", records)
	}

	if err := svc.WriteExport(ctx, QueryFilter{}, "xml", 0, &jsonl); err == nil {
		t.Fatal("未知 format 应返回错误")
	}
	if _, err := svc.StartExport(ctx, nil, QueryFilter{}, "xml"); err == nil {
		t.Fatal("StartExport 未知 format 应返回错误")
	}
}
