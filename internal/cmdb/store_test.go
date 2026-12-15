// 文件名: store_test.go
// 描述: CMDB 资产存储层的 PostgreSQL 集成测试（未配置 TEST_DATABASE_URL 时跳过）
// 作者: 江超欢
// 创建日期: 2026-12-15
package cmdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/db"
)

// cmdbTestEnv 测试环境：连接池、迁移后的库与已插入的主机
type cmdbTestEnv struct {
	ctx    context.Context
	pool   *pgxpool.Pool
	store  *Store
	hostID uuid.UUID
	userID uuid.UUID
}

// newCMDBTestEnv 连接测试库并准备主机与用户，未配置 TEST_DATABASE_URL 时跳过
func newCMDBTestEnv(t *testing.T) *cmdbTestEnv {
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
	var userID, siteID, nodeID, hostID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, 'CMDB 测试', 'local') returning id`,
		"cmdb-test-"+suffix,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "cmdb-site-"+suffix,
	).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, "cmdb-node-"+suffix,
	).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into hosts (node_id, name, address) values ($1, $2, $3) returning id`,
		nodeID, "cmdb-host-"+suffix, "10.0.0.1",
	).Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from asset_history where host_id = $1`, hostID)
		pool.Exec(ctx, `delete from host_assets where host_id = $1`, hostID)
		pool.Exec(ctx, `delete from hosts where id = $1`, hostID)
		pool.Exec(ctx, `delete from nodes where id = $1`, nodeID)
		pool.Exec(ctx, `delete from sites where id = $1`, siteID)
		pool.Exec(ctx, `delete from users where id = $1`, userID)
	})
	return &cmdbTestEnv{ctx: ctx, pool: pool, store: NewStore(pool), hostID: hostID, userID: userID}
}

// intPtr 构造整型指针
func intPtr(v int) *int { return &v }

// decodeChanges 从历史记录中取指定字段的变更 map
func decodeChanges(t *testing.T, changes map[string]any) map[string]map[string]any {
	t.Helper()
	out := make(map[string]map[string]any, len(changes))
	for k, v := range changes {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("changes[%s] 不是对象: %#v", k, v)
		}
		out[k] = m
	}
	return out
}

// TestSaveAssetWritesOnlyDiff 验证只写差异字段、空字符串清除、nil 清除数值以及无变化不写历史
func TestSaveAssetWritesOnlyDiff(t *testing.T) {
	env := newCMDBTestEnv(t)
	actor := env.userID

	// 首次保存：只提交部分字段，空白字段不应出现在变更中
	first := Asset{
		HostID: env.hostID,
		IDC:    "idc-a",
		Owner:  "alice",
		MemMB:  intPtr(4096),
		Custom: map[string]any{},
	}
	if err := env.store.SaveAsset(env.ctx, env.hostID, first, &actor); err != nil {
		t.Fatalf("首次保存失败: %v", err)
	}
	got, err := env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if got.IDC != "idc-a" || got.Owner != "alice" || got.MemMB == nil || *got.MemMB != 4096 {
		t.Fatalf("资产字段不符: %+v", got)
	}
	if got.Rack != "" || got.CPUCores != nil {
		t.Fatalf("未提交字段被写入: %+v", got)
	}

	hist, err := env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("期望 1 条历史，实际 %d", len(hist))
	}
	if hist[0].ActorID == nil || *hist[0].ActorID != actor {
		t.Fatalf("actor_id 不符: %v", hist[0].ActorID)
	}
	firstChanges := decodeChanges(t, hist[0].Changes)
	for _, k := range []string{"idc", "owner", "mem_mb"} {
		if _, ok := firstChanges[k]; !ok {
			t.Fatalf("首次变更缺少字段 %s: %#v", k, hist[0].Changes)
		}
	}
	for _, k := range []string{"rack", "env", "purpose", "asset_no", "cpu_cores", "disk_gb"} {
		if _, ok := firstChanges[k]; ok {
			t.Fatalf("未变化字段 %s 不应记录: %#v", k, hist[0].Changes)
		}
	}
	if firstChanges["idc"]["old"] != "" || firstChanges["idc"]["new"] != "idc-a" {
		t.Fatalf("idc 变更格式不符: %#v", firstChanges["idc"])
	}
	if firstChanges["mem_mb"]["old"] != nil || firstChanges["mem_mb"]["new"] != float64(4096) {
		t.Fatalf("mem_mb 变更格式不符: %#v", firstChanges["mem_mb"])
	}

	// 第二次保存：只改 owner，其余保持不变
	second := first
	second.Owner = "bob"
	if err := env.store.SaveAsset(env.ctx, env.hostID, second, &actor); err != nil {
		t.Fatalf("第二次保存失败: %v", err)
	}
	hist, err = env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("期望 2 条历史，实际 %d", len(hist))
	}
	secondChanges := decodeChanges(t, hist[0].Changes)
	if len(secondChanges) != 1 {
		t.Fatalf("第二次只应记录 owner 变更: %#v", hist[0].Changes)
	}
	if secondChanges["owner"]["old"] != "alice" || secondChanges["owner"]["new"] != "bob" {
		t.Fatalf("owner 变更格式不符: %#v", secondChanges["owner"])
	}

	// 第三次保存：完全一致，不新增历史
	if err := env.store.SaveAsset(env.ctx, env.hostID, second, nil); err != nil {
		t.Fatalf("无变更保存失败: %v", err)
	}
	hist, err = env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("无变更不应新增历史，实际 %d 条", len(hist))
	}

	// 第四次保存：空字符串清除文本字段，nil 清除数值字段
	cleared := Asset{HostID: env.hostID, IDC: "", Owner: "bob"}
	if err := env.store.SaveAsset(env.ctx, env.hostID, cleared, &actor); err != nil {
		t.Fatalf("清除保存失败: %v", err)
	}
	got, err = env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if got.IDC != "" || got.MemMB != nil {
		t.Fatalf("清除未生效: %+v", got)
	}
	hist, err = env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	clearChanges := decodeChanges(t, hist[0].Changes)
	if len(clearChanges) != 2 {
		t.Fatalf("应记录 idc 与 mem_mb 清除: %#v", hist[0].Changes)
	}
	if clearChanges["idc"]["new"] != "" || clearChanges["mem_mb"]["new"] != nil {
		t.Fatalf("清除变更格式不符: %#v", hist[0].Changes)
	}
}

// TestSaveAssetMergesCustomFields 验证自定义字段合并保留未提交键并记录 custom.<key> 变更
func TestSaveAssetMergesCustomFields(t *testing.T) {
	env := newCMDBTestEnv(t)
	actor := env.userID

	first := Asset{
		HostID: env.hostID,
		Custom: map[string]any{"x": "1", "y": 2},
	}
	if err := env.store.SaveAsset(env.ctx, env.hostID, first, &actor); err != nil {
		t.Fatalf("首次保存失败: %v", err)
	}
	got, err := env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if got.Custom["x"] != "1" || got.Custom["y"] != float64(2) {
		t.Fatalf("自定义字段不符: %#v", got.Custom)
	}

	// 只提交 x，y 应保留；历史只记录 custom.x
	second := Asset{
		HostID: env.hostID,
		Custom: map[string]any{"x": "3"},
	}
	if err := env.store.SaveAsset(env.ctx, env.hostID, second, &actor); err != nil {
		t.Fatalf("第二次保存失败: %v", err)
	}
	got, err = env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if got.Custom["x"] != "3" || got.Custom["y"] != float64(2) {
		t.Fatalf("自定义字段未合并: %#v", got.Custom)
	}
	hist, err := env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("期望 2 条历史，实际 %d", len(hist))
	}
	changes := decodeChanges(t, hist[0].Changes)
	if len(changes) != 1 {
		t.Fatalf("第二次只应记录 custom.x: %#v", hist[0].Changes)
	}
	cx, ok := changes["custom.x"]
	if !ok {
		t.Fatalf("缺少 custom.x 变更: %#v", hist[0].Changes)
	}
	if cx["old"] != "1" || cx["new"] != "3" {
		t.Fatalf("custom.x 变更格式不符: %#v", cx)
	}
}

// TestApplyAssetPatchMergesConcurrentFieldsAndAuditAbort 验证补丁式更新在锁内只覆盖提交字段，
// 并发编辑不同字段互不覆盖、历史与审计字段名一致，且审计失败回滚整笔更新
func TestApplyAssetPatchMergesConcurrentFieldsAndAuditAbort(t *testing.T) {
	env := newCMDBTestEnv(t)
	actor := env.userID

	// 两份补丁基于同一旧状态构造，分别修改不同固定字段与不同自定义字段
	var lastAuditFields []string
	audit := func(_ context.Context, _ pgx.Tx, changed []string) error {
		lastAuditFields = append([]string(nil), changed...)
		return nil
	}
	if err := env.store.ApplyAssetPatch(env.ctx, env.hostID, AssetPatch{
		Text:   map[string]string{"owner": "alice"},
		Custom: map[string]any{"x": "1"},
	}, &actor, audit); err != nil {
		t.Fatalf("补丁 1 失败: %v", err)
	}
	if len(lastAuditFields) != 2 || lastAuditFields[0] != "custom.x" || lastAuditFields[1] != "owner" {
		t.Fatalf("补丁 1 审计字段 = %v，期望 [custom.x owner]", lastAuditFields)
	}
	if err := env.store.ApplyAssetPatch(env.ctx, env.hostID, AssetPatch{
		Text:   map[string]string{"idc": "idc-a"},
		Custom: map[string]any{"y": "2"},
	}, &actor, audit); err != nil {
		t.Fatalf("补丁 2 失败: %v", err)
	}
	if len(lastAuditFields) != 2 || lastAuditFields[0] != "custom.y" || lastAuditFields[1] != "idc" {
		t.Fatalf("补丁 2 审计字段 = %v，期望 [custom.y idc]", lastAuditFields)
	}
	got, err := env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Owner != "alice" || got.IDC != "idc-a" || got.Custom["x"] != "1" || got.Custom["y"] != "2" {
		t.Fatalf("并发字段未同时保留: %+v", got)
	}
	hist, err := env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 {
		t.Fatalf("历史条数 = %d，期望 2", len(hist))
	}
	latest := decodeChanges(t, hist[0].Changes)
	if _, ok := latest["idc"]; !ok || len(latest) != 2 {
		t.Fatalf("最新历史应只含本次提交字段: %#v", hist[0].Changes)
	}
	if _, ok := latest["custom.y"]; !ok {
		t.Fatalf("最新历史缺少 custom.y: %#v", hist[0].Changes)
	}

	// 审计失败：整笔回滚，资产与历史均不变
	auditErr := errors.New("audit down")
	if err := env.store.ApplyAssetPatch(env.ctx, env.hostID, AssetPatch{
		Text: map[string]string{"owner": "bob"},
	}, &actor, func(context.Context, pgx.Tx, []string) error { return auditErr }); !errors.Is(err, auditErr) {
		t.Fatalf("审计失败 err = %v，期望 %v", err, auditErr)
	}
	got, err = env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Owner != "alice" {
		t.Fatalf("审计失败后资产不应变更: owner=%q", got.Owner)
	}
	hist, err = env.store.History(env.ctx, env.hostID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != 2 {
		t.Fatalf("审计失败后不应新增历史，实际 %d", len(hist))
	}
}

// TestHistoryOrderAndLimit 验证历史按最新优先并应用 limit
func TestHistoryOrderAndLimit(t *testing.T) {
	env := newCMDBTestEnv(t)

	for _, owner := range []string{"u1", "u2", "u3"} {
		a := Asset{HostID: env.hostID, Owner: owner}
		if err := env.store.SaveAsset(env.ctx, env.hostID, a, nil); err != nil {
			t.Fatalf("保存 %s 失败: %v", owner, err)
		}
	}
	hist, err := env.store.History(env.ctx, env.hostID, 2)
	if err != nil {
		t.Fatalf("读取历史失败: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("limit 未生效，期望 2 条，实际 %d", len(hist))
	}
	if hist[0].ActorID != nil {
		t.Fatalf("nil actor 应保持为空: %v", hist[0].ActorID)
	}
	first := decodeChanges(t, hist[0].Changes)["owner"]
	second := decodeChanges(t, hist[1].Changes)["owner"]
	if first["new"] != "u3" || second["new"] != "u2" {
		t.Fatalf("历史排序不符: %#v", hist)
	}
	if hist[0].ChangedAt.Before(hist[1].ChangedAt) {
		t.Fatalf("最新记录时间应不早于旧记录: %v < %v", hist[0].ChangedAt, hist[1].ChangedAt)
	}
}

// TestFieldsCRUD 验证自定义字段定义的校验、排序、重复与删除后数据保留
func TestFieldsCRUD(t *testing.T) {
	env := newCMDBTestEnv(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	keyA := "z_key_" + suffix
	keyB := "a_key_" + suffix
	createdKeys := []string{keyA, keyB}
	t.Cleanup(func() {
		ctx := context.Background()
		for _, k := range createdKeys {
			env.pool.Exec(ctx, `delete from asset_fields where key = $1`, k)
		}
	})

	// 校验失败场景
	if err := env.store.CreateField(env.ctx, Field{Key: "", Label: "空", Kind: "text"}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("空 key 应返回 ErrInvalidKey，实际 %v", err)
	}
	if err := env.store.CreateField(env.ctx, Field{Key: keyA, Label: "坏", Kind: "bad"}); !errors.Is(err, ErrInvalidKind) {
		t.Fatalf("非法 kind 应返回 ErrInvalidKind，实际 %v", err)
	}

	if err := env.store.CreateField(env.ctx, Field{Key: keyA, Label: "Z", Kind: "text"}); err != nil {
		t.Fatalf("创建字段 A 失败: %v", err)
	}
	if err := env.store.CreateField(env.ctx, Field{Key: keyB, Label: "A", Kind: "number"}); err != nil {
		t.Fatalf("创建字段 B 失败: %v", err)
	}
	if err := env.store.CreateField(env.ctx, Field{Key: keyA, Label: "重复", Kind: "text"}); !errors.Is(err, ErrDuplicateField) {
		t.Fatalf("重复 key 应返回 ErrDuplicateField，实际 %v", err)
	}

	fields, err := env.store.Fields(env.ctx)
	if err != nil {
		t.Fatalf("读取字段失败: %v", err)
	}
	idxA, idxB := -1, -1
	for i, f := range fields {
		if f.Key == keyA {
			idxA = i
			if f.ID == uuid.Nil || f.Label != "Z" || f.Kind != "text" {
				t.Fatalf("字段 A 内容不符: %+v", f)
			}
		}
		if f.Key == keyB {
			idxB = i
			if f.ID == uuid.Nil || f.Label != "A" || f.Kind != "number" {
				t.Fatalf("字段 B 内容不符: %+v", f)
			}
		}
	}
	// keyB 前缀 a_ 应排在 keyA 前缀 z_ 之前
	if idxA < 0 || idxB < 0 || idxB > idxA {
		t.Fatalf("字段缺失或未按 key 升序: %+v", fields)
	}

	// 写入自定义数据后删除字段定义：数据保留在 host_assets
	a := Asset{HostID: env.hostID, Custom: map[string]any{keyA: "v"}}
	if err := env.store.SaveAsset(env.ctx, env.hostID, a, nil); err != nil {
		t.Fatalf("保存资产失败: %v", err)
	}
	if err := env.store.DeleteField(env.ctx, keyA); err != nil {
		t.Fatalf("删除字段失败: %v", err)
	}
	if err := env.store.DeleteField(env.ctx, keyA); !errors.Is(err, ErrFieldNotFound) {
		t.Fatalf("删除不存在字段应返回 ErrFieldNotFound，实际 %v", err)
	}
	got, err := env.store.Asset(env.ctx, env.hostID)
	if err != nil {
		t.Fatalf("读取资产失败: %v", err)
	}
	if got.Custom[keyA] != "v" {
		t.Fatalf("删除字段定义后数据应保留: %#v", got.Custom)
	}
	// 确认数据确实仍在 host_assets.data
	var raw []byte
	if err := env.pool.QueryRow(env.ctx,
		`select data from host_assets where host_id = $1`, env.hostID,
	).Scan(&raw); err != nil {
		t.Fatalf("查询 host_assets 失败: %v", err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatalf("解析 data 失败: %v", err)
	}
	if data[keyA] != "v" {
		t.Fatalf("host_assets.data 未保留: %v", data)
	}
}

// TestAssetNotFound 验证不存在主机返回 ErrHostNotFound
func TestAssetNotFound(t *testing.T) {
	env := newCMDBTestEnv(t)
	if _, err := env.store.Asset(env.ctx, uuid.New()); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("不存在主机应返回 ErrHostNotFound，实际 %v", err)
	}
}
