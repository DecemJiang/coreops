// 文件名: store_test.go
// 描述: 监控源存储层的 PostgreSQL 集成测试（未配置 TEST_DATABASE_URL 时跳过）
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/db"
)

// monitorTestEnv 测试环境：连接池、迁移后的库、存储、审计与基础站点/节点/用户
type monitorTestEnv struct {
	ctx     context.Context
	pool    *pgxpool.Pool
	store   *Store
	auditor *audit.Service
	suffix  string
	siteID  uuid.UUID
	nodeID  uuid.UUID
	userID  uuid.UUID
	hostIDs []uuid.UUID
}

// newMonitorTestEnv 连接测试库并准备站点、节点与用户，未配置 TEST_DATABASE_URL 时跳过
func newMonitorTestEnv(t *testing.T) *monitorTestEnv {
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

	env := &monitorTestEnv{
		ctx:     ctx,
		pool:    pool,
		suffix:  uuid.NewString(),
		auditor: audit.New(pool),
	}
	env.store = NewStore(pool)
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, '监控测试', 'local') returning id`,
		"monitor-test-"+env.suffix,
	).Scan(&env.userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "monitor-site-"+env.suffix,
	).Scan(&env.siteID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, env.siteID, "monitor-node-"+env.suffix,
	).Scan(&env.nodeID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		pool.Exec(c, `delete from monitor_sources where name like '%' || $1 || '%'`, env.suffix)
		for _, id := range env.hostIDs {
			pool.Exec(c, `delete from hosts where id = $1`, id)
		}
		pool.Exec(c, `delete from nodes where id = $1`, env.nodeID)
		pool.Exec(c, `delete from sites where id = $1`, env.siteID)
		pool.Exec(c, `delete from users where id = $1`, env.userID)
	})
	return env
}

// name 生成带唯一后缀的名称，便于清理
func (e *monitorTestEnv) name(label string) string {
	return label + "-" + e.suffix
}

// createHost 创建测试主机并在清理时删除；archived 为 true 时同时归档
func (e *monitorTestEnv) createHost(t *testing.T, name, address string, archived bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := e.pool.QueryRow(e.ctx,
		`insert into hosts (node_id, name, address, port) values ($1, $2, $3, 22) returning id`,
		e.nodeID, name, address,
	).Scan(&id); err != nil {
		t.Fatal(err)
	}
	e.hostIDs = append(e.hostIDs, id)
	if archived {
		if _, err := e.pool.Exec(e.ctx, `update hosts set archived_at = now() where id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// insertHostRow 直接插入一条 monitor_hosts 记录
func (e *monitorTestEnv) insertHostRow(t *testing.T, sourceID uuid.UUID, zhostID, name, techName, ip string) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx, `
		insert into monitor_hosts (source_id, zabbix_hostid, name, technical_name, ip)
		values ($1, $2, $3, $4, $5)`,
		sourceID, zhostID, name, techName, ip,
	); err != nil {
		t.Fatal(err)
	}
}

// TestSourceCRUDAndTokenCiphertext 验证源 CRUD、密文落库、统计、立即同步标记与删除级联
func TestSourceCRUDAndTokenCiphertext(t *testing.T) {
	env := newMonitorTestEnv(t)
	cipher := []byte("0123456789abcdef-cipher")
	plain := "secret-token-plain"

	created, err := env.store.CreateSource(env.ctx, Source{
		Name:                env.name("zabbix-a"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		WebURL:              "http://zabbix",
		TokenCiphertext:     cipher,
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{"cpu": "custom.cpu"},
	}, nil)
	if err != nil {
		t.Fatalf("创建源失败: %v", err)
	}
	if created.ID == uuid.Nil || created.Name == "" || created.NextSyncAt.IsZero() {
		t.Fatalf("创建返回字段不完整: %+v", created)
	}

	// 查库断言密文非空、不等于明文且长度 > 12
	var stored []byte
	if err := env.pool.QueryRow(env.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID,
	).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) == 0 || len(stored) <= 12 || string(stored) == plain {
		t.Fatalf("密文落库异常: len=%d", len(stored))
	}
	if string(stored) != string(cipher) {
		t.Fatalf("库中密文与写入不一致")
	}

	got, err := env.store.GetSource(env.ctx, created.ID)
	if err != nil {
		t.Fatalf("读取源失败: %v", err)
	}
	if got.MetricKeys["cpu"] != "custom.cpu" || got.TokenCiphertext == nil {
		t.Fatalf("读取源字段不符: %+v", got)
	}
	if got.Status() != "pending" {
		t.Fatalf("新建源状态应为 pending，实际 %s", got.Status())
	}

	// 插入两条映射记录，一条已映射一条未映射
	hostID := env.createHost(t, env.name("host-1"), "10.9.0.1", false)
	env.insertHostRow(t, created.ID, "1001", "z-1", "z-1", "10.9.0.1")
	env.insertHostRow(t, created.ID, "1002", "z-2", "z-2", "10.9.0.2")
	if _, err := env.pool.Exec(env.ctx,
		`update monitor_hosts set host_id = $1 where source_id = $2 and zabbix_hostid = '1001'`,
		hostID, created.ID,
	); err != nil {
		t.Fatal(err)
	}

	list, err := env.store.ListSources(env.ctx)
	if err != nil {
		t.Fatalf("列出源失败: %v", err)
	}
	var found *Source
	for i := range list {
		if list[i].ID == created.ID {
			found = &list[i]
		}
	}
	if found == nil {
		t.Fatalf("列表中缺少新建源")
	}
	if found.HostCount != 2 || found.MappedCount != 1 {
		t.Fatalf("统计不符: host=%d mapped=%d", found.HostCount, found.MappedCount)
	}

	// RequestSync 将 next_sync_at 推进到当前附近
	oldSync := time.Now().Add(-time.Hour).UTC()
	if _, err := env.pool.Exec(env.ctx,
		`update monitor_sources set next_sync_at = $2 where id = $1`, created.ID, oldSync,
	); err != nil {
		t.Fatal(err)
	}
	if err := env.store.RequestSync(env.ctx, created.ID); err != nil {
		t.Fatalf("立即同步失败: %v", err)
	}
	var nextSync time.Time
	if err := env.pool.QueryRow(env.ctx,
		`select next_sync_at from monitor_sources where id = $1`, created.ID,
	).Scan(&nextSync); err != nil {
		t.Fatal(err)
	}
	if !nextSync.After(oldSync) {
		t.Fatalf("next_sync_at 未推进: old=%v next=%v", oldSync, nextSync)
	}

	// 删除源并级联删除 monitor_hosts
	if err := env.store.DeleteSource(env.ctx, created.ID, nil); err != nil {
		t.Fatalf("删除源失败: %v", err)
	}
	if _, err := env.store.GetSource(env.ctx, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除后读取应返回 ErrNotFound，实际 %v", err)
	}
	var hostRows int
	if err := env.pool.QueryRow(env.ctx,
		`select count(*) from monitor_hosts where source_id = $1`, created.ID,
	).Scan(&hostRows); err != nil {
		t.Fatal(err)
	}
	if hostRows != 0 {
		t.Fatalf("删除源后主机快照未级联删除: %d", hostRows)
	}
}

// TestSourceCRUDUnknownAndDuplicate 验证重名冲突与不存在资源的错误映射
func TestSourceCRUDUnknownAndDuplicate(t *testing.T) {
	env := newMonitorTestEnv(t)
	src := Source{
		Name:                env.name("dup"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}
	created, err := env.store.CreateSource(env.ctx, src, nil)
	if err != nil {
		t.Fatalf("创建源失败: %v", err)
	}
	if _, err := env.store.CreateSource(env.ctx, src, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("重名创建应返回 ErrConflict，实际 %v", err)
	}

	unknown := uuid.New()
	if _, err := env.store.GetSource(env.ctx, unknown); !errors.Is(err, ErrNotFound) {
		t.Fatalf("读取不存在源应返回 ErrNotFound，实际 %v", err)
	}
	if _, err := env.store.UpdateSource(env.ctx, Source{
		ID:                  unknown,
		Name:                env.name("nope"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("更新不存在源应返回 ErrNotFound，实际 %v", err)
	}
	if err := env.store.DeleteSource(env.ctx, unknown, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除不存在源应返回 ErrNotFound，实际 %v", err)
	}
	if err := env.store.RequestSync(env.ctx, unknown); !errors.Is(err, ErrNotFound) {
		t.Fatalf("同步不存在源应返回 ErrNotFound，实际 %v", err)
	}

	// 更新为已被占用的名称应返回 ErrConflict
	other, err := env.store.CreateSource(env.ctx, Source{
		Name:                env.name("other"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other.Name = created.Name
	if _, err := env.store.UpdateSource(env.ctx, other, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("更新为重名应返回 ErrConflict，实际 %v", err)
	}
}

// TestSetMappingManualBindUnbindAuto 验证手工绑定、归档/不存在校验、解绑保持 manual 与恢复自动
func TestSetMappingManualBindUnbindAuto(t *testing.T) {
	env := newMonitorTestEnv(t)
	src, err := env.store.CreateSource(env.ctx, Source{
		Name:                env.name("mapping"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h1 := env.createHost(t, env.name("host-a"), "10.8.0.1", false)
	h2 := env.createHost(t, env.name("host-b"), "10.8.0.2", true)
	env.insertHostRow(t, src.ID, "1001", "zabbix-a", env.name("host-a"), "10.8.0.1")
	env.insertHostRow(t, src.ID, "1002", "zabbix-b", "other", "10.8.0.9")

	// 准备一个过去时间确认映射操作会推进 next_sync_at
	oldSync := time.Now().Add(-time.Hour).UTC()
	resetNextSync := func() {
		if _, err := env.pool.Exec(env.ctx,
			`update monitor_sources set next_sync_at = $2 where id = $1`, src.ID, oldSync,
		); err != nil {
			t.Fatal(err)
		}
	}
	assertNextSyncAdvanced := func() {
		var next time.Time
		if err := env.pool.QueryRow(env.ctx,
			`select next_sync_at from monitor_sources where id = $1`, src.ID,
		).Scan(&next); err != nil {
			t.Fatal(err)
		}
		if !next.After(oldSync) {
			t.Fatalf("next_sync_at 未推进: %v", next)
		}
	}

	// 手工绑定
	resetNextSync()
	bound, err := env.store.SetMapping(env.ctx, src.ID, "1001", MappingRequest{Mode: "manual", HostID: &h1}, nil)
	if err != nil {
		t.Fatalf("手工绑定失败: %v", err)
	}
	if bound.Mapping != "manual" || bound.HostID == nil || *bound.HostID != h1 || bound.HostName != env.name("host-a") || bound.HostAddress != "10.8.0.1" {
		t.Fatalf("绑定结果不符: %+v", bound)
	}
	assertNextSyncAdvanced()

	// 绑定已归档主机
	if _, err := env.store.SetMapping(env.ctx, src.ID, "1001", MappingRequest{Mode: "manual", HostID: &h2}, nil); !errors.Is(err, ErrHostArchived) {
		t.Fatalf("绑定归档主机应返回 ErrHostArchived，实际 %v", err)
	}
	// 绑定不存在主机
	missing := uuid.New()
	if _, err := env.store.SetMapping(env.ctx, src.ID, "1001", MappingRequest{Mode: "manual", HostID: &missing}, nil); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("绑定不存在主机应返回 ErrHostNotFound，实际 %v", err)
	}

	// 解绑：保持 manual 且 host_id 为空
	unbound, err := env.store.SetMapping(env.ctx, src.ID, "1001", MappingRequest{Mode: "manual"}, nil)
	if err != nil {
		t.Fatalf("解绑失败: %v", err)
	}
	if unbound.Mapping != "manual" || unbound.HostID != nil || unbound.HostName != "" {
		t.Fatalf("解绑结果不符: %+v", unbound)
	}

	// 恢复自动：按 IP 重新匹配到 h1
	resetNextSync()
	reauto, err := env.store.SetMapping(env.ctx, src.ID, "1001", MappingRequest{Mode: "auto"}, nil)
	if err != nil {
		t.Fatalf("恢复自动失败: %v", err)
	}
	if reauto.Mapping != "auto" || reauto.HostID == nil || *reauto.HostID != h1 {
		t.Fatalf("恢复自动结果不符: %+v", reauto)
	}
	assertNextSyncAdvanced()
}

// TestSourceAuditFailClosed 验证审计回调失败时创建/更新/删除/映射全部回滚
func TestSourceAuditFailClosed(t *testing.T) {
	env := newMonitorTestEnv(t)
	auditErr := errors.New("audit down")
	failAudit := func(context.Context, pgx.Tx, Source) error { return auditErr }
	failMappingAudit := func(context.Context, pgx.Tx, SourceHost, SourceHost) error { return auditErr }

	src := Source{
		Name:                env.name("audit"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}
	if _, err := env.store.CreateSource(env.ctx, src, failAudit); !errors.Is(err, auditErr) {
		t.Fatalf("创建审计失败应返回审计错误，实际 %v", err)
	}
	var count int
	if err := env.pool.QueryRow(env.ctx,
		`select count(*) from monitor_sources where name = $1`, src.Name,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("审计失败后不应落库: %d", count)
	}

	created, err := env.store.CreateSource(env.ctx, src, nil)
	if err != nil {
		t.Fatal(err)
	}

	updated := created
	updated.Name = env.name("audit-renamed")
	if _, err := env.store.UpdateSource(env.ctx, updated, failAudit); !errors.Is(err, auditErr) {
		t.Fatalf("更新审计失败应返回审计错误，实际 %v", err)
	}
	got, err := env.store.GetSource(env.ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != created.Name {
		t.Fatalf("审计失败后名称不应变更: %q", got.Name)
	}

	if err := env.store.DeleteSource(env.ctx, created.ID, failAudit); !errors.Is(err, auditErr) {
		t.Fatalf("删除审计失败应返回审计错误，实际 %v", err)
	}
	if _, err := env.store.GetSource(env.ctx, created.ID); err != nil {
		t.Fatalf("审计失败后源不应被删除: %v", err)
	}

	// 映射审计失败：绑定不回滚生效，next_sync_at 不变
	hostID := env.createHost(t, env.name("audit-host"), "10.7.0.1", false)
	env.insertHostRow(t, created.ID, "2001", "z-audit", "z-audit", "10.7.0.1")
	oldSync := time.Now().Add(-time.Hour).UTC()
	if _, err := env.pool.Exec(env.ctx,
		`update monitor_sources set next_sync_at = $2 where id = $1`, created.ID, oldSync,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.SetMapping(env.ctx, created.ID, "2001",
		MappingRequest{Mode: "manual", HostID: &hostID}, failMappingAudit); !errors.Is(err, auditErr) {
		t.Fatalf("映射审计失败应返回审计错误，实际 %v", err)
	}
	row, err := env.store.GetSourceHost(env.ctx, created.ID, "2001")
	if err != nil {
		t.Fatal(err)
	}
	if row.Mapping != "auto" || row.HostID != nil {
		t.Fatalf("映射审计失败后映射不应变更: %+v", row)
	}
	var next time.Time
	if err := env.pool.QueryRow(env.ctx,
		`select next_sync_at from monitor_sources where id = $1`, created.ID,
	).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if next.After(oldSync) {
		t.Fatalf("映射审计失败后 next_sync_at 不应推进: %v", next)
	}
}

// TestListSourceHostsFilterPaging 验证主机列表过滤、模糊查询、排序与分页
func TestListSourceHostsFilterPaging(t *testing.T) {
	env := newMonitorTestEnv(t)
	src, err := env.store.CreateSource(env.ctx, Source{
		Name:                env.name("list-hosts"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		TokenCiphertext:     []byte("ciphertext-123456"),
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostID := env.createHost(t, env.name("core-host"), "10.6.0.1", false)
	env.insertHostRow(t, src.ID, "3001", "alpha", "alpha-tech", "10.6.0.1")
	env.insertHostRow(t, src.ID, "3002", "beta", "beta-tech", "10.6.0.2")
	env.insertHostRow(t, src.ID, "3003", "gamma", "gamma-tech", "10.6.0.3")
	if _, err := env.pool.Exec(env.ctx,
		`update monitor_hosts set host_id = $1 where source_id = $2 and zabbix_hostid = '3001'`,
		hostID, src.ID,
	); err != nil {
		t.Fatal(err)
	}

	page, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{})
	if err != nil {
		t.Fatalf("列出主机失败: %v", err)
	}
	if page.Total != 3 || len(page.Items) != 3 {
		t.Fatalf("默认列表数量不符: total=%d items=%d", page.Total, len(page.Items))
	}
	// 按 name 排序
	if !strings.EqualFold(page.Items[0].Name, "alpha") || !strings.EqualFold(page.Items[2].Name, "gamma") {
		t.Fatalf("排序不符: %+v", page.Items)
	}

	mapped, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{Mapping: "mapped"})
	if err != nil || mapped.Total != 1 || mapped.Items[0].ZabbixHostID != "3001" {
		t.Fatalf("mapped 过滤不符: total=%d err=%v", mapped.Total, err)
	}
	unmapped, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{Mapping: "unmapped"})
	if err != nil || unmapped.Total != 2 {
		t.Fatalf("unmapped 过滤不符: total=%d err=%v", unmapped.Total, err)
	}
	// q 对 technical_name/ip 模糊匹配
	byTech, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{Query: "BETA-TECH"})
	if err != nil || byTech.Total != 1 || byTech.Items[0].ZabbixHostID != "3002" {
		t.Fatalf("q 过滤不符: total=%d err=%v", byTech.Total, err)
	}
	// limit/offset
	paged, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{Limit: 1, Offset: 1})
	if err != nil || paged.Total != 3 || len(paged.Items) != 1 || paged.Items[0].ZabbixHostID != "3002" {
		t.Fatalf("分页不符: %+v err=%v", paged, err)
	}
	// limit 超过上限不报错
	if _, err := env.store.ListSourceHosts(env.ctx, src.ID, SourceHostFilter{Limit: 10000}); err != nil {
		t.Fatalf("超大 limit 应被截断而非报错: %v", err)
	}

	// 源不存在返回 ErrNotFound
	if _, err := env.store.ListSourceHosts(env.ctx, uuid.New(), SourceHostFilter{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在源应返回 ErrNotFound，实际 %v", err)
	}
	// GetSourceHost 不存在返回 ErrNotFound
	if _, err := env.store.GetSourceHost(env.ctx, src.ID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在主机映射应返回 ErrNotFound，实际 %v", err)
	}
}

// TestApplySnapshotStoreSemantics 验证快照应用事务的错误语义、保留期默认值、失败回滚与失败标记截断
func TestApplySnapshotStoreSemantics(t *testing.T) {
	env := newMonitorTestEnv(t)
	now := time.Now().UTC()
	unknown := uuid.New()
	if err := env.store.ApplySnapshot(env.ctx, unknown, RemoteSnapshot{}, now, now.Add(time.Minute), 7); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在源 ApplySnapshot 应返回 ErrNotFound，实际 %v", err)
	}
	if err := env.store.MarkSyncFailure(env.ctx, unknown, "x", now, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在源 MarkSyncFailure 应返回 ErrNotFound，实际 %v", err)
	}

	src := env.createSourceWithToken(t, "snap-store", "tok-snap", 60, nil)
	h := env.createHost(t, env.name("snap-host"), "10.30.0.1", false)

	snap := RemoteSnapshot{
		Hosts: []ZabbixHost{
			{ZabbixHostID: "z1", Name: "z1", TechnicalName: "z1", IP: "10.30.0.1", Monitored: true},
		},
		Problems: []RemoteProblem{
			{EventID: "R8", TriggerID: "T8", Name: "old resolved", Severity: 1, Clock: now.Add(-9 * 24 * time.Hour), Resolved: true, ResolvedAt: timePtr(now.Add(-8 * 24 * time.Hour))},
			{EventID: "R6", TriggerID: "T6", Name: "recent resolved", Severity: 1, Clock: now.Add(-7 * 24 * time.Hour), Resolved: true, ResolvedAt: timePtr(now.Add(-6 * 24 * time.Hour))},
		},
		TriggerHosts: map[string][]string{},
		Metrics: map[string]map[string]RemoteMetric{
			"z1": {MetricCPU: {Value: "0.5"}},
		},
	}
	next := now.Add(time.Minute)
	// retentionDays=0 应按 7 天处理
	if err := env.store.ApplySnapshot(env.ctx, src.ID, snap, now, next, 0); err != nil {
		t.Fatalf("应用快照失败: %v", err)
	}
	if n := countRows(t, env, `select count(*) from monitor_problems where source_id = $1 and eventid = 'R8'`, src.ID); n != 0 {
		t.Fatalf("超过默认 7 天保留期的告警应清理: %d", n)
	}
	if n := countRows(t, env, `select count(*) from monitor_problems where source_id = $1 and eventid = 'R6'`, src.ID); n != 1 {
		t.Fatalf("保留期内已恢复告警应保留: %d", n)
	}
	got, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError != "" || got.LastAttemptAt == nil || got.LastSuccessAt == nil {
		t.Fatalf("成功应用后源状态字段不符: %+v", got)
	}
	assertTimeNear(t, "last_success_at", *got.LastSuccessAt, now, 2*time.Second)
	assertTimeNear(t, "next_sync_at", got.NextSyncAt, next, 2*time.Second)
	row, err := env.store.GetSourceHost(env.ctx, src.ID, "z1")
	if err != nil || row.Mapping != "auto" || row.HostID == nil || *row.HostID != h {
		t.Fatalf("快照主机映射不符: %+v err=%v", row, err)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "z1", MetricCPU); !ok || v != "0.5" {
		t.Fatalf("快照指标不符: v=%q ok=%v", v, ok)
	}

	// 非法指标导致事务失败：旧快照与源成功时间保持不变
	badSnap := RemoteSnapshot{
		Hosts: []ZabbixHost{
			{ZabbixHostID: "z2", Name: "z2", TechnicalName: "z2", IP: "10.30.0.99", Monitored: true},
		},
		TriggerHosts: map[string][]string{},
		Metrics: map[string]map[string]RemoteMetric{
			"z2": {"bad_metric": {Value: "1"}},
		},
	}
	later := now.Add(5 * time.Minute)
	if err := env.store.ApplySnapshot(env.ctx, src.ID, badSnap, later, later.Add(time.Minute), 7); err == nil {
		t.Fatalf("非法指标应导致 ApplySnapshot 失败")
	}
	if n := countRows(t, env, `select count(*) from monitor_hosts where source_id = $1 and zabbix_hostid = 'z1'`, src.ID); n != 1 {
		t.Fatalf("事务失败后旧主机应保留: %d", n)
	}
	if n := countRows(t, env, `select count(*) from monitor_hosts where source_id = $1 and zabbix_hostid = 'z2'`, src.ID); n != 0 {
		t.Fatalf("事务失败后新主机不应写入: %d", n)
	}
	if v, ok := queryMetricValue(t, env, src.ID, "z1", MetricCPU); !ok || v != "0.5" {
		t.Fatalf("事务失败后旧指标应保留: v=%q ok=%v", v, ok)
	}
	gotAfterFail, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotAfterFail.LastSuccessAt == nil || !gotAfterFail.LastSuccessAt.Equal(*got.LastSuccessAt) {
		t.Fatalf("事务失败不应改变 last_success_at")
	}

	// MarkSyncFailure 仅更新尝试时间、错误与下次同步时间，错误截断 500 字符且保留 last_success_at
	failNext := later.Add(time.Minute)
	longMsg := strings.Repeat("错", 600)
	if err := env.store.MarkSyncFailure(env.ctx, src.ID, longMsg, later, failNext); err != nil {
		t.Fatalf("MarkSyncFailure 失败: %v", err)
	}
	failed, err := env.store.GetSource(env.ctx, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(failed.LastError)) != maxErrorLen {
		t.Fatalf("last_error 应截断到 %d 字符，实际 %d", maxErrorLen, len([]rune(failed.LastError)))
	}
	if failed.LastSuccessAt == nil || !failed.LastSuccessAt.Equal(*got.LastSuccessAt) {
		t.Fatalf("失败不应改变 last_success_at")
	}
	if failed.LastAttemptAt == nil {
		t.Fatalf("失败应写入 last_attempt_at")
	}
	assertTimeNear(t, "last_attempt_at", *failed.LastAttemptAt, later, 2*time.Second)
	assertTimeNear(t, "next_sync_at", failed.NextSyncAt, failNext, 2*time.Second)
	// 旧快照仍保留
	if v, ok := queryMetricValue(t, env, src.ID, "z1", MetricCPU); !ok || v != "0.5" {
		t.Fatalf("MarkSyncFailure 后旧指标应保留: v=%q ok=%v", v, ok)
	}
}
