// 文件名: service_test.go
// 描述: 危险命令规则存储与服务的 PostgreSQL 集成测试（未配置 TEST_DATABASE_URL 时跳过）
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/db"
)

// dangerRulesTestLockKey 跨包/跨进程串行化危险规则测试的 advisory lock 常量键
const dangerRulesTestLockKey int64 = 842026122

// lockDangerRulesTest 获取危险规则测试 advisory lock，清理阶段在所有数据清理之后释放
func lockDangerRulesTest(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取危险规则测试锁连接失败: %v", err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock($1)`, dangerRulesTestLockKey); err != nil {
		conn.Release()
		t.Fatalf("获取危险规则测试 advisory lock 失败: %v", err)
	}
	// t.Cleanup 按后进先出执行：本清理先注册，晚于后续注册的数据清理执行
	t.Cleanup(func() {
		b := context.Background()
		defer conn.Release()
		if _, err := conn.Exec(b, `select pg_advisory_unlock($1)`, dangerRulesTestLockKey); err != nil {
			t.Errorf("释放危险规则测试 advisory lock 失败: %v", err)
		}
	})
}

// dangerTestEnv 测试环境：连接池、迁移后的库、存储、审计与测试用户
type dangerTestEnv struct {
	ctx     context.Context
	pool    *pgxpool.Pool
	store   *Store
	auditor *audit.Service
	suffix  string
	userID  uuid.UUID
}

// newDangerTestEnv 连接测试库并准备测试用户，未配置 TEST_DATABASE_URL 时跳过
func newDangerTestEnv(t *testing.T) *dangerTestEnv {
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
	// 与 httpapi 危险规则测试共享同一 advisory lock，避免 200 条上限测试与其他 CRUD 测试交错
	lockDangerRulesTest(t, ctx, pool)

	env := &dangerTestEnv{
		ctx:     ctx,
		pool:    pool,
		suffix:  uuid.NewString(),
		auditor: audit.New(pool),
	}
	env.store = NewStore(pool)
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, '危险规则测试', 'local') returning id`,
		"danger-test-"+env.suffix,
	).Scan(&env.userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c := context.Background()
		// audit_logs 只追加，不清理审计记录，只按名称后缀清理规则并删除测试用户
		if _, err := pool.Exec(c, `delete from danger_rules where name like '%' || $1 || '%'`, env.suffix); err != nil {
			t.Errorf("清理测试危险规则失败: %v", err)
		}
		if _, err := pool.Exec(c, `delete from users where id = $1`, env.userID); err != nil {
			t.Errorf("清理测试用户失败: %v", err)
		}
	})
	return env
}

// name 生成带唯一后缀的名称，便于清理
func (e *dangerTestEnv) name(label string) string {
	return label + "-" + e.suffix
}

// auditDetailByTarget 读取指定动作与目标最近一条审计记录的 detail
func (e *dangerTestEnv) auditDetailByTarget(t *testing.T, action, targetID string) ([]byte, map[string]any) {
	t.Helper()
	var raw []byte
	if err := e.pool.QueryRow(e.ctx,
		`select detail from audit_logs where action = $1 and target_id = $2 order by id desc limit 1`,
		action, targetID,
	).Scan(&raw); err != nil {
		t.Fatalf("查询审计失败: %v", err)
	}
	detail := map[string]any{}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatal(err)
	}
	return raw, detail
}

// countRulesByName 统计指定名称的规则数量
func (e *dangerTestEnv) countRulesByName(t *testing.T, name string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx,
		`select count(*) from danger_rules where name = $1`, name,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestRuleCRUDAndAudit 验证规则 CRUD、列表可见性与三类审计 detail 内容
func TestRuleCRUDAndAudit(t *testing.T) {
	env := newDangerTestEnv(t)
	svc := NewService(env.store, env.auditor)

	first, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:        env.name("rule-rm"),
		Pattern:     `rm\s+-rf\s+/`,
		Action:      ActionBlock,
		Enabled:     true,
		Description: "禁止删除根目录",
	})
	if err != nil {
		t.Fatalf("创建第一条规则失败: %v", err)
	}
	second, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:        env.name("rule-reboot"),
		Pattern:     `^reboot$`,
		Action:      ActionConfirm,
		Enabled:     false,
		Description: "重启需确认",
	})
	if err != nil {
		t.Fatalf("创建第二条规则失败: %v", err)
	}

	list, err := svc.List(env.ctx)
	if err != nil {
		t.Fatalf("查询规则列表失败: %v", err)
	}
	found := map[uuid.UUID]bool{}
	for _, r := range list {
		found[r.ID] = true
	}
	if !found[first.ID] || !found[second.ID] {
		t.Fatalf("列表应包含新建的两条规则: %+v", list)
	}

	// 创建审计 detail 含 id/name/pattern/action/enabled
	raw, detail := env.auditDetailByTarget(t, "danger_rule.create", first.ID.String())
	for _, key := range []string{"id", "name", "pattern", "action", "enabled"} {
		if _, ok := detail[key]; !ok {
			t.Fatalf("创建审计 detail 缺少 %s: %s", key, raw)
		}
	}
	if detail["id"] != first.ID.String() || detail["name"] != first.Name ||
		detail["pattern"] != first.Pattern || detail["action"] != string(first.Action) ||
		detail["enabled"] != first.Enabled {
		t.Fatalf("创建审计 detail 不符: %s", raw)
	}
	if len(detail) != 5 {
		t.Fatalf("创建审计 detail 只应含 5 个字段: %s", raw)
	}

	// 更新 pattern/action/enabled/description，审计只记变更字段名且不含新值
	updated, err := svc.Update(env.ctx, &env.userID, first.ID, RuleInput{
		Name:        first.Name,
		Pattern:     `danger-new-pattern`,
		Action:      ActionConfirm,
		Enabled:     false,
		Description: "新的说明-text",
	})
	if err != nil {
		t.Fatalf("更新规则失败: %v", err)
	}
	if updated.Pattern != "danger-new-pattern" || updated.Action != ActionConfirm ||
		updated.Enabled || updated.Description != "新的说明-text" {
		t.Fatalf("更新结果不符: %+v", updated)
	}
	raw, detail = env.auditDetailByTarget(t, "danger_rule.update", first.ID.String())
	if len(detail) != 1 {
		t.Fatalf("更新审计 detail 只应包含 changed: %s", raw)
	}
	changed, ok := detail["changed"].([]any)
	if !ok {
		t.Fatalf("更新审计 detail 缺少 changed 数组: %s", raw)
	}
	wantChanged := []any{"pattern", "action", "enabled", "description"}
	if !reflect.DeepEqual(changed, wantChanged) {
		t.Fatalf("changed 顺序不符: %v，期望 %v", changed, wantChanged)
	}
	rawText := string(raw)
	for _, value := range []string{"danger-new-pattern", "confirm", "新的说明-text"} {
		if strings.Contains(rawText, value) {
			t.Fatalf("更新审计 detail 不应包含新值 %q: %s", value, rawText)
		}
	}

	// 删除后列表与数据库均不存在，删除审计 detail 含 id/name
	if err := svc.Delete(env.ctx, &env.userID, first.ID); err != nil {
		t.Fatalf("删除规则失败: %v", err)
	}
	list, err = svc.List(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.ID == first.ID {
			t.Fatalf("删除后规则仍出现在列表: %+v", r)
		}
	}
	if n := env.countRulesByName(t, first.Name); n != 0 {
		t.Fatalf("删除后数据库仍存在 %d 条规则", n)
	}
	raw, detail = env.auditDetailByTarget(t, "danger_rule.delete", first.ID.String())
	if len(detail) != 2 || detail["id"] != first.ID.String() || detail["name"] != first.Name {
		t.Fatalf("删除审计 detail 不符: %s", raw)
	}

	// 删除不存在规则返回 ErrNotFound
	if err := svc.Delete(env.ctx, &env.userID, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除不存在规则应返回 ErrNotFound，实际 %v", err)
	}
}

// TestRuleValidation 验证非法名称/正则/动作/说明在创建与更新时均返回 ErrInvalid，重名返回 ErrInvalid
func TestRuleValidation(t *testing.T) {
	env := newDangerTestEnv(t)
	svc := NewService(env.store, env.auditor)

	base := RuleInput{
		Name:        env.name("validation-base"),
		Pattern:     `^rm`,
		Action:      ActionBlock,
		Enabled:     true,
		Description: "说明",
	}
	seeded, err := svc.Create(env.ctx, &env.userID, base)
	if err != nil {
		t.Fatal(err)
	}

	invalidCases := []struct {
		label string
		edit  func(*RuleInput)
	}{
		{"空名称", func(in *RuleInput) { in.Name = "" }},
		{"全空白名称", func(in *RuleInput) { in.Name = "   " }},
		{"101 字符名称", func(in *RuleInput) { in.Name = strings.Repeat("a", 101) }},
		{"空 pattern", func(in *RuleInput) { in.Pattern = "   " }},
		{"501 字符 pattern", func(in *RuleInput) { in.Pattern = strings.Repeat("a", 501) }},
		{"非法正则", func(in *RuleInput) { in.Pattern = "(" }},
		{"未知动作", func(in *RuleInput) { in.Action = Action("warn") }},
		{"501 字符 description", func(in *RuleInput) { in.Description = strings.Repeat("d", 501) }},
	}
	for _, tc := range invalidCases {
		item := base
		item.Name = env.name("invalid-" + tc.label)
		tc.edit(&item)
		if _, err := svc.Create(env.ctx, &env.userID, item); !errors.Is(err, ErrInvalid) {
			t.Fatalf("创建用例 %s 应返回 ErrInvalid，实际 %v", tc.label, err)
		}
		if n := env.countRulesByName(t, item.Name); n != 0 {
			t.Fatalf("创建用例 %s 不应落库", tc.label)
		}

		updateItem := base
		updateItem.Name = seeded.Name
		tc.edit(&updateItem)
		if _, err := svc.Update(env.ctx, &env.userID, seeded.ID, updateItem); !errors.Is(err, ErrInvalid) {
			t.Fatalf("更新用例 %s 应返回 ErrInvalid，实际 %v", tc.label, err)
		}
	}

	// 重名创建与重名更新均返回 ErrInvalid
	dupCreate := base
	dupCreate.Name = seeded.Name
	if _, err := svc.Create(env.ctx, &env.userID, dupCreate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("重名创建应返回 ErrInvalid，实际 %v", err)
	}
	other, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:    env.name("validation-other"),
		Pattern: `^shutdown`,
		Action:  ActionConfirm,
		Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	dupUpdate := base
	dupUpdate.Name = other.Name
	if _, err := svc.Update(env.ctx, &env.userID, seeded.ID, dupUpdate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("重名更新应返回 ErrInvalid，实际 %v", err)
	}
}

// TestEnabledRulesLimit 验证启用规则上限 200 条：创建启用/启用已有禁用规则返回 ErrInvalid，禁用规则可创建
func TestEnabledRulesLimit(t *testing.T) {
	env := newDangerTestEnv(t)
	svc := NewService(env.store, env.auditor)
	prefix := env.name("limit-batch")
	if _, err := env.pool.Exec(env.ctx, `
		insert into danger_rules (name, pattern, action, enabled, description)
		select $1 || '-' || g::text, 'rm', 'block', true, ''
		from generate_series(1, $2::int) g`,
		prefix, MaxEnabledRules,
	); err != nil {
		t.Fatalf("插入 200 条启用规则失败: %v", err)
	}

	enabledIn := RuleInput{
		Name:    env.name("limit-enabled"),
		Pattern: `reboot`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	if _, err := svc.Create(env.ctx, &env.userID, enabledIn); !errors.Is(err, ErrInvalid) {
		t.Fatalf("超过上限创建启用规则应返回 ErrInvalid，实际 %v", err)
	}
	if n := env.countRulesByName(t, enabledIn.Name); n != 0 {
		t.Fatalf("超过上限的启用规则不应落库: %d", n)
	}

	disabledIn := RuleInput{
		Name:    env.name("limit-disabled"),
		Pattern: `reboot`,
		Action:  ActionConfirm,
		Enabled: false,
	}
	created, err := svc.Create(env.ctx, &env.userID, disabledIn)
	if err != nil {
		t.Fatalf("创建禁用规则应成功: %v", err)
	}

	enableUpdate := disabledIn
	enableUpdate.Enabled = true
	if _, err := svc.Update(env.ctx, &env.userID, created.ID, enableUpdate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("把禁用规则改为启用应返回 ErrInvalid，实际 %v", err)
	}
	var enabled bool
	if err := env.pool.QueryRow(env.ctx,
		`select enabled from danger_rules where id = $1`, created.ID,
	).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatalf("超过上限的启用更新不应生效")
	}
	var batchEnabled int
	if err := env.pool.QueryRow(env.ctx,
		`select count(*) from danger_rules where enabled and name like $1 || '%'`, prefix,
	).Scan(&batchEnabled); err != nil {
		t.Fatal(err)
	}
	if batchEnabled != MaxEnabledRules {
		t.Fatalf("启用规则批次数量应保持 %d，实际 %d", MaxEnabledRules, batchEnabled)
	}
}

// TestRuleAuditFailClosed 验证审计不可用时创建/更新/删除均报错且数据库无变化
func TestRuleAuditFailClosed(t *testing.T) {
	env := newDangerTestEnv(t)
	goodSvc := NewService(env.store, env.auditor)
	seed, err := goodSvc.Create(env.ctx, &env.userID, RuleInput{
		Name:        env.name("failclosed-seed"),
		Pattern:     `^seed$`,
		Action:      ActionBlock,
		Enabled:     false,
		Description: "原始说明",
	})
	if err != nil {
		t.Fatal(err)
	}

	badSvc := NewService(env.store, nil)

	badCreate := RuleInput{
		Name:    env.name("failclosed-create"),
		Pattern: `^create$`,
		Action:  ActionBlock,
		Enabled: false,
	}
	if _, err := badSvc.Create(env.ctx, &env.userID, badCreate); err == nil {
		t.Fatalf("审计不可用时创建应返回错误")
	}
	if n := env.countRulesByName(t, badCreate.Name); n != 0 {
		t.Fatalf("审计失败后创建应回滚，实际存在 %d 行", n)
	}

	if _, err := badSvc.Update(env.ctx, &env.userID, seed.ID, RuleInput{
		Name:        env.name("failclosed-changed"),
		Pattern:     `^changed$`,
		Action:      ActionConfirm,
		Enabled:     true,
		Description: "修改说明",
	}); err == nil {
		t.Fatalf("审计不可用时更新应返回错误")
	}
	rules, err := goodSvc.List(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var after *Rule
	for i := range rules {
		if rules[i].ID == seed.ID {
			after = &rules[i]
		}
	}
	if after == nil {
		t.Fatalf("审计失败后原规则丢失")
	}
	if after.Name != seed.Name || after.Pattern != seed.Pattern ||
		after.Action != seed.Action || after.Enabled != seed.Enabled ||
		after.Description != seed.Description {
		t.Fatalf("审计失败后更新应回滚，实际 %+v", *after)
	}

	if err := badSvc.Delete(env.ctx, &env.userID, seed.ID); err == nil {
		t.Fatalf("审计不可用时删除应返回错误")
	}
	if n := env.countRulesByName(t, seed.Name); n != 1 {
		t.Fatalf("审计失败后删除应回滚，实际存在 %d 行", n)
	}
}

// TestRuleEnabledOrdered 验证 Enabled 仅返回启用项并按 created_at、id 升序
func TestRuleEnabledOrdered(t *testing.T) {
	env := newDangerTestEnv(t)
	svc := NewService(env.store, env.auditor)

	first, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:    env.name("ordered-a"),
		Pattern: `^a$`,
		Action:  ActionBlock,
		Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:    env.name("ordered-b"),
		Pattern: `^b$`,
		Action:  ActionConfirm,
		Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:    env.name("ordered-disabled"),
		Pattern: `^c$`,
		Action:  ActionBlock,
		Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 让 second 的创建时间早于 first，验证按 created_at 而非名称/插入顺序排序
	if _, err := env.pool.Exec(env.ctx,
		`update danger_rules set created_at = '2026-01-02T00:00:00Z' where id = $1`, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pool.Exec(env.ctx,
		`update danger_rules set created_at = '2026-01-01T00:00:00Z' where id = $1`, second.ID); err != nil {
		t.Fatal(err)
	}

	// 共享测试库可能含其他规则，只断言本测试创建的三条规则的相对顺序与可见性
	ownIDs := map[uuid.UUID]bool{first.ID: true, second.ID: true, disabled.ID: true}
	rules, err := env.store.Enabled(env.ctx)
	if err != nil {
		t.Fatalf("查询启用规则失败: %v", err)
	}
	gotIDs := make([]uuid.UUID, 0, 2)
	for _, r := range rules {
		if !ownIDs[r.ID] {
			continue
		}
		if !r.Enabled {
			t.Fatalf("Enabled 不应返回禁用规则: %+v", r)
		}
		if r.ID == disabled.ID {
			t.Fatalf("Enabled 不应包含禁用规则: %+v", r)
		}
		gotIDs = append(gotIDs, r.ID)
	}
	if len(gotIDs) != 2 || gotIDs[0] != second.ID || gotIDs[1] != first.ID {
		t.Fatalf("启用规则顺序不符: %v，期望 [%s %s]", gotIDs, second.ID, first.ID)
	}

	compiled, err := svc.EnabledCompiled(env.ctx)
	if err != nil {
		t.Fatalf("EnabledCompiled 失败: %v", err)
	}
	compiledIDs := make([]uuid.UUID, 0, 2)
	for _, c := range compiled {
		if !ownIDs[c.Rule.ID] {
			continue
		}
		if c.Rule.ID == disabled.ID {
			t.Fatalf("EnabledCompiled 不应包含禁用规则: %+v", c.Rule)
		}
		compiledIDs = append(compiledIDs, c.Rule.ID)
	}
	if len(compiledIDs) != 2 || compiledIDs[0] != second.ID || compiledIDs[1] != first.ID {
		t.Fatalf("EnabledCompiled 结果不符: %v，期望 [%s %s]", compiledIDs, second.ID, first.ID)
	}
}

// TestServiceEnabledCompiled 验证 EnabledCompiled 编译启用规则，且库中存在非法正则时返回错误
func TestServiceEnabledCompiled(t *testing.T) {
	env := newDangerTestEnv(t)
	svc := NewService(env.store, env.auditor)

	created, err := svc.Create(env.ctx, &env.userID, RuleInput{
		Name:    env.name("compiled-rm"),
		Pattern: `rm\s+-rf\s+/`,
		Action:  ActionBlock,
		Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	compiled, err := svc.EnabledCompiled(env.ctx)
	if err != nil {
		t.Fatalf("EnabledCompiled 失败: %v", err)
	}
	var matched *CompiledRule
	for i := range compiled {
		if compiled[i].Rule.ID == created.ID {
			matched = &compiled[i]
		}
	}
	if matched == nil {
		t.Fatalf("EnabledCompiled 未包含启用规则 %s", created.ID)
	}
	if matched.RE == nil {
		t.Fatalf("EnabledCompiled 未编译正则: %+v", *matched)
	}
	if !matched.RE.MatchString("rm -rf /") {
		t.Fatalf("编译后正则未匹配测试命令: %q", matched.RE.String())
	}

	// 绕过服务校验直接写入非法正则，验证编译失败被返回
	badName := env.name("compiled-invalid")
	if _, err := env.pool.Exec(env.ctx,
		`insert into danger_rules (name, pattern, action, enabled, description) values ($1, '(', 'block', true, '')`,
		badName,
	); err != nil {
		t.Fatalf("写入非法正则规则失败: %v", err)
	}
	if _, err := svc.EnabledCompiled(env.ctx); err == nil {
		t.Fatalf("库中存在非法正则时 EnabledCompiled 应返回错误")
	}
}
