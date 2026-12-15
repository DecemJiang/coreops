// 文件名: store.go
// 描述: 危险命令规则 PostgreSQL 存储：规则 CRUD、启用上限与事务内审计回调
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store 危险命令规则 PostgreSQL 存储
type Store struct {
	pool *pgxpool.Pool
}

// NewStore 构造危险命令规则存储
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// ruleColumns danger_rules 查询公共列，顺序与 scanRule 一致
const ruleColumns = `id, name, pattern, action, enabled, description, created_at, updated_at`

// rowScanner pgx.Row 与 pgx.Rows 共用的扫描接口
type rowScanner interface {
	Scan(dest ...any) error
}

// scanRule 扫描危险规则一行
func scanRule(row rowScanner) (Rule, error) {
	var (
		r      Rule
		action string
	)
	if err := row.Scan(&r.ID, &r.Name, &r.Pattern, &action, &r.Enabled,
		&r.Description, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return Rule{}, err
	}
	r.Action = Action(action)
	return r, nil
}

// mapRuleErr 把数据库约束错误映射为领域错误
func mapRuleErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // 名称唯一约束冲突
			return fmt.Errorf("%s: %w: 规则名称已存在", op, ErrInvalid)
		case "23514", "22P02": // 检查约束、非法文本表示
			return fmt.Errorf("%s: %w", op, ErrInvalid)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

// queryRules 查询规则列表，返回非 nil 切片
func (s *Store) queryRules(ctx context.Context, query string, args ...any) ([]Rule, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("查询危险规则: %w", err)
	}
	defer rows.Close()

	out := make([]Rule, 0)
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描危险规则: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取危险规则: %w", err)
	}
	return out, nil
}

// List 列出全部危险规则（含禁用），按 created_at、id 升序
func (s *Store) List(ctx context.Context) ([]Rule, error) {
	return s.queryRules(ctx,
		`SELECT `+ruleColumns+` FROM danger_rules ORDER BY created_at, id`)
}

// Enabled 列出全部启用的危险规则，按 created_at、id 升序
func (s *Store) Enabled(ctx context.Context) ([]Rule, error) {
	return s.queryRules(ctx,
		`SELECT `+ruleColumns+` FROM danger_rules WHERE enabled ORDER BY created_at, id`)
}

// Create 在单事务内锁定规则表、校验启用上限、插入规则并调用可选审计回调；回调失败回滚
func (s *Store) Create(ctx context.Context, in Rule, after func(context.Context, pgx.Tx, Rule) error) (Rule, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Rule{}, fmt.Errorf("开启危险规则事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// SHARE ROW EXCLUSIVE 锁串行化并发写，保证启用规则计数准确
	if _, err := tx.Exec(ctx, `LOCK TABLE danger_rules IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return Rule{}, fmt.Errorf("锁定危险规则表: %w", err)
	}
	if in.Enabled {
		if err := ensureEnabledLimitTx(ctx, tx, nil); err != nil {
			return Rule{}, err
		}
	}

	row := tx.QueryRow(ctx, `
		INSERT INTO danger_rules (name, pattern, action, enabled, description)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING `+ruleColumns,
		in.Name, in.Pattern, string(in.Action), in.Enabled, in.Description,
	)
	created, err := scanRule(row)
	if err != nil {
		return Rule{}, mapRuleErr("创建危险规则", err)
	}
	if after != nil {
		if err := after(ctx, tx, created); err != nil {
			return Rule{}, fmt.Errorf("创建危险规则审计回调: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Rule{}, fmt.Errorf("提交危险规则事务: %w", err)
	}
	return created, nil
}

// Update 在单事务内锁定规则表与目标行，校验启用上限后全量更新并调用可选审计回调；回调失败回滚
func (s *Store) Update(ctx context.Context, id uuid.UUID, in Rule, after func(context.Context, pgx.Tx, Rule, Rule) error) (Rule, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Rule{}, fmt.Errorf("开启危险规则事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// SHARE ROW EXCLUSIVE 锁串行化并发写，保证启用规则计数准确
	if _, err := tx.Exec(ctx, `LOCK TABLE danger_rules IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return Rule{}, fmt.Errorf("锁定危险规则表: %w", err)
	}
	row := tx.QueryRow(ctx,
		`SELECT `+ruleColumns+` FROM danger_rules WHERE id = $1 FOR UPDATE`, id)
	old, err := scanRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, fmt.Errorf("锁定危险规则: %w", err)
	}
	if in.Enabled {
		// 排除自身后统计其他已启用规则，避免将启用数量推高到上限之上
		if err := ensureEnabledLimitTx(ctx, tx, &id); err != nil {
			return Rule{}, err
		}
	}

	row = tx.QueryRow(ctx, `
		UPDATE danger_rules
		SET name = $2, pattern = $3, action = $4, enabled = $5,
		    description = $6, updated_at = now()
		WHERE id = $1
		RETURNING `+ruleColumns,
		id, in.Name, in.Pattern, string(in.Action), in.Enabled, in.Description,
	)
	updated, err := scanRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, mapRuleErr("更新危险规则", err)
	}
	if after != nil {
		if err := after(ctx, tx, old, updated); err != nil {
			return Rule{}, fmt.Errorf("更新危险规则审计回调: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Rule{}, fmt.Errorf("提交危险规则事务: %w", err)
	}
	return updated, nil
}

// Delete 在单事务内锁定并删除规则，调用可选审计回调；回调失败回滚，不存在返回 ErrNotFound
func (s *Store) Delete(ctx context.Context, id uuid.UUID, after func(context.Context, pgx.Tx, Rule) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启危险规则事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// 与 Create/Update 保持相同锁顺序，避免与并发 Update 发生锁升级死锁
	if _, err := tx.Exec(ctx, `LOCK TABLE danger_rules IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("锁定危险规则表: %w", err)
	}
	row := tx.QueryRow(ctx,
		`SELECT `+ruleColumns+` FROM danger_rules WHERE id = $1 FOR UPDATE`, id)
	old, err := scanRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("锁定危险规则: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM danger_rules WHERE id = $1`, id); err != nil {
		return fmt.Errorf("删除危险规则: %w", err)
	}
	if after != nil {
		if err := after(ctx, tx, old); err != nil {
			return fmt.Errorf("删除危险规则审计回调: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交危险规则事务: %w", err)
	}
	return nil
}

// ensureEnabledLimitTx 统计已启用规则数量（excludeID 非 nil 时排除该规则），超上限返回 ErrInvalid
func ensureEnabledLimitTx(ctx context.Context, tx pgx.Tx, excludeID *uuid.UUID) error {
	var count int
	var err error
	if excludeID == nil {
		err = tx.QueryRow(ctx, `SELECT count(*) FROM danger_rules WHERE enabled`).Scan(&count)
	} else {
		err = tx.QueryRow(ctx, `SELECT count(*) FROM danger_rules WHERE enabled AND id <> $1`, *excludeID).Scan(&count)
	}
	if err != nil {
		return fmt.Errorf("统计启用规则: %w", err)
	}
	if count >= MaxEnabledRules {
		return fmt.Errorf("%w: 启用规则不能超过 %d 条", ErrInvalid, MaxEnabledRules)
	}
	return nil
}
