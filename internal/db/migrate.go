// 文件名: migrate.go
// 描述: 内嵌 SQL 迁移器，按文件名顺序执行未应用的迁移
// 作者: 江超欢
// 创建日期: 2026-12-11

package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// createMigrationsTable 迁移记录表；已执行的迁移文件名不会重复执行
const createMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
	filename text PRIMARY KEY,
	applied_at timestamptz NOT NULL DEFAULT now()
)`

// Migrate 按文件名排序执行尚未应用的迁移，每个文件在独立事务中执行并记录
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := pool.Exec(ctx, createMigrationsTable); err != nil {
		return fmt.Errorf("创建 schema_migrations 表: %w", err)
	}

	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("枚举迁移文件: %w", err)
	}
	sort.Strings(names)

	for _, name := range names {
		base := path.Base(name)
		var applied bool
		if err := pool.QueryRow(ctx,
			"select exists(select 1 from schema_migrations where filename = $1)", base,
		).Scan(&applied); err != nil {
			return fmt.Errorf("查询迁移记录 %s: %w", base, err)
		}
		if applied {
			continue
		}

		sqlText, err := migrationFS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("读取迁移文件 %s: %w", base, err)
		}
		if err := applyMigration(ctx, pool, base, string(sqlText)); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration 在单事务中执行一个迁移文件并记录，失败时仅回滚该文件
func applyMigration(ctx context.Context, pool *pgxpool.Pool, base, sqlText string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启迁移事务 %s: %w", base, err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	if _, err := tx.Exec(ctx, sqlText); err != nil {
		return fmt.Errorf("执行迁移 %s: %w", base, err)
	}
	if _, err := tx.Exec(ctx,
		"insert into schema_migrations (filename) values ($1)", base,
	); err != nil {
		return fmt.Errorf("记录迁移 %s: %w", base, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交迁移 %s: %w", base, err)
	}
	return nil
}
