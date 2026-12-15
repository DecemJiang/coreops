// 文件名: migrate_test.go
// 描述: 数据库迁移的集成测试，验证迁移可重复执行且表结构可用
// 作者: 江超欢
// 创建日期: 2026-12-11

package db

import (
	"context"
	"os"
	"testing"
)

// TestMigrateIsIdempotent 验证迁移可重复执行，且 migrations 记录与表结构正确
func TestMigrateIsIdempotent(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("second run: %v", err)
	}

	var n int
	if err := pool.QueryRow(ctx, "select count(*) from users").Scan(&n); err != nil {
		t.Fatal(err)
	}

	// 每个迁移文件在 schema_migrations 中只记录一次
	var applied int
	if err := pool.QueryRow(ctx, "select count(*) from schema_migrations where filename = '0001_init.sql'").Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("schema_migrations 记录数 = %d, 期望 1", applied)
	}

	// 监控聚合 5 张表应已创建
	for _, table := range []string{
		"monitor_sources",
		"monitor_hosts",
		"monitor_metrics",
		"monitor_problems",
		"monitor_problem_hosts",
	} {
		var exists bool
		if err := pool.QueryRow(ctx,
			"select exists(select 1 from information_schema.tables where table_schema = 'public' and table_name = $1)",
			table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("表 %s 不存在", table)
		}
	}

	// M4a 安全加固表应已创建
	var dangerExists bool
	if err := pool.QueryRow(ctx,
		"select exists(select 1 from information_schema.tables where table_schema = 'public' and table_name = $1)",
		"danger_rules").Scan(&dangerExists); err != nil {
		t.Fatal(err)
	}
	if !dangerExists {
		t.Fatalf("表 danger_rules 不存在")
	}

	// 0009_m4a_security.sql 在 schema_migrations 中只记录一次
	var securityApplied int
	if err := pool.QueryRow(ctx, "select count(*) from schema_migrations where filename = '0009_m4a_security.sql'").Scan(&securityApplied); err != nil {
		t.Fatal(err)
	}
	if securityApplied != 1 {
		t.Fatalf("schema_migrations 中 0009_m4a_security.sql 记录数 = %d, 期望 1", securityApplied)
	}
}
