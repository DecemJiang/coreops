// 文件名: bootstrap_test.go
// 描述: 初始管理员引导的数据库测试：用户与审计同事务写入、审计失败回滚、详情不含密码
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/db"
)

// testPool 连接测试库并确保表结构就绪，未配置 TEST_DATABASE_URL 时跳过
func testPool(t *testing.T) *pgxpool.Pool {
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
	return pool
}

// TestBootstrapAdminWritesAudit 验证用户与唯一一条 user.bootstrap 审计在同一事务写入且不含密码
func TestBootstrapAdminWritesAudit(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	username := "bootstrap-test-" + uuid.NewString()
	password := "plain-secret-" + uuid.NewString()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bootstrapCost)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) // 测试在事务内完成，回滚后不污染共享库

	created, err := createBootstrapAdmin(ctx, tx, audit.New(pool), username, string(hash))
	if err != nil {
		t.Fatalf("创建初始管理员: %v", err)
	}
	if !created {
		t.Fatal("未创建初始管理员")
	}

	var got string
	if err := tx.QueryRow(ctx, `select username from users where username = $1`, username).Scan(&got); err != nil {
		t.Fatalf("事务内查询管理员: %v", err)
	}
	if got != username {
		t.Fatalf("用户名 = %q，期望 %q", got, username)
	}

	var count int
	if err := tx.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'user.bootstrap' and target_id = $1`, username,
	).Scan(&count); err != nil {
		t.Fatalf("统计引导审计: %v", err)
	}
	if count != 1 {
		t.Fatalf("user.bootstrap 审计条数 = %d，期望 1", count)
	}

	var detail []byte
	if err := tx.QueryRow(ctx,
		`select detail from audit_logs where action = 'user.bootstrap' and target_id = $1`, username,
	).Scan(&detail); err != nil {
		t.Fatalf("读取审计详情: %v", err)
	}
	if strings.Contains(string(detail), password) {
		t.Fatalf("审计详情包含明文密码: %s", detail)
	}
	if !strings.Contains(string(detail), username) {
		t.Fatalf("审计详情缺少用户名: %s", detail)
	}

	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("回滚测试事务: %v", err)
	}
	var exists bool
	if err := pool.QueryRow(ctx,
		`select exists(select 1 from users where username = $1)`, username,
	).Scan(&exists); err != nil {
		t.Fatalf("回滚后查询管理员: %v", err)
	}
	if exists {
		t.Fatal("回滚后管理员仍然存在")
	}
}

// TestBootstrapAdminAuditFailureRollsBack 验证审计写失败时不创建用户
func TestBootstrapAdminAuditFailureRollsBack(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	username := "bootstrap-fail-" + uuid.NewString()
	hash, err := bcrypt.GenerateFromPassword([]byte("unused-password"), bootstrapCost)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)

	// 传 nil 审计服务模拟审计写入失败
	if _, err := createBootstrapAdmin(ctx, tx, nil, username, string(hash)); err == nil {
		t.Fatal("审计失败时 createBootstrapAdmin 仍返回成功")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("回滚测试事务: %v", err)
	}

	var exists bool
	if err := pool.QueryRow(ctx,
		`select exists(select 1 from users where username = $1)`, username,
	).Scan(&exists); err != nil {
		t.Fatalf("回滚后查询管理员: %v", err)
	}
	if exists {
		t.Fatal("审计失败并回滚后仍创建了用户")
	}
}
