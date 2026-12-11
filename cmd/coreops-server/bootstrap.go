// 文件名: bootstrap.go
// 描述: 首次启动引导：users 表为空时按环境变量创建平台管理员，并与审计同事务提交
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/coreops/coreops/internal/audit"
)

// bootstrapCost 初始管理员密码的 bcrypt 代价，与本地认证保持一致
const bootstrapCost = 12

// ensureBootstrapAdmin 在没有任何用户且配置了初始账号时创建一个平台管理员
// 用户与 user.bootstrap 审计在同一事务内写入；审计失败则整体回滚，绝不留半条状态
func ensureBootstrapAdmin(ctx context.Context, pool *pgxpool.Pool) error {
	var count int
	if err := pool.QueryRow(ctx, `select count(*) from users`).Scan(&count); err != nil {
		return fmt.Errorf("统计用户: %w", err)
	}
	if count > 0 {
		return nil
	}

	username := os.Getenv("COREOPS_BOOTSTRAP_ADMIN_USER")
	password := os.Getenv("COREOPS_BOOTSTRAP_ADMIN_PASSWORD")
	if username == "" || password == "" {
		log.Printf("警告: 当前没有任何用户，且未设置 COREOPS_BOOTSTRAP_ADMIN_USER/COREOPS_BOOTSTRAP_ADMIN_PASSWORD，无法登录")
		return nil
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bootstrapCost)
	if err != nil {
		return fmt.Errorf("生成初始管理员密码哈希: %w", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启引导事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	// 事务内再确认一次空表，避免并发启动时创建多个初始管理员
	if err := tx.QueryRow(ctx, `select count(*) from users`).Scan(&count); err != nil {
		return fmt.Errorf("统计用户: %w", err)
	}
	if count > 0 {
		return nil
	}

	created, err := createBootstrapAdmin(ctx, tx, audit.New(pool), username, string(hash))
	if err != nil {
		return err
	}
	if !created {
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交引导管理员: %w", err)
	}
	log.Printf("已创建初始平台管理员 %s", username)
	return nil
}

// createBootstrapAdmin 在给定事务内插入用户并写 user.bootstrap 审计，返回是否创建
// 用户名冲突时不插入、不写审计；审计写失败返回错误，由调用方回滚
func createBootstrapAdmin(ctx context.Context, tx pgx.Tx, auditor *audit.Service, username, passwordHash string) (bool, error) {
	cmd, err := tx.Exec(ctx,
		`insert into users (username, display_name, password_hash, source, is_platform_admin)
		 values ($1, $1, $2, 'local', true)
		 on conflict (username) do nothing`,
		username, passwordHash,
	)
	if err != nil {
		return false, fmt.Errorf("创建初始管理员: %w", err)
	}
	if cmd.RowsAffected() == 0 {
		return false, nil
	}
	// 系统主体创建，无登录用户；detail 只含用户名与权限，不写密码
	if err := auditor.LogTx(ctx, tx, audit.Entry{
		ActorID:    nil,
		Action:     "user.bootstrap",
		TargetType: "user",
		TargetID:   username,
		Detail:     map[string]any{"username": username, "is_platform_admin": true},
	}); err != nil {
		return false, fmt.Errorf("写入初始管理员审计: %w", err)
	}
	return true, nil
}
