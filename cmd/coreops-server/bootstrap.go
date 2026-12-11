// 文件名: bootstrap.go
// 描述: 首次启动引导：users 表为空时按环境变量创建平台管理员，绝不覆盖已有用户
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// bootstrapCost 初始管理员密码的 bcrypt 代价，与本地认证保持一致
const bootstrapCost = 12

// ensureBootstrapAdmin 在没有任何用户且配置了初始账号时创建一个平台管理员
// users 表非空时直接返回；因此重复启动不会修改已有账号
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
	// 再判一次空表并由唯一约束兜底，避免并发启动时覆盖已有用户
	cmd, err := pool.Exec(ctx,
		`insert into users (username, display_name, password_hash, source, is_platform_admin)
		 select $1, $1, $2, 'local', true
		 where not exists (select 1 from users)
		 on conflict (username) do nothing`,
		username, string(hash),
	)
	if err != nil {
		return fmt.Errorf("创建初始管理员: %w", err)
	}
	if cmd.RowsAffected() == 1 {
		log.Printf("已创建初始平台管理员 %s", username)
	}
	return nil
}
