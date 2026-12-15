// 文件名: local.go
// 描述: 本地账号认证与 PostgreSQL 用户存储
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// Local 本地账号认证器，基于 bcrypt 校验密码
type Local struct {
	users UserStore
}

// NewLocal 构造本地账号认证器
func NewLocal(users UserStore) *Local {
	return &Local{users: users}
}

// Name 返回认证器名称
func (l *Local) Name() string {
	return "local"
}

// Authenticate 按用户名查询本地账号并校验密码
func (l *Local) Authenticate(ctx context.Context, username, password string) (Principal, error) {
	user, hash, err := l.users.FindLocal(ctx, username)
	if errors.Is(err, ErrUserNotFound) {
		// 不区分用户不存在与密码错误，避免用户名枚举
		return Principal{}, ErrInvalidCredentials
	}
	if err != nil {
		return Principal{}, fmt.Errorf("查询本地用户: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return Principal{}, ErrInvalidCredentials
	}

	return Principal{
		ID:          user.ID,
		Username:    user.Username,
		DisplayName: user.DisplayName,
		Source:      user.Source,
	}, nil
}

// PGUserStore 基于 PostgreSQL 的用户存储
type PGUserStore struct {
	pool *pgxpool.Pool
}

// NewPGUserStore 构造 PostgreSQL 用户存储
func NewPGUserStore(pool *pgxpool.Pool) *PGUserStore {
	return &PGUserStore{pool: pool}
}

// FindLocal 查询 source='local' 且启用的用户及其密码哈希
func (s *PGUserStore) FindLocal(ctx context.Context, username string) (User, string, error) {
	var user User
	var hash *string
	err := s.pool.QueryRow(ctx,
		`select id, username, display_name, source, is_platform_admin, password_hash
		 from users where username = $1 and source = 'local' and is_active`,
		username,
	).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Source, &user.IsPlatformAdmin, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, "", ErrUserNotFound
	}
	if err != nil {
		return User{}, "", fmt.Errorf("查询本地用户 %s: %w", username, err)
	}
	if hash == nil {
		return User{}, "", ErrUserNotFound
	}
	return user, *hash, nil
}
