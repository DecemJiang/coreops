// 文件名: users.go
// 描述: LDAP 用户到本地 users 表的映射与认证主体回填
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LDAPUserUpserter 按用户名写入或复用 LDAP 用户
type LDAPUserUpserter interface {
	// Upsert 返回已存在的或新建的 LDAP 用户
	Upsert(ctx context.Context, username, displayName string) (User, error)
}

// LDAPUserStore 基于 PostgreSQL 的 LDAP 用户映射
type LDAPUserStore struct {
	pool *pgxpool.Pool
}

// NewLDAPUserStore 构造 LDAP 用户映射存储
func NewLDAPUserStore(pool *pgxpool.Pool) *LDAPUserStore {
	return &LDAPUserStore{pool: pool}
}

// Upsert 按用户名插入或更新 LDAP 用户；同名本地账号与已停用用户不会被接管或恢复
func (s *LDAPUserStore) Upsert(ctx context.Context, username, displayName string) (User, error) {
	if displayName == "" {
		displayName = username
	}
	var user User
	err := s.pool.QueryRow(ctx,
		`insert into users (username, display_name, source)
		 values ($1, $2, 'ldap')
		 on conflict (username) do update set display_name = excluded.display_name
		 where users.source = 'ldap' and users.is_active
		 returning id, username, display_name, source, is_platform_admin`,
		username, displayName,
	).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Source, &user.IsPlatformAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		// 用户名已被本地账号占用或 LDAP 用户已停用，按凭据错误处理，避免接管或恢复
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, fmt.Errorf("写入 LDAP 用户: %w", err)
	}
	return user, nil
}

// LDAPProvisioner 在 LDAP 认证成功后确保本地用户存在并回填主键
type LDAPProvisioner struct {
	authn Authenticator
	users LDAPUserUpserter
}

// NewLDAPProvisioner 包装 LDAP 认证器，成功后映射 users 表
func NewLDAPProvisioner(authn Authenticator, users LDAPUserUpserter) *LDAPProvisioner {
	return &LDAPProvisioner{authn: authn, users: users}
}

// Name 返回被包装认证器的名称
func (p *LDAPProvisioner) Name() string {
	return p.authn.Name()
}

// Authenticate 认证成功后写入或复用 LDAP 用户，并回填 Principal.ID
func (p *LDAPProvisioner) Authenticate(ctx context.Context, username, password string) (Principal, error) {
	principal, err := p.authn.Authenticate(ctx, username, password)
	if err != nil {
		return Principal{}, err
	}

	user, err := p.users.Upsert(ctx, principal.Username, principal.DisplayName)
	if errors.Is(err, ErrInvalidCredentials) {
		return Principal{}, err
	}
	if err != nil {
		return Principal{}, fmt.Errorf("映射 LDAP 用户: %w", ErrAuthUnavailable)
	}

	principal.ID = user.ID
	principal.DisplayName = user.DisplayName
	principal.Source = user.Source
	return principal, nil
}
