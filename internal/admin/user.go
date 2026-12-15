// 文件名: user.go
// 描述: 用户管理模型、入参校验与服务方法（创建、更新、重置密码、停用生效）
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

// bcryptCost 密码哈希强度，与既有本地账号保持一致
const bcryptCost = 12

// User 管理接口返回的用户信息，不含密码哈希
type User struct {
	ID              uuid.UUID `json:"id"`
	Username        string    `json:"username"`
	DisplayName     string    `json:"display_name"`
	Source          string    `json:"source"`
	IsPlatformAdmin bool      `json:"is_platform_admin"`
	IsActive        bool      `json:"is_active"`
	CreatedAt       time.Time `json:"created_at"`
}

// ValidatePassword 校验密码长度须为 8-72 字节（bcrypt 上限）
func ValidatePassword(password string) error {
	if len(password) < 8 || len(password) > 72 {
		return fmt.Errorf("%w: 密码长度须为 8-72 字节", ErrInvalid)
	}
	return nil
}

// ValidateUsername 去除首尾空白并校验用户名非空、不超过 64 个字符且不含空白
func ValidateUsername(username string) (string, error) {
	name := strings.TrimSpace(username)
	if name == "" {
		return "", fmt.Errorf("%w: 用户名不能为空", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > 64 {
		return "", fmt.Errorf("%w: 用户名不能超过 64 个字符", ErrInvalid)
	}
	if strings.ContainsFunc(name, unicode.IsSpace) {
		return "", fmt.Errorf("%w: 用户名不能包含空白字符", ErrInvalid)
	}
	return name, nil
}

// ListUsers 列出全部用户，按用户名排序
func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	users, err := s.store.listUsers(ctx)
	if err != nil {
		return nil, err
	}
	return users, nil
}

// CheckCreateUser 在写审计前预检用户名未被占用，避免重复创建留下虚假审计
func (s *Service) CheckCreateUser(ctx context.Context, username string) error {
	name, err := ValidateUsername(username)
	if err != nil {
		return err
	}
	exists, err := s.store.usernameExists(ctx, name)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: 用户名已存在", ErrConflict)
	}
	return nil
}

// CreateUser 校验入参并以 bcrypt cost 12 创建本地用户
func (s *Service) CreateUser(ctx context.Context, username, displayName, password string, isAdmin bool) (User, error) {
	name, err := ValidateUsername(username)
	if err != nil {
		return User{}, err
	}
	if err := ValidatePassword(password); err != nil {
		return User{}, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return User{}, fmt.Errorf("生成密码哈希: %w", err)
	}
	user, err := s.store.createUser(ctx, name, strings.TrimSpace(displayName), string(hash), isAdmin)
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// CheckUpdateUser 在写审计前预检目标用户存在且满足更新规则
func (s *Service) CheckUpdateUser(ctx context.Context, actorID, targetID uuid.UUID, displayName string, isAdmin, isActive bool) error {
	existing, err := s.store.getUser(ctx, targetID)
	if err != nil {
		return err
	}
	_, err = validateUserUpdate(actorID, targetID, existing, strings.TrimSpace(displayName), isAdmin, isActive)
	return err
}

// UpdateUser 更新显示名、平台管理员与启用状态；禁止停用或降权自己
func (s *Service) UpdateUser(ctx context.Context, actorID, targetID uuid.UUID, displayName string, isAdmin, isActive bool) (User, error) {
	user, err := s.store.updateUser(ctx, actorID, targetID, strings.TrimSpace(displayName), isAdmin, isActive)
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// CheckResetPassword 在写审计前预检目标用户存在且为本地用户
func (s *Service) CheckResetPassword(ctx context.Context, id uuid.UUID) error {
	source, err := s.store.userSource(ctx, id)
	if err != nil {
		return err
	}
	return validateLocalSource(source)
}

// ResetPassword 校验密码后重置本地用户密码并删除其全部会话
func (s *Service) ResetPassword(ctx context.Context, id uuid.UUID, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return fmt.Errorf("生成密码哈希: %w", err)
	}
	if err := s.store.resetPassword(ctx, id, string(hash)); err != nil {
		return err
	}
	return nil
}

// validateUserUpdate 校验自我停用/降权与 LDAP 显示名规则，返回最终写入的显示名
func validateUserUpdate(actorID, targetID uuid.UUID, existing User, displayName string, isAdmin, isActive bool) (string, error) {
	if actorID == targetID && (!isAdmin || !isActive) {
		return "", fmt.Errorf("%w: 不能停用自己或取消自己的平台管理员", ErrInvalid)
	}
	// LDAP 用户显示名以 LDAP 为准；空串视为未修改，非空且不同则拒绝
	if existing.Source == "ldap" {
		if displayName == "" {
			return existing.DisplayName, nil
		}
		if displayName != existing.DisplayName {
			return "", fmt.Errorf("%w: LDAP 用户显示名由 LDAP 管理", ErrInvalid)
		}
	}
	return displayName, nil
}

// validateLocalSource 校验用户来源允许本地密码操作
func validateLocalSource(source string) error {
	if source != "local" {
		return fmt.Errorf("%w: 仅本地用户可以重置密码", ErrInvalid)
	}
	return nil
}

// rowScanner pgx.Row 与 pgx.Rows 共用的扫描接口
type rowScanner interface {
	Scan(dest ...any) error
}

// scanUser 按固定列序扫描用户并返回管理视图
func scanUser(row rowScanner) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Source,
		&u.IsPlatformAdmin, &u.IsActive, &u.CreatedAt)
	return u, err
}

// usernameExists 判断用户名是否已存在
func (s *PGStore) usernameExists(ctx context.Context, username string) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`select exists(select 1 from users where username = $1)`, username,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询用户名: %w", err)
	}
	return exists, nil
}

// getUser 按主键查询用户，不存在返回 ErrNotFound
func (s *PGStore) getUser(ctx context.Context, id uuid.UUID) (User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx,
		`select id, username, display_name, source, is_platform_admin, is_active, created_at
		 from users where id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("查询用户: %w", err)
	}
	return u, nil
}

// userSource 查询用户来源，不存在返回 ErrNotFound
func (s *PGStore) userSource(ctx context.Context, id uuid.UUID) (string, error) {
	var source string
	err := s.pool.QueryRow(ctx, `select source from users where id = $1`, id).Scan(&source)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("查询用户: %w", err)
	}
	return source, nil
}

// listUsers 查询全部用户
func (s *PGStore) listUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`select id, username, display_name, source, is_platform_admin, is_active, created_at
		 from users order by username`)
	if err != nil {
		return nil, fmt.Errorf("查询用户: %w", err)
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Source,
			&u.IsPlatformAdmin, &u.IsActive, &u.CreatedAt); err != nil {
			return nil, fmt.Errorf("扫描用户: %w", err)
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// createUser 写入 source='local' 的用户并返回管理视图
func (s *PGStore) createUser(ctx context.Context, username, displayName, hash string, isAdmin bool) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx,
		`insert into users (username, display_name, source, password_hash, is_platform_admin, is_active)
		 values ($1, $2, 'local', $3, $4, true)
		 returning id, username, display_name, source, is_platform_admin, is_active, created_at`,
		username, displayName, hash, isAdmin,
	).Scan(&u.ID, &u.Username, &u.DisplayName, &u.Source,
		&u.IsPlatformAdmin, &u.IsActive, &u.CreatedAt)
	if err != nil {
		return User{}, mapErr("创建用户", err)
	}
	return u, nil
}

// updateUser 事务内更新用户；停用时同事务删除全部会话；LDAP 用户拒绝改显示名
func (s *PGStore) updateUser(ctx context.Context, actorID, targetID uuid.UUID, displayName string, isAdmin, isActive bool) (User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, fmt.Errorf("开启用户更新事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	existing, err := scanUser(tx.QueryRow(ctx,
		`select id, username, display_name, source, is_platform_admin, is_active, created_at
		 from users where id = $1 for update`, targetID))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("查询用户: %w", err)
	}

	displayName, err = validateUserUpdate(actorID, targetID, existing, displayName, isAdmin, isActive)
	if err != nil {
		return User{}, err
	}

	updated, err := scanUser(tx.QueryRow(ctx,
		`update users set display_name = $2, is_platform_admin = $3, is_active = $4
		 where id = $1
		 returning id, username, display_name, source, is_platform_admin, is_active, created_at`,
		targetID, displayName, isAdmin, isActive))
	if err != nil {
		return User{}, mapErr("更新用户", err)
	}
	if !isActive {
		if _, err := tx.Exec(ctx, `delete from sessions where user_id = $1`, targetID); err != nil {
			return User{}, fmt.Errorf("删除用户会话: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, fmt.Errorf("提交用户更新: %w", err)
	}
	return updated, nil
}

// resetPassword 仅允许本地用户重置密码，同事务更新哈希并删除全部会话
func (s *PGStore) resetPassword(ctx context.Context, id uuid.UUID, hash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启密码重置事务: %w", err)
	}
	defer tx.Rollback(ctx)

	var source string
	err = tx.QueryRow(ctx, `select source from users where id = $1 for update`, id).Scan(&source)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("查询用户: %w", err)
	}
	if err := validateLocalSource(source); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`update users set password_hash = $2 where id = $1`, id, hash,
	); err != nil {
		return mapErr("重置密码", err)
	}
	if _, err := tx.Exec(ctx, `delete from sessions where user_id = $1`, id); err != nil {
		return fmt.Errorf("删除用户会话: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交密码重置: %w", err)
	}
	return nil
}
