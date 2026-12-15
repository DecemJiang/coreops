// 文件名: sessions.go
// 描述: 数据库会话的创建、查询与删除，token 只以 SHA-256 存储
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Sessions 基于 PostgreSQL 的会话管理
type Sessions struct {
	pool *pgxpool.Pool
	ttl  time.Duration
}

// NewSessions 构造会话管理器
func NewSessions(pool *pgxpool.Pool, ttl time.Duration) *Sessions {
	return &Sessions{pool: pool, ttl: ttl}
}

// Create 为用户生成随机会话 token，返回明文 token，库中只存其 SHA-256
func (s *Sessions) Create(ctx context.Context, userID uuid.UUID) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("生成会话 token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	if _, err := s.pool.Exec(ctx,
		`insert into sessions (user_id, token_hash, expires_at) values ($1, $2, $3)`,
		userID, hashToken(token), time.Now().Add(s.ttl),
	); err != nil {
		return "", fmt.Errorf("写入会话: %w", err)
	}
	return token, nil
}

// Lookup 按 token 查询有效会话并返回对应用户
func (s *Sessions) Lookup(ctx context.Context, token string) (User, error) {
	var user User
	err := s.pool.QueryRow(ctx,
		`select u.id, u.username, u.display_name, u.source, u.is_platform_admin
		 from sessions s join users u on u.id = s.user_id
		 where s.token_hash = $1 and s.expires_at > now() and u.is_active`,
		hashToken(token),
	).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Source, &user.IsPlatformAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrSessionInvalid
	}
	if err != nil {
		return User{}, fmt.Errorf("查询会话: %w", err)
	}
	return user, nil
}

// Delete 删除指定 token 的会话，不存在时视为成功
func (s *Sessions) Delete(ctx context.Context, token string) error {
	if _, err := s.pool.Exec(ctx,
		`delete from sessions where token_hash = $1`, hashToken(token),
	); err != nil {
		return fmt.Errorf("删除会话: %w", err)
	}
	return nil
}

// hashToken 计算 token 的 SHA-256，库中只存哈希
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
