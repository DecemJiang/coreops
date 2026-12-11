// 文件名: sessions.go
// 描述: 终端会话元信息的 PostgreSQL 存储实现
// 作者: 江超欢
// 创建日期: 2026-12-11
package terminal

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Session 一次终端会话的元信息；不含任何终端内容或凭据
type Session struct {
	// ID 会话 ID，同时作为隧道帧的 session_id
	ID uuid.UUID
	// UserID 发起用户
	UserID uuid.UUID
	// HostID 目标主机
	HostID uuid.UUID
	// NodeID 主机所属控制节点
	NodeID uuid.UUID
	// AccountAlias 使用的主机账户别名
	AccountAlias string
	// Cols 终端列数
	Cols int
	// Rows 终端行数
	Rows int
}

// PGSessions 基于 PostgreSQL 的终端会话存储
type PGSessions struct {
	pool *pgxpool.Pool
}

// NewPGSessions 构造终端会话存储
func NewPGSessions(pool *pgxpool.Pool) *PGSessions {
	return &PGSessions{pool: pool}
}

// Start 写入一条 active 会话；会话 ID 由网关预生成，便于审计与隧道帧复用
func (s *PGSessions) Start(ctx context.Context, sess Session) error {
	_, err := s.pool.Exec(ctx,
		`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, status)
		 values ($1, $2, $3, $4, $5, $6, $7, $8, 'active')`,
		sess.ID, sess.UserID, sess.HostID, sess.NodeID, sess.AccountAlias, sess.Cols, sess.Rows, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("写入终端会话: %w", err)
	}
	return nil
}

// Finish 结束会话并记录结束时间；只有首次调用生效，重复结束不会覆盖状态
func (s *PGSessions) Finish(ctx context.Context, id uuid.UUID, status string) error {
	_, err := s.pool.Exec(ctx,
		`update terminal_sessions set status = $2, ended_at = now()
		 where id = $1 and ended_at is null`, id, status,
	)
	if err != nil {
		return fmt.Errorf("结束终端会话: %w", err)
	}
	return nil
}
