// 文件名: store.go
// 描述: 管理模块的 PostgreSQL 存储、服务基座与错误定义
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// admin 领域错误，handler 按错误类型映射 HTTP 状态码
var (
	// ErrInvalid 入参校验失败或业务规则禁止
	ErrInvalid = errors.New("参数不合法")
	// ErrNotFound 资源不存在
	ErrNotFound = errors.New("资源不存在")
	// ErrConflict 唯一约束冲突
	ErrConflict = errors.New("资源已存在")
)

// PGStore 基于 PostgreSQL 的管理存储
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore 构造 PostgreSQL 管理存储
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

// Service 管理服务，负责入参校验并在信任边界统一错误语义
type Service struct {
	store *PGStore
}

// NewService 构造管理服务
func NewService(store *PGStore) *Service {
	return &Service{store: store}
}

// mapErr 把数据库约束错误映射为领域错误
func mapErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // 唯一约束冲突
			return fmt.Errorf("%s: %w", op, ErrConflict)
		case "23503", "23514", "22P02": // 外键、检查约束、非法文本表示
			return fmt.Errorf("%s: %w", op, ErrInvalid)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}
