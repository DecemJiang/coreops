// 文件名: audit.go
// 描述: 审计哈希链服务：串行追加、fail closed 语义与整链校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Entry 一条审计记录；Detail 必须不含密码、token 或凭据密文
type Entry struct {
	ActorID    *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	Detail     any
}

// Service 审计服务，依赖连接池追加与校验哈希链
type Service struct {
	pool *pgxpool.Pool
}

// New 构造审计服务
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// zeroHash 首条记录的前置哈希，固定为 32 字节零
var zeroHash = make([]byte, sha256.Size)

// canonicalEntry 参与哈希的稳定 JSON 结构，字段顺序即 JSON 键序。
//
// 规范字节（供外部校验器复现）：
//
//	{"ts":"<UTC RFC3339Nano>","actor_id":<uuid 字符串或 null>,"action":"...","target_type":"...","target_id":"...","detail":<规范化 JSON>}
//
// ts 截断到微秒（与 timestamptz 精度一致）；detail 由 json.Marshal 生成，
// 对象键按字典序输出，读取时用 UseNumber 解码后重新序列化以消除 jsonb 的排版差异。
// 每条记录 hash = sha256(prev_hash || 上述规范字节)，prev_hash 取上一条的 hash。
type canonicalEntry struct {
	TS         string          `json:"ts"`
	ActorID    *string         `json:"actor_id"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Detail     json.RawMessage `json:"detail"`
}

// Log 在串行化事务中追加一条审计记录；任何失败都返回 err 供调用方中止操作
func (s *Service) Log(ctx context.Context, e Entry) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("审计服务不可用")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启审计事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	if err := s.LogTx(ctx, tx, e); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交审计记录: %w", err)
	}
	return nil
}

// LogTx 在调用方事务内追加一条审计记录，不提交事务
// 供需要把业务写入与审计放在同一事务的场景复用；调用方负责提交或回滚
func (s *Service) LogTx(ctx context.Context, tx pgx.Tx, e Entry) error {
	if s == nil {
		return fmt.Errorf("审计服务不可用")
	}

	detail, err := encodeDetail(e.Detail)
	if err != nil {
		return fmt.Errorf("序列化审计详情: %w", err)
	}
	ts := time.Now().UTC().Truncate(time.Microsecond)
	canonical, err := canonicalBytes(ts, e.ActorID, e.Action, e.TargetType, e.TargetID, detail)
	if err != nil {
		return fmt.Errorf("序列化审计记录: %w", err)
	}

	// EXCLUSIVE 锁串行化并发写入，避免读到同一前置哈希而分叉；不影响普通读取
	if _, err := tx.Exec(ctx, `LOCK TABLE audit_logs IN EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("锁定审计表: %w", err)
	}

	var prev []byte
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if errors.Is(err, pgx.ErrNoRows) {
		prev = zeroHash
	} else if err != nil {
		return fmt.Errorf("读取上一条审计哈希: %w", err)
	}

	sum := sha256.Sum256(append(append([]byte{}, prev...), canonical...))
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_logs (ts, actor_id, action, target_type, target_id, detail, prev_hash, hash)
		 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
		ts, e.ActorID, e.Action, e.TargetType, e.TargetID, detail, prev, sum[:],
	); err != nil {
		return fmt.Errorf("写入审计记录: %w", err)
	}
	return nil
}

// Verify 按 id 顺序重算整链，返回第一条损坏记录的 id
func (s *Service) Verify(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("审计服务不可用")
	}

	rows, err := s.pool.Query(ctx,
		`SELECT id, ts, actor_id, action, target_type, target_id, detail, prev_hash, hash
		 FROM audit_logs ORDER BY id`)
	if err != nil {
		return fmt.Errorf("查询审计记录: %w", err)
	}
	defer rows.Close()

	prev := zeroHash
	for rows.Next() {
		var (
			id         int64
			ts         time.Time
			actor      *uuid.UUID
			action     string
			targetType string
			targetID   string
			detail     []byte
			gotPrev    []byte
			gotHash    []byte
		)
		if err := rows.Scan(&id, &ts, &actor, &action, &targetType, &targetID,
			&detail, &gotPrev, &gotHash); err != nil {
			return fmt.Errorf("扫描审计记录: %w", err)
		}
		if !bytes.Equal(gotPrev, prev) {
			return fmt.Errorf("审计链校验失败: 第 %d 条记录 prev_hash 不匹配", id)
		}
		normalized, err := normalizeDetail(detail)
		if err != nil {
			return fmt.Errorf("审计链校验失败: 第 %d 条记录 detail 非法: %w", id, err)
		}
		canonical, err := canonicalBytes(ts, actor, action, targetType, targetID, normalized)
		if err != nil {
			return fmt.Errorf("审计链校验失败: 第 %d 条记录序列化失败: %w", id, err)
		}
		sum := sha256.Sum256(append(append([]byte{}, prev...), canonical...))
		if !bytes.Equal(sum[:], gotHash) {
			return fmt.Errorf("审计链校验失败: 第 %d 条记录 hash 不匹配", id)
		}
		prev = gotHash
	}
	return rows.Err()
}

// canonicalBytes 生成参与哈希的规范字节
func canonicalBytes(ts time.Time, actor *uuid.UUID, action, targetType, targetID string, detail json.RawMessage) ([]byte, error) {
	var actorID *string
	if actor != nil {
		s := actor.String()
		actorID = &s
	}
	return json.Marshal(canonicalEntry{
		TS:         ts.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		ActorID:    actorID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
	})
}

// encodeDetail 把任意 detail 编码为规范 JSON，nil 统一为空对象
func encodeDetail(detail any) (json.RawMessage, error) {
	if detail == nil {
		return json.RawMessage("{}"), nil
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return json.RawMessage("{}"), nil
	}
	// 与 Verify 使用同一规范化路径，保证写入与校验的哈希字节一致
	return normalizeDetail(raw)
}

// normalizeDetail 把数据库读出的 jsonb 规范化，UseNumber 保留数字原始写法
func normalizeDetail(raw []byte) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage("{}"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}
