// 文件名: upload.go
// 描述: 中心侧录像分块接收：按 seq 组装、校验会话归属、落 Storage 并写 recordings 行
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UploadSink 接收节点上报的录像分块并落库
type UploadSink struct {
	pool  *pgxpool.Pool
	store Storage
	asm   *Assembler
}

// NewUploadSink 构造录像接收器；tmpDir 存放组装中的临时分块
func NewUploadSink(pool *pgxpool.Pool, store Storage, tmpDir string) *UploadSink {
	return &UploadSink{pool: pool, store: store, asm: NewAssembler(tmpDir)}
}

// Upload 处理一个分块；分块未集齐时返回 nil 以便中心立即 ack，集齐后写存储与录像行
func (s *UploadSink) Upload(ctx context.Context, nodeID uuid.UUID, sessionID string, seq uint64, last bool, data []byte) error {
	// 会话 ID 来自节点帧，先生成规范 UUID 再拼路径，杜绝穿越
	id, err := uuid.Parse(sessionID)
	if err != nil {
		return fmt.Errorf("非法录像会话 ID: %w", err)
	}
	path, done, err := s.asm.Chunk(id.String(), seq, last, data)
	if err != nil || !done {
		return err
	}
	// 组装文件无论成败都不保留，节点失败重传时会重新组装
	defer os.Remove(path)

	startedAt, err := s.ownedSession(ctx, id, nodeID)
	if err != nil {
		return err
	}

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("读取录像大小: %w", err)
	}
	// 对象 key 用会话开始时间，重传时覆盖同一个 key，避免跨月产生重复文件
	key := objectKey(id, startedAt)
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开组装录像: %w", err)
	}
	defer f.Close()
	if err := s.store.Put(ctx, key, f); err != nil {
		return err
	}

	if _, err := s.pool.Exec(ctx,
		`insert into recordings (terminal_session_id, object_key, size_bytes, duration_ms)
		 select ts.id, $2, $3,
		   greatest(coalesce(extract(epoch from (coalesce(ts.ended_at, now()) - ts.started_at)) * 1000, 0), 0)::bigint
		 from terminal_sessions ts where ts.id = $1
		 on conflict (terminal_session_id) do update set
		   object_key = excluded.object_key, size_bytes = excluded.size_bytes, duration_ms = excluded.duration_ms`,
		id, key, info.Size(),
	); err != nil {
		return fmt.Errorf("写入录像元信息: %w", err)
	}
	return nil
}

// ownedSession 校验会话属于上报节点并返回会话开始时间，防止节点伪造他人会话的录像
func (s *UploadSink) ownedSession(ctx context.Context, id, nodeID uuid.UUID) (time.Time, error) {
	var startedAt time.Time
	err := s.pool.QueryRow(ctx,
		`select started_at from terminal_sessions where id = $1 and node_id = $2`,
		id, nodeID,
	).Scan(&startedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, fmt.Errorf("会话 %s 不属于节点 %s", id, nodeID)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("校验录像会话归属: %w", err)
	}
	return startedAt, nil
}

// objectKey 生成录像对象 key：recordings/<yyyy>/<mm>/<session_id>.cast
func objectKey(id uuid.UUID, at time.Time) string {
	at = at.UTC()
	return fmt.Sprintf("recordings/%04d/%02d/%s.cast", at.Year(), int(at.Month()), id)
}
