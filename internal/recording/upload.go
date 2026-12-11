// 文件名: upload.go
// 描述: 中心侧录像分块接收：按 seq 组装、校验会话归属、落 Storage 并写 recordings 行
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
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

	owned, err := s.ownedBy(ctx, id, nodeID)
	if err != nil {
		return err
	}
	if !owned {
		return fmt.Errorf("会话 %s 不属于节点 %s", id, nodeID)
	}

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("读取录像大小: %w", err)
	}
	key := objectKey(id, time.Now().UTC())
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
		 on conflict (object_key) do nothing`,
		id, key, info.Size(),
	); err != nil {
		return fmt.Errorf("写入录像元信息: %w", err)
	}
	return nil
}

// ownedBy 校验会话确实属于上报节点，防止节点伪造他人会话的录像
func (s *UploadSink) ownedBy(ctx context.Context, id, nodeID uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx,
		`select exists (select 1 from terminal_sessions where id = $1 and node_id = $2)`,
		id, nodeID,
	).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("校验录像会话归属: %w", err)
	}
	return ok, nil
}

// objectKey 生成录像对象 key：recordings/<yyyy>/<mm>/<session_id>.cast
func objectKey(id uuid.UUID, at time.Time) string {
	return fmt.Sprintf("recordings/%04d/%02d/%s.cast", at.Year(), int(at.Month()), id)
}
