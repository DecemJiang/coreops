// 文件名: assemble.go
// 描述: 录像分块组装器，按 seq 写固定偏移，乱序到达也能还原原始字节流
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// UploadChunkSize 节点录像分块大小；除尾块外每块都写满该长度
const UploadChunkSize = 64 * 1024

// assemblyIdleTimeout 未完成组装的分块空闲多久后清理；防止放弃上传时泄漏文件句柄
// shortcut: 未完成的分块上传为 best-effort，M1 仅按空闲时间清理，不保证跨隧道续传
const assemblyIdleTimeout = 10 * time.Minute

// Assembler 把同一会话的录像分块写进一个临时文件
type Assembler struct {
	dir string

	mu    sync.Mutex
	parts map[string]*partial
}

// partial 单个会话的组装中间状态
type partial struct {
	file     *os.File
	seen     map[uint64]bool
	lastSeq  uint64
	haveEnd  bool
	total    int64
	lastUsed time.Time
}

// NewAssembler 在 dir 下创建分块临时文件
func NewAssembler(dir string) *Assembler {
	return &Assembler{dir: dir, parts: make(map[string]*partial)}
}

// Chunk 写入一个分块；全部 seq（1..lastSeq）到齐后返回组装完成文件的路径。
// 各块按 (seq-1)*UploadChunkSize 写到固定偏移，因此到达顺序无关。
func (a *Assembler) Chunk(sessionID string, seq uint64, last bool, data []byte) (string, bool, error) {
	if seq == 0 {
		return "", false, fmt.Errorf("录像分块 seq 不能为 0")
	}
	// 会话 ID 会拼进临时文件名，拒绝分隔符与 .. 防止穿越
	if sessionID == "" || sessionID == "." || sessionID == ".." ||
		strings.ContainsAny(sessionID, `/\`) {
		return "", false, fmt.Errorf("非法录像会话 ID: %q", sessionID)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// 每次上传顺带清理超过空闲期的半成品，避免放弃的会话长期占用文件句柄
	now := time.Now()
	a.sweepLocked(now)

	part := a.parts[sessionID]
	if part == nil {
		if err := os.MkdirAll(a.dir, 0o750); err != nil {
			return "", false, fmt.Errorf("创建录像临时目录: %w", err)
		}
		f, err := os.CreateTemp(a.dir, sessionID+"-*.part")
		if err != nil {
			return "", false, fmt.Errorf("创建录像临时文件: %w", err)
		}
		part = &partial{file: f, seen: make(map[uint64]bool)}
		a.parts[sessionID] = part
	}
	part.lastUsed = now

	offset := int64(seq-1) * UploadChunkSize
	if _, err := part.file.WriteAt(data, offset); err != nil {
		return "", false, fmt.Errorf("写入录像分块: %w", err)
	}
	if !part.seen[seq] {
		part.seen[seq] = true
	}
	if last {
		if part.haveEnd {
			// 重复的尾块直接忽略，保留首次记录的总长度
			return "", false, nil
		}
		part.haveEnd = true
		part.lastSeq = seq
		part.total = offset + int64(len(data))
	}

	// 需要 1..lastSeq 全部到齐；seq 从 1 连续编号，计数相等即完整
	if !part.haveEnd || uint64(len(part.seen)) != part.lastSeq {
		return "", false, nil
	}

	if err := part.file.Truncate(part.total); err != nil {
		part.file.Close()
		delete(a.parts, sessionID)
		return "", false, fmt.Errorf("截断录像文件: %w", err)
	}
	path := part.file.Name()
	if err := part.file.Close(); err != nil {
		delete(a.parts, sessionID)
		return "", false, fmt.Errorf("关闭录像文件: %w", err)
	}
	delete(a.parts, sessionID)
	return filepath.Clean(path), true, nil
}

// Sweep 关闭并删除空闲超过 assemblyIdleTimeout 的半成品；供测试与外部定期清理调用
func (a *Assembler) Sweep(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sweepLocked(now)
}

// sweepLocked 在持有 mu 时按最后活跃时间清理半成品
func (a *Assembler) sweepLocked(now time.Time) {
	for sessionID, part := range a.parts {
		if now.Sub(part.lastUsed) <= assemblyIdleTimeout {
			continue
		}
		_ = part.file.Close()
		_ = os.Remove(part.file.Name())
		delete(a.parts, sessionID)
	}
}
