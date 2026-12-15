// 文件名: pending.go
// 描述: 节点侧待重传录像的元数据记录与启动/重连后扫描重发
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/recording"
	"github.com/coreops/coreops/internal/tunnel"
)

// pendingRecording <DataDir>/rec/<session_id>.json 元数据；重发始终从 seq=1 完整重放
type pendingRecording struct {
	TerminalSessionID string    `json:"terminal_session_id"`
	LastSeq           uint64    `json:"last_seq"`
	FinishedAt        time.Time `json:"finished_at,omitempty"`
}

// enqueueRecording 在录制收尾后写 <session_id>.json 元数据，供隧道断开后重传
func (a *Agent) enqueueRecording(sessionID, path string) {
	if a.cfg.DataDir == "" || path == "" {
		return
	}
	// last_seq 仅用于诊断；重发按实际文件大小分块
	meta := pendingRecording{TerminalSessionID: sessionID, LastSeq: 1, FinishedAt: time.Now().UTC()}
	if info, err := os.Stat(path); err == nil {
		if chunks := (info.Size() + recording.UploadChunkSize - 1) / recording.UploadChunkSize; chunks > 0 {
			meta.LastSeq = uint64(chunks)
		}
	}
	data, err := json.Marshal(meta)
	if err != nil {
		log.Printf("节点终端 %s 编码待传录像元数据失败: %v", sessionID, err)
		return
	}
	metaPath := filepath.Join(filepath.Dir(path), sessionID+".json")
	if err := os.WriteFile(metaPath, data, 0o600); err != nil {
		log.Printf("节点终端 %s 写入待传录像元数据失败: %v", sessionID, err)
	}
}

// resumeRecordings 扫描 <DataDir>/rec/*.json，从 seq=1 整段重发对应 .cast；收到最后 ack 后删除两者
func (a *Agent) resumeRecordings(send func(tunnel.Envelope) error) {
	if a.cfg.DataDir == "" || send == nil {
		return
	}
	// 串行扫描，避免同一时刻多次重连并发重发
	a.recResumeMu.Lock()
	defer a.recResumeMu.Unlock()

	dir := filepath.Join(a.cfg.DataDir, "rec")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		metaPath := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			log.Printf("节点读取待传录像元数据 %s 失败: %v", metaPath, err)
			continue
		}
		var meta pendingRecording
		if err := json.Unmarshal(raw, &meta); err != nil {
			log.Printf("节点待传录像元数据 %s 非法: %v", metaPath, err)
			continue
		}
		// 会话 ID 会拼进路径，必须是规范 UUID
		id, err := uuid.Parse(meta.TerminalSessionID)
		if err != nil {
			log.Printf("节点待传录像元数据 %s 会话 ID 非法: %v", metaPath, err)
			continue
		}
		castPath := filepath.Join(dir, id.String()+".cast")
		if _, err := os.Stat(castPath); err != nil {
			log.Printf("节点待传录像 %s 缺少录像文件: %v", id, err)
			continue
		}
		a.uploadRecording(send, id.String(), castPath)
	}
}
