// 文件名: protocol.go
// 描述: 节点隧道帧协议：消息类型常量与统一信封
// 作者: 江超欢
// 创建日期: 2026-12-11
package tunnel

import (
	"encoding/json"
	"time"
)

// 隧道消息类型
const (
	TypeRegister    = "register"
	TypeRegisterAck = "register_ack"
	TypeHeartbeat   = "heartbeat"

	TypeTerminalOpen   = "terminal_open"
	TypeTerminalOpened = "terminal_opened"
	TypeTerminalData   = "terminal_data"
	TypeTerminalResize = "terminal_resize"
	TypeTerminalClose  = "terminal_close"
	TypeTerminalExit   = "terminal_exit"

	TypeSFTPOpen          = "sftp_open"
	TypeSFTPClose         = "sftp_close"
	TypeSFTPList          = "sftp_list"
	TypeSFTPListResult    = "sftp_list_result"
	TypeSFTPDownload      = "sftp_download"
	TypeSFTPDownloadChunk = "sftp_download_chunk"
	TypeSFTPUpload        = "sftp_upload"
	TypeSFTPOK            = "sftp_ok"
	TypeSFTPError         = "sftp_error"
	TypeRecordingUpload   = "recording_upload"
	TypeRecordingAck      = "recording_ack"

	TypeCommandDispatch   = "command_dispatch"
	TypeCommandResult     = "command_result"
	TypeNodeUpgrade       = "node_upgrade"
	TypeNodeUpgradeResult = "node_upgrade_result"

	TypeError = "error"
)

// SFTP 分块与单文件上限；中心与节点共用
const (
	// SFTPChunkSize 单个下载/上传帧的数据上限
	SFTPChunkSize = 64 * 1024
	// SFTPMaxFileSize 单文件大小上限，超过按 413 拒绝
	SFTPMaxFileSize int64 = 200 << 20
)

// TerminalOpenPayload terminal_open 载荷；凭据只以密文下发
type TerminalOpenPayload struct {
	SessionID     string `json:"session_id"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	CiphertextB64 string `json:"ciphertext_b64"`
	HostKeyFP     string `json:"host_key_fp"`
	Cols          int    `json:"cols"`
	Rows          int    `json:"rows"`
}

// TerminalOpenedPayload terminal_opened 载荷，回传节点观察到的主机密钥指纹供中心 TOFU 固定
type TerminalOpenedPayload struct {
	ObservedHostKey string `json:"observed_host_key,omitempty"`
}

// SFTPOpenPayload sftp_open 载荷；凭据只以密文下发，与 terminal_open 一致
type SFTPOpenPayload struct {
	SessionID     string `json:"session_id"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	CiphertextB64 string `json:"ciphertext_b64"`
	HostKeyFP     string `json:"host_key_fp"`
}

// SFTPOKPayload sftp_ok 载荷；仅打开会话时携带观察到的指纹，上传等操作可为空
type SFTPOKPayload struct {
	ObservedHostKey string `json:"observed_host_key,omitempty"`
}

// SFTPEntry 目录项
type SFTPEntry struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	IsDir   bool      `json:"is_dir"`
	ModTime time.Time `json:"mod_time"`
}

// SFTPListRequest 列目录请求
type SFTPListRequest struct {
	Path string `json:"path"`
}

// SFTPListResult 列目录结果
type SFTPListResult struct {
	Entries []SFTPEntry `json:"entries"`
}

// SFTPDownloadRequest 下载分块请求
type SFTPDownloadRequest struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	MaxLen int    `json:"max_len"`
}

// SFTPDownloadChunk 下载分块响应；Size 为文件总大小，中心据此在写响应前判定 200MB 限制
type SFTPDownloadChunk struct {
	DataB64 string `json:"data_b64"`
	EOF     bool   `json:"eof"`
	Size    int64  `json:"size"`
}

// SFTPUploadRequest 上传分块请求；Last 为真时节点把临时文件重命名为目标
type SFTPUploadRequest struct {
	Path    string `json:"path"`
	Offset  int64  `json:"offset"`
	DataB64 string `json:"data_b64"`
	Last    bool   `json:"last"`
}

// SFTPErrorPayload 节点 SFTP 错误载荷
type SFTPErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// FileSpec 文件分发条目；内容 base64 编码并附目标校验和
type FileSpec struct {
	Path    string `json:"path"`
	DataB64 string `json:"data_b64"`
	SHA256  string `json:"sha256"`
}

// BackupEntry 文件分发前的备份清单条目
type BackupEntry struct {
	Dest   string `json:"dest"`
	Backup string `json:"backup"`
	SHA256 string `json:"sha256"`
}

// CommandDispatch command_dispatch 载荷；凭据只以密文下发，命令/脚本/文件按 kind 取用
// shortcut: command output base64 in JSON, switch to binary framing if CPU/bandwidth becomes an issue
type CommandDispatch struct {
	TaskID        string     `json:"task_id"`
	HostID        string     `json:"host_id"`
	Kind          string     `json:"kind"`
	Address       string     `json:"address"`
	Port          int        `json:"port"`
	Username      string     `json:"username"`
	CiphertextB64 string     `json:"ciphertext_b64"`
	HostKeyFP     string     `json:"host_key_fp"`
	Command       string     `json:"command,omitempty"`
	ScriptB64     string     `json:"script_b64,omitempty"`
	Files         []FileSpec `json:"files,omitempty"`
	Backup        bool       `json:"backup"`
	// Backups 回滚任务的逐文件备份清单，仅 kind=rollback 使用
	Backups    []BackupEntry `json:"backups,omitempty"`
	TimeoutSec int           `json:"timeout_sec"`
}

// CommandResult command_result 载荷；输出 base64 编码，backup 为本次文件分发的备份清单
type CommandResult struct {
	TaskID          string        `json:"task_id"`
	HostID          string        `json:"host_id"`
	Status          string        `json:"status"`
	ExitCode        int           `json:"exit_code"`
	StdoutB64       string        `json:"stdout_b64"`
	StderrB64       string        `json:"stderr_b64"`
	Truncated       bool          `json:"truncated"`
	Error           string        `json:"error"`
	Backup          []BackupEntry `json:"backup,omitempty"`
	ObservedHostKey string        `json:"observed_host_key,omitempty"`
	DurationMS      int64         `json:"duration_ms"`
}

// UpgradeDispatch node_upgrade 载荷；节点据此下载并校验升级包
type UpgradeDispatch struct {
	TaskID       string `json:"task_id"`
	NodeID       string `json:"node_id"`
	Version      string `json:"version"`
	PackageID    string `json:"package_id"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	DownloadPath string `json:"download_path"`
}

// UpgradeResult node_upgrade_result 载荷
type UpgradeResult struct {
	TaskID        string `json:"task_id"`
	NodeID        string `json:"node_id"`
	Status        string `json:"status"`
	VersionBefore string `json:"version_before"`
	Error         string `json:"error"`
}

// Envelope 隧道帧；ID 用于请求/响应关联，SessionID 用于把终端帧路由到会话订阅者
// shortcut: terminal frames base64 in JSON, switch to binary framing if CPU/bandwidth becomes an issue
type Envelope struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	Seq       uint64          `json:"seq,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}
