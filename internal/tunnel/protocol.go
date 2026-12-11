// 文件名: protocol.go
// 描述: 节点隧道帧协议：消息类型常量与统一信封
// 作者: 江超欢
// 创建日期: 2026-12-11
package tunnel

import "encoding/json"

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

	TypeSFTPList        = "sftp_list"
	TypeSFTPDownload    = "sftp_download"
	TypeSFTPUpload      = "sftp_upload"
	TypeRecordingUpload = "recording_upload"
	TypeRecordingAck    = "recording_ack"

	TypeError = "error"
)

// Envelope 隧道帧；ID 用于请求/响应关联，SessionID 用于把终端帧路由到会话订阅者
// shortcut: terminal frames base64 in JSON, switch to binary framing if CPU/bandwidth becomes an issue
type Envelope struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	Seq       uint64          `json:"seq,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}
