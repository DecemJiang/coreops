// 文件名: agent.go
// 描述: 控制节点 Agent 运行时：身份加载、WebSocket 注册、心跳与指数退避重连
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/tunnel"
)

// Version 节点版本号，注册时上报给中心，可通过 -ldflags -X 注入
var Version = "dev"

const (
	// heartbeatInterval 心跳间隔
	heartbeatInterval = 30 * time.Second
	// minBackoff 重连初始退避
	minBackoff = time.Second
	// maxBackoff 重连退避上限
	maxBackoff = 60 * time.Second
	// dialTimeout WebSocket 握手超时
	dialTimeout = 10 * time.Second
)

// Config 控制节点启动配置
type Config struct {
	// ServerURL 中心地址，如 https://center.example.com:8443
	ServerURL string
	// Token 一次性注册令牌，仅首次注册需要
	Token string
	// CAFile 中心 TLS 证书的信任锚路径，默认 <DataDir>/ca.crt。
	// 该文件只用于校验中心服务端证书；中心使用私有 CA 时须在首启前预置
	// （或由 COREOPS_NODE_CA_FILE 指定），否则按系统根证书校验。
	// 注册响应里的 CA 只签发节点客户端证书，不能作为服务端信任锚。
	CAFile string
	// CertFile 节点证书路径，默认 <DataDir>/node.crt
	CertFile string
	// KeyFile 节点 TLS 私钥路径，默认 <DataDir>/node.key
	KeyFile string
	// EncKeyFile 凭据解密私钥路径，默认 <DataDir>/enc.key
	EncKeyFile string
	// DataDir 身份文件目录
	DataDir string
	// NodeName 日志中标识本节点的名称
	NodeName string
	// BackupRetentionDays 文件分发备份保留天数，默认 7
	BackupRetentionDays int
}

// Agent 控制节点运行时
type Agent struct {
	cfg       Config
	encPriv   *rsa.PrivateKey
	tlsConfig *tls.Config

	// encOnce 保证凭据解密私钥只懒加载一次
	encOnce sync.Once
	// encErr 懒加载解密私钥的错误，加载成功后保持 nil
	encErr error

	// writeMu 串行化隧道写帧，避免心跳与后续任务响应并发写
	writeMu sync.Mutex

	// termMu 串行化终端会话表读写
	termMu sync.Mutex
	// termGen 隧道连接代号；换代后旧连接上迟到的打开结果会被丢弃
	termGen uint64
	// terminals 当前隧道连接上的终端会话，按 session_id 索引
	terminals map[string]*terminalSession

	// sftpMu 串行化 SFTP 会话表读写
	sftpMu sync.Mutex
	// sftpGen 隧道连接代号；换代后旧连接上迟到的打开结果会被丢弃
	sftpGen uint64
	// sftps 当前隧道连接上的 SFTP 会话，按 session_id 索引
	sftps map[string]*sftpSession

	// recAckMu 串行化录像分块 ack 等待表
	recAckMu sync.Mutex
	// recAcks 录像分块 ack 等待表，按上传帧 ID 索引
	recAcks map[string]chan struct{}
	// recResumeMu 串行化断线录像重传扫描，避免重连并发重发同一文件
	recResumeMu sync.Mutex

	// HandleFrame 处理注册控制帧之外的隧道帧；终端帧由 Agent 内部处理，其余从这里接入
	HandleFrame func(tunnel.Envelope)

	// executableFn 测试注入的当前可执行文件路径解析；为空时使用 os.Executable
	executableFn func() (string, error)
	// exitFn 测试注入的进程退出函数；为空时使用 os.Exit
	exitFn func(int)
}

// Run 加载（必要时注册）节点身份并阻塞维持与中心的隧道连接，直到 ctx 取消
func Run(ctx context.Context, cfg Config) error {
	if cfg.ServerURL == "" {
		return fmt.Errorf("中心地址不能为空")
	}
	// 启动时清理过期的孤儿录像，避免隧道断开后文件无限增长
	cleanupRecordings(cfg.DataDir, time.Now())
	// 启动时清理过期备份，失败只记日志不阻塞启动；之后每日随 run ctx 清理
	cleanupExpiredBackups(cfg.DataDir, cfg.BackupRetentionDays, time.Now())
	go backupCleanupLoop(ctx, cfg.DataDir, cfg.BackupRetentionDays)
	files := resolveIdentity(cfg)
	enc, err := EnsureIdentity(cfg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(files.cert); errors.Is(err, os.ErrNotExist) {
		if err := Enroll(ctx, cfg); err != nil {
			return fmt.Errorf("节点首次注册: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("检查节点证书: %w", err)
	}

	cert, err := tls.LoadX509KeyPair(files.cert, files.key)
	if err != nil {
		return fmt.Errorf("加载节点证书: %w", err)
	}
	// 中心证书的信任锚与注册时一致：配置的 CA 文件或系统根证书
	pool, err := trustPool(files.ca, cfg.CAFile != "")
	if err != nil {
		return fmt.Errorf("加载中心信任锚: %w", err)
	}

	a := &Agent{
		cfg:       cfg,
		encPriv:   enc,
		terminals: make(map[string]*terminalSession),
		sftps:     make(map[string]*sftpSession),
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS12,
		},
	}
	logNode(cfg, "启动，连接 %s", cfg.ServerURL)
	return a.run(ctx)
}

// run 维持连接循环，断线后按指数退避重试，ctx 取消时立即退出
func (a *Agent) run(ctx context.Context) error {
	backoff := minBackoff
	for {
		registered, err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if !registered {
			logNode(a.cfg, "连接中心失败: %v", err)
		} else {
			logNode(a.cfg, "与中心的连接断开: %v", err)
			// 注册成功过说明网络与凭据可用，下次立即重试
			backoff = minBackoff
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// session 建立一次隧道连接：发送 register，收到 register_ack 后开始心跳，读到连接结束返回
func (a *Agent) session(ctx context.Context) (registered bool, err error) {
	conn, err := a.dial(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	// 连接结束时关闭该连接上的全部终端，避免 shell 泄漏
	defer a.closeTerminals()
	// 连接结束时关闭该连接上的全部 SFTP 会话，避免连接泄漏
	defer a.closeSFTPs()
	// 新连接换代，清空上一连接遗留的会话表
	a.beginTerminals()
	a.beginSFTP()
	// ctx 取消时关闭连接，让阻塞的读循环尽快返回
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	payload, err := json.Marshal(map[string]string{"version": Version})
	if err != nil {
		return false, fmt.Errorf("编码注册帧: %w", err)
	}
	if err := a.send(conn, tunnel.Envelope{Type: tunnel.TypeRegister, Payload: payload}); err != nil {
		return false, err
	}

	// stopBeat 在本次连接结束时通知心跳协程退出
	stopBeat := make(chan struct{})
	defer close(stopBeat)

	for {
		var env tunnel.Envelope
		if err := conn.ReadJSON(&env); err != nil {
			return registered, fmt.Errorf("读取隧道帧: %w", err)
		}
		if env.Type == tunnel.TypeRegisterAck {
			if registered {
				continue
			}
			registered = true
			logNode(a.cfg, "注册成功，开始心跳")
			// 先补一次心跳，让中心立即刷新在线时间
			if err := a.send(conn, tunnel.Envelope{Type: tunnel.TypeHeartbeat}); err != nil {
				return registered, err
			}
			go a.heartbeat(conn, stopBeat)
			// 注册成功说明隧道可用，补传断线时保留的录像
			go a.resumeRecordings(func(env tunnel.Envelope) error { return a.send(conn, env) })
			continue
		}
		if isTerminalFrame(env.Type) {
			a.handleTerminal(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if isSFTPFrame(env.Type) {
			a.handleSFTP(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if env.Type == tunnel.TypeCommandDispatch {
			// 命令可能执行数分钟，放独立协程避免阻塞心跳与其他帧处理
			go a.handleCommand(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if env.Type == tunnel.TypeNodeUpgrade {
			// 升级包下载可能耗时数分钟，放独立协程避免阻塞心跳与读循环
			go a.handleUpgrade(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if env.Type == tunnel.TypeHostScan {
			// 扫描可能持续较久，放独立协程避免阻塞心跳与其他帧处理
			go a.handleHostScan(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if env.Type == tunnel.TypeHostCollect {
			// 采集需 SSH 连接与脚本执行，放独立协程避免阻塞心跳与其他帧处理
			go a.handleHostCollect(func(env tunnel.Envelope) error { return a.send(conn, env) }, env)
			continue
		}
		if env.Type == tunnel.TypeRecordingAck {
			a.handleRecordingAck(env.ID)
			continue
		}
		if a.HandleFrame != nil {
			a.HandleFrame(env)
		}
	}
}

// heartbeat 按固定间隔发送心跳，连接关闭或发送失败时退出
func (a *Agent) heartbeat(conn *websocket.Conn, stop <-chan struct{}) {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := a.send(conn, tunnel.Envelope{Type: tunnel.TypeHeartbeat}); err != nil {
				return
			}
		}
	}
}

// dial 用节点 mTLS 证书连接中心隧道入口
func (a *Agent) dial(ctx context.Context) (*websocket.Conn, error) {
	endpoint, err := connectURL(a.cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	dialer := &websocket.Dialer{
		TLSClientConfig:  a.tlsConfig.Clone(),
		HandshakeTimeout: dialTimeout,
	}
	conn, _, err := dialer.DialContext(ctx, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("连接中心隧道: %w", err)
	}
	return conn, nil
}

// send 串行写出一帧
func (a *Agent) send(conn *websocket.Conn, env tunnel.Envelope) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if err := conn.WriteJSON(env); err != nil {
		return fmt.Errorf("写隧道帧: %w", err)
	}
	return nil
}

// centerURL 拼接中心接口地址；只接受 https://，并按目标协议（https/wss）组装
// 保留 ServerURL 中已有的路径前缀，与注册接口的拼接方式保持一致
func centerURL(serverURL, scheme, path string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", fmt.Errorf("解析中心地址: %w", err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("中心地址必须使用 https://，当前为 %q", u.Scheme)
	}
	u.Scheme = scheme
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// connectURL 把中心 HTTPS 地址转换为隧道 WebSocket 地址；明文地址直接拒绝
func connectURL(serverURL string) (string, error) {
	return centerURL(serverURL, "wss", "/api/node/connect")
}

// logNode 打印带节点名的日志；不输出令牌与私钥
func logNode(cfg Config, format string, args ...any) {
	name := cfg.NodeName
	if name == "" {
		name = "coreops-node"
	}
	log.Printf("节点 %s: "+format, append([]any{name}, args...)...)
}
