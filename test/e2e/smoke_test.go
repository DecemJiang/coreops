// 文件名: smoke_test.go
// 描述: 端到端冒烟测试：登录、建站点/节点、拉起节点进程、建主机与账户、开终端、校验录像
// 作者: 江超欢
// 创建日期: 2026-12-11
package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// 测试中出现的固定常量
const (
	sshUser     = "e2e"
	sshPassword = "e2e-pass"
	sshPort     = 2222
	// marker 是命令执行后的输出，pty 回显的输入是 CORE""OPS-E2E-OK，两者不相等
	marker = "COREOPS-E2E-OK"
	// taskMarker 是批量命令 echo CORE""OPS-TASK-OK 执行后的输出 marker
	taskMarker = "COREOPS-TASK-OK"
)

// apiClient 带 Cookie 的 HTTP 客户端，TLS 信任冒烟环境的自签名 CA
type apiClient struct {
	base string
	http *http.Client
	jar  http.CookieJar
	tls  *tls.Config
}

// TestSmokeTerminalAndRecording 覆盖 M1 主链路；未设置 COREOPS_E2E_BASE_URL 时跳过
func TestSmokeTerminalAndRecording(t *testing.T) {
	baseURL := strings.TrimSuffix(os.Getenv("COREOPS_E2E_BASE_URL"), "/")
	if baseURL == "" {
		t.Skip("未设置 COREOPS_E2E_BASE_URL，跳过端到端冒烟")
	}
	nodeBin := os.Getenv("COREOPS_E2E_NODE_BIN")
	if nodeBin == "" {
		t.Skip("未设置 COREOPS_E2E_NODE_BIN，跳过端到端冒烟")
	}
	username := envOr("COREOPS_E2E_USER", "admin")
	password := envOr("COREOPS_E2E_PASS", "admin-pass")

	client := newAPIClient(t, baseURL, os.Getenv("COREOPS_E2E_CA_FILE"))
	client.login(t, username, password)

	siteID := client.ensureSite(t)
	nodeID, registrationToken := client.createNode(t, siteID)
	startNode(t, nodeBin, baseURL, registrationToken, os.Getenv("COREOPS_E2E_CA_FILE"), nodeID)
	client.waitNodeOnline(t, nodeID)

	hostID := client.createHost(t, nodeID)
	t.Cleanup(func() {
		// 主机删除受 terminal_sessions 外键约束，存在会话时会失败；清理失败不掩盖主链路结果
		if status, body := client.tryDeleteHost(hostID); status != http.StatusNoContent {
			t.Logf("cleanup skipped: host has session history (known FK limitation) host=%s status=%d body=%s", hostID, status, body)
		}
	})

	client.putAccount(t, hostID)
	sessionID := client.openTerminal(t, hostID)
	client.verifyRecording(t, sessionID)
}

// TestTask 覆盖 M2 真实批量命令：正确密码成功并含输出 marker，错密码失败；未设置环境变量时跳过
func TestTask(t *testing.T) {
	baseURL := strings.TrimSuffix(os.Getenv("COREOPS_E2E_BASE_URL"), "/")
	if baseURL == "" {
		t.Skip("未设置 COREOPS_E2E_BASE_URL，跳过端到端批量命令测试")
	}
	nodeBin := os.Getenv("COREOPS_E2E_NODE_BIN")
	if nodeBin == "" {
		t.Skip("未设置 COREOPS_E2E_NODE_BIN，跳过端到端批量命令测试")
	}
	username := envOr("COREOPS_E2E_USER", "admin")
	password := envOr("COREOPS_E2E_PASS", "admin-pass")
	caFile := os.Getenv("COREOPS_E2E_CA_FILE")

	client := newAPIClient(t, baseURL, caFile)
	client.login(t, username, password)

	siteID := client.ensureSite(t)
	nodeID, registrationToken := client.createNode(t, siteID)
	startNode(t, nodeBin, baseURL, registrationToken, caFile, nodeID)
	client.waitNodeOnline(t, nodeID)

	hostID := client.createHost(t, nodeID)
	t.Cleanup(func() {
		if status, body := client.tryDeleteHost(hostID); status != http.StatusNoContent {
			t.Logf("cleanup skipped: host=%s status=%d body=%s", hostID, status, body)
		}
	})

	// 正确密码：命令成功，stdout 含 marker
	client.putAccountWithPassword(t, hostID, sshPassword)
	taskID := client.createCommandTask(t, hostID, `echo CORE""OPS-TASK-OK`)
	target := client.waitTaskTargetTerminal(t, taskID, hostID)
	if target.Status != "succeeded" {
		t.Fatalf("正确密码目标状态 = %q，期望 succeeded，error=%q", target.Status, target.ErrorMessage)
	}
	output := client.taskOutput(t, taskID, hostID)
	if !strings.Contains(output.Stdout, taskMarker) {
		t.Fatalf("任务输出未包含 %q，实际 stdout=%q stderr=%q", taskMarker, output.Stdout, output.Stderr)
	}

	// 错密码：覆盖账户凭据后再次执行，目标应失败且有错误信息
	client.putAccountWithPassword(t, hostID, "wrong-password")
	taskID = client.createCommandTask(t, hostID, `echo CORE""OPS-TASK-OK`)
	target = client.waitTaskTargetTerminal(t, taskID, hostID)
	if target.Status != "failed" {
		t.Fatalf("错密码目标状态 = %q，期望 failed", target.Status)
	}
	if target.ErrorMessage == "" {
		t.Fatal("错密码失败目标应带非空错误信息")
	}
}

// taskDetailView e2e 使用的任务详情结构
type taskDetailView struct {
	ID      uuid.UUID        `json:"id"`
	Status  string           `json:"status"`
	Targets []taskTargetView `json:"targets"`
}

// taskTargetView e2e 使用的逐台目标结构
type taskTargetView struct {
	TargetID     uuid.UUID `json:"target_id"`
	Status       string    `json:"status"`
	ExitCode     *int      `json:"exit_code"`
	ErrorMessage string    `json:"error_message"`
}

// taskOutputView 单台目标输出
type taskOutputView struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

// createCommandTask 创建命令任务并返回任务 ID
func (c *apiClient) createCommandTask(t *testing.T, hostID uuid.UUID, command string) uuid.UUID {
	t.Helper()
	body := c.do(t, http.MethodPost, "/api/tasks", map[string]any{
		"kind":          "command",
		"target":        map[string]any{"host_ids": []uuid.UUID{hostID}},
		"command":       command,
		"account_alias": sshUser,
		"strategy":      map[string]any{"on_failure": "continue"},
	}, http.StatusCreated)
	var view taskDetailView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("解析创建任务响应: %v", err)
	}
	if view.ID == uuid.Nil {
		t.Fatalf("创建任务未返回 ID: %s", body)
	}
	return view.ID
}

// waitTaskTargetTerminal 轮询任务详情直到目标进入终态（最多 30s）
func (c *apiClient) waitTaskTargetTerminal(t *testing.T, taskID, hostID uuid.UUID) taskTargetView {
	t.Helper()
	var target taskTargetView
	waitFor(t, 30*time.Second, "任务目标进入终态", func() (bool, error) {
		body := c.do(t, http.MethodGet, "/api/tasks/"+taskID.String(), nil, http.StatusOK)
		var view taskDetailView
		if err := json.Unmarshal(body, &view); err != nil {
			return false, err
		}
		for _, tg := range view.Targets {
			if tg.TargetID != hostID {
				continue
			}
			if tg.Status == "pending" || tg.Status == "running" {
				return false, nil
			}
			target = tg
			return true, nil
		}
		return false, nil
	})
	t.Logf("任务 %s 目标 %s 终态=%s exit=%v error=%q", taskID, hostID, target.Status, target.ExitCode, target.ErrorMessage)
	return target
}

// taskOutput 查询单台目标输出
func (c *apiClient) taskOutput(t *testing.T, taskID, hostID uuid.UUID) taskOutputView {
	t.Helper()
	body := c.do(t, http.MethodGet, "/api/tasks/"+taskID.String()+"/targets/"+hostID.String()+"/output", nil, http.StatusOK)
	var view taskOutputView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("解析任务输出: %v", err)
	}
	return view
}

// newAPIClient 构造 HTTP 客户端；配置了 CA 文件则用它校验中心证书
func newAPIClient(t *testing.T, base, caFile string) *apiClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("创建 Cookie Jar: %v", err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		raw, err := os.ReadFile(caFile)
		if err != nil {
			t.Fatalf("读取 CA 文件 %s: %v", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			t.Fatalf("CA 文件 %s 无法解析", caFile)
		}
		tlsCfg.RootCAs = pool
	} else {
		// 冒烟环境常用自签名证书；未提供 CA 时跳过校验，仅限测试
		tlsCfg.InsecureSkipVerify = true
	}
	return &apiClient{
		base: base,
		jar:  jar,
		tls:  tlsCfg,
		http: &http.Client{
			Jar:     jar,
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		},
	}
}

// login 用初始管理员登录，拿到会话 Cookie
func (c *apiClient) login(t *testing.T, username, password string) {
	t.Helper()
	body := c.do(t, http.MethodPost, "/api/login", map[string]string{
		"username": username, "password": password,
	}, http.StatusOK)
	if !json.Valid(body) {
		t.Fatalf("登录响应不是 JSON: %s", body)
	}
}

// siteView 站点响应
type siteView struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// ensureSite 复用一个已有站点，没有时创建，避免重复运行产生站点名冲突
func (c *apiClient) ensureSite(t *testing.T) uuid.UUID {
	t.Helper()
	body := c.do(t, http.MethodGet, "/api/sites", nil, http.StatusOK)
	var sites []siteView
	if err := json.Unmarshal(body, &sites); err != nil {
		t.Fatalf("解析站点列表: %v", err)
	}
	if len(sites) > 0 {
		return sites[0].ID
	}
	body = c.do(t, http.MethodPost, "/api/sites", map[string]string{
		"name": "e2e", "description": "端到端冒烟",
	}, http.StatusCreated)
	var site siteView
	if err := json.Unmarshal(body, &site); err != nil {
		t.Fatalf("解析站点响应: %v", err)
	}
	return site.ID
}

// createNodeResponse 创建节点响应
type createNodeResponse struct {
	NodeID            uuid.UUID `json:"node_id"`
	RegistrationToken string    `json:"registration_token"`
}

// createNode 创建节点并返回一次性注册令牌
func (c *apiClient) createNode(t *testing.T, siteID uuid.UUID) (uuid.UUID, string) {
	t.Helper()
	name := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	body := c.do(t, http.MethodPost, "/api/nodes", map[string]any{
		"site_id": siteID, "name": name,
	}, http.StatusCreated)
	var resp createNodeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("解析创建节点响应: %v", err)
	}
	if resp.RegistrationToken == "" {
		t.Fatalf("创建节点未返回注册令牌: %s", body)
	}
	return resp.NodeID, resp.RegistrationToken
}

// startNode 以临时 DataDir 拉起节点进程，测试结束时杀掉
func startNode(t *testing.T, bin, baseURL, token, caFile string, nodeID uuid.UUID) {
	t.Helper()
	dataDir := t.TempDir()
	logPath := filepath.Join(dataDir, "node.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("创建节点日志文件: %v", err)
	}
	cmd := exec.Command(bin)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(),
		"COREOPS_NODE_SERVER_URL="+baseURL,
		"COREOPS_NODE_TOKEN="+token,
		"COREOPS_NODE_CA_FILE="+caFile,
		"COREOPS_DATA_DIR="+dataDir,
		"COREOPS_NODE_NAME="+nodeID.String(),
	)
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatalf("启动节点进程 %s: %v", bin, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			if raw, err := os.ReadFile(logPath); err == nil {
				t.Logf("节点日志:\n%s", raw)
			}
		}
	})
}

// nodeView 节点列表项
type nodeView struct {
	ID     uuid.UUID `json:"id"`
	Status string    `json:"status"`
}

// waitNodeOnline 轮询节点列表直到目标节点在线
func (c *apiClient) waitNodeOnline(t *testing.T, nodeID uuid.UUID) {
	t.Helper()
	waitFor(t, 30*time.Second, "节点上线", func() (bool, error) {
		body := c.do(t, http.MethodGet, "/api/nodes", nil, http.StatusOK)
		var nodes []nodeView
		if err := json.Unmarshal(body, &nodes); err != nil {
			return false, err
		}
		for _, n := range nodes {
			if n.ID == nodeID && n.Status == "online" {
				return true, nil
			}
		}
		return false, nil
	})
}

// hostView 主机响应
type hostView struct {
	ID uuid.UUID `json:"id"`
}

// createHost 创建指向本地测试 sshd 的主机
func (c *apiClient) createHost(t *testing.T, nodeID uuid.UUID) uuid.UUID {
	t.Helper()
	body := c.do(t, http.MethodPost, "/api/hosts", map[string]any{
		"node_id": nodeID,
		"name":    "e2e-sshd",
		"address": "127.0.0.1",
		"port":    sshPort,
		"os":      "linux",
		"tags":    map[string]string{"env": "e2e"},
	}, http.StatusCreated)
	var host hostView
	if err := json.Unmarshal(body, &host); err != nil {
		t.Fatalf("解析创建主机响应: %v", err)
	}
	return host.ID
}

// putAccount 用约定密码写入主机账户
func (c *apiClient) putAccount(t *testing.T, hostID uuid.UUID) {
	t.Helper()
	c.putAccountWithPassword(t, hostID, sshPassword)
}

// putAccountWithPassword 取节点公钥，RSA-OAEP-SHA256 加密密码后写入账户
func (c *apiClient) putAccountWithPassword(t *testing.T, hostID uuid.UUID, password string) {
	t.Helper()
	body := c.do(t, http.MethodGet, "/api/hosts/"+hostID.String()+"/node-public-key", nil, http.StatusOK)
	var keyResp struct {
		PEM string `json:"pem"`
	}
	if err := json.Unmarshal(body, &keyResp); err != nil {
		t.Fatalf("解析节点公钥响应: %v", err)
	}
	pub, err := parseRSAPublicKey(keyResp.PEM)
	if err != nil {
		t.Fatalf("解析节点公钥: %v", err)
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(password), nil)
	if err != nil {
		t.Fatalf("加密凭据: %v", err)
	}
	c.do(t, http.MethodPut, "/api/hosts/"+hostID.String()+"/accounts/"+sshUser, map[string]string{
		"alias":          sshUser,
		"username":       sshUser,
		"auth_type":      "password",
		"ciphertext_b64": base64.StdEncoding.EncodeToString(ciphertext),
	}, http.StatusNoContent)
}

// terminalMessage 浏览器/中心之间的终端帧
type terminalMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// terminalData 终端数据载荷，data 为 base64 明文
type terminalData struct {
	Data string `json:"data"`
}

// openTerminal 打开终端 WebSocket，执行 echo 后退出，返回会话 ID
func (c *apiClient) openTerminal(t *testing.T, hostID uuid.UUID) uuid.UUID {
	t.Helper()
	wsURL, err := terminalURL(c.base, hostID, sshUser)
	if err != nil {
		t.Fatalf("构造终端地址: %v", err)
	}
	dialer := &websocket.Dialer{
		Jar:              c.jar,
		TLSClientConfig:  c.tls,
		HandshakeTimeout: 15 * time.Second,
	}
	conn, resp, err := dialer.Dial(wsURL, nil)
	if err != nil {
		if resp != nil {
			t.Fatalf("连接终端 WebSocket 失败（status=%d）: %v", resp.StatusCode, err)
		}
		t.Fatalf("连接终端 WebSocket 失败: %v", err)
	}
	defer conn.Close()

	// 打开成功后，中心已写入 active 会话；先取到 ID 便于后续查录像
	sessionID := c.latestSession(t, hostID)

	// 输入用空引号拼接 marker，回显里不会出现完整 marker，只有 shell 执行后的输出才会
	input, err := json.Marshal(terminalData{
		Data: base64.StdEncoding.EncodeToString([]byte("echo CORE\"\"OPS-E2E-OK\nexit\n")),
	})
	if err != nil {
		t.Fatalf("编码终端输入: %v", err)
	}
	if err := conn.WriteJSON(terminalMessage{Type: "terminal_data", Payload: input}); err != nil {
		t.Fatalf("发送终端输入: %v", err)
	}

	var output strings.Builder
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		var msg terminalMessage
		if err := conn.ReadJSON(&msg); err != nil {
			// 节点在输出后关闭连接属正常；已收到 marker 就继续校验录像
			break
		}
		switch msg.Type {
		case "terminal_data":
			var data terminalData
			if err := json.Unmarshal(msg.Payload, &data); err == nil {
				raw, decErr := base64.StdEncoding.DecodeString(data.Data)
				if decErr == nil {
					output.Write(raw)
				}
			}
		case "error":
			t.Fatalf("终端返回错误帧: %s", msg.Payload)
		case "terminal_exit":
			deadline = time.Time{}
		}
		if strings.Contains(output.String(), marker) && deadline.IsZero() {
			break
		}
	}
	if !strings.Contains(output.String(), marker) {
		t.Fatalf("终端输出未包含 %q，实际输出:\n%s", marker, output.String())
	}
	t.Logf("终端输出:\n%s", output.String())
	return sessionID
}

// latestSession 返回该主机最近一次会话的 ID
func (c *apiClient) latestSession(t *testing.T, hostID uuid.UUID) uuid.UUID {
	t.Helper()
	var sessionID uuid.UUID
	waitFor(t, 10*time.Second, "会话落库", func() (bool, error) {
		body := c.do(t, http.MethodGet, "/api/sessions", nil, http.StatusOK)
		var sessions []sessionView
		if err := json.Unmarshal(body, &sessions); err != nil {
			return false, err
		}
		for _, s := range sessions {
			if s.HostID == hostID {
				sessionID = s.ID
				return true, nil
			}
		}
		return false, nil
	})
	return sessionID
}

// sessionView 会话列表项，只需要录像相关字段
type sessionView struct {
	ID        uuid.UUID  `json:"id"`
	HostID    uuid.UUID  `json:"host_id"`
	Status    string     `json:"status"`
	ObjectKey *string    `json:"object_key"`
	EndedAt   *time.Time `json:"ended_at"`
	SizeBytes *int64     `json:"size_bytes"`
}

// verifyRecording 等待录像上传完成并校验 asciicast v2 头部
func (c *apiClient) verifyRecording(t *testing.T, sessionID uuid.UUID) {
	t.Helper()
	waitFor(t, 30*time.Second, "录像上传", func() (bool, error) {
		body := c.do(t, http.MethodGet, "/api/sessions", nil, http.StatusOK)
		var sessions []sessionView
		if err := json.Unmarshal(body, &sessions); err != nil {
			return false, err
		}
		for _, s := range sessions {
			if s.ID == sessionID {
				return s.ObjectKey != nil, nil
			}
		}
		return false, nil
	})

	body := c.do(t, http.MethodGet, "/api/sessions/"+sessionID.String()+"/recording", nil, http.StatusOK)
	if len(body) == 0 {
		t.Fatal("录像内容为空")
	}
	firstLine, _, _ := bytes.Cut(body, []byte("\n"))
	var header struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(firstLine, &header); err != nil {
		t.Fatalf("录像首行不是 JSON: %v，内容: %s", err, firstLine)
	}
	if header.Version != 2 {
		t.Fatalf("录像不是 asciicast v2，首行: %s", firstLine)
	}
	t.Logf("录像校验通过，大小 %d 字节", len(body))
}

// tryDeleteHost 删除主机，返回状态码与响应体，供清理阶段记录结果
func (c *apiClient) tryDeleteHost(hostID uuid.UUID) (int, string) {
	req, err := http.NewRequest(http.MethodDelete, c.base+"/api/hosts/"+hostID.String(), nil)
	if err != nil {
		return 0, err.Error()
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// do 发送请求并断言状态码，返回响应体
func (c *apiClient) do(t *testing.T, method, path string, payload any, want int) []byte {
	t.Helper()
	var reader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("编码请求体: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, reader)
	if err != nil {
		t.Fatalf("构造请求 %s %s: %v", method, path, err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("请求 %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取响应 %s %s: %v", method, path, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s 返回 %d，期望 %d：%s", method, path, resp.StatusCode, want, body)
	}
	return body
}

// parseRSAPublicKey 解析 PEM 编码的 RSA 公钥
func parseRSAPublicKey(text string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, fmt.Errorf("公钥不是合法 PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("公钥不是 RSA")
	}
	return rsaKey, nil
}

// terminalURL 把中心地址转换为终端 WebSocket 地址
func terminalURL(base string, hostID uuid.UUID, alias string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("不支持的协议 %q", u.Scheme)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/api/hosts/" + hostID.String() + "/terminal"
	u.RawQuery = url.Values{"account": {alias}, "cols": {"80"}, "rows": {"24"}}.Encode()
	return u.String(), nil
}

// waitFor 轮询直到条件成立或超时；条件返回错误时立即失败
func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() (bool, error)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		ok, err := fn()
		if err != nil {
			t.Fatalf("等待%s: %v", desc, err)
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待%s超时（%s）", desc, timeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// envOr 读取环境变量，未设置或为空时返回默认值
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
