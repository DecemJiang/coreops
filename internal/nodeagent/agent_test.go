// 文件名: agent_test.go
// 描述: 控制节点 Agent 的端到端测试：注册换证、注册帧与心跳、断线重连、身份持久化
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/coreops/coreops/internal/tunnel"
)

// enrollBody 注册请求体，字段与中心接口一致
type enrollBody struct {
	Token           string `json:"token"`
	CSRPEM          string `json:"csr_pem"`
	EncPublicKeyPEM string `json:"enc_public_key_pem"`
	Version         string `json:"version"`
}

// testCA 测试用的自签 CA，同时签发中心服务端证书与节点客户端证书
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

// newTestCA 生成测试 CA
func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 CA 私钥: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CoreOps Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发测试 CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析测试 CA: %v", err)
	}
	return &testCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// pool 返回只信任测试 CA 的证书池
func (c *testCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// serverCert 签发中心 HTTPS 证书，含回环地址 SAN
func (c *testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成服务端私钥: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "coreops-center"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatalf("签发服务端证书: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("编码服务端私钥: %v", err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("组装服务端密钥对: %v", err)
	}
	return pair
}

// signNodeCSR 签发节点客户端证书
func (c *testCA) signNodeCSR(csr *x509.CertificateRequest, cn string) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
}

// fakeCenter 模拟中心：注册接口、隧道入口与帧记录
type fakeCenter struct {
	token string
	// nodeID 中心签发的节点标识
	nodeID string
	// clientCA 签发节点客户端证书，即注册响应中的 ca_pem
	clientCA *testCA
	// tlsCA 签发中心 HTTPS 证书，与 clientCA 独立，模拟运维自备证书
	tlsCA *testCA
	// dropFirst 为真时首个连接应答注册后立即断开
	dropFirst bool

	// serverURL 假中心地址，由构造器填入
	serverURL string

	mu        sync.Mutex
	enrolled  enrollBody
	enrollCSR *x509.CertificateRequest
	conns     int

	registerCh  chan string
	heartbeatCh chan tunnel.Envelope
	secondConn  chan time.Time
}

// newFakeCenter 启动带 TLS 的假中心；dropFirst 为真时首个连接应答注册后立即断开
func newFakeCenter(t *testing.T, token string, dropFirst bool) *fakeCenter {
	t.Helper()
	f := &fakeCenter{
		token:       token,
		nodeID:      "11111111-2222-3333-4444-555555555555",
		clientCA:    newTestCA(t),
		tlsCA:       newTestCA(t),
		dropFirst:   dropFirst,
		registerCh:  make(chan string, 8),
		heartbeatCh: make(chan tunnel.Envelope, 8),
		secondConn:  make(chan time.Time, 1),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/node/enroll", f.handleEnroll)
	mux.HandleFunc("GET /api/node/connect", f.handleConnect)

	server := httptest.NewUnstartedServer(mux)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{f.tlsCA.serverCert(t)},
		// 注册接口无证书，隧道接口要求出示可验证的客户端证书
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  f.clientCA.pool(),
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	f.serverURL = server.URL
	return f
}

// handleEnroll 校验令牌与 CSR，签回节点证书与 CA
func (f *fakeCenter) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req enrollBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Token != f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil {
		http.Error(w, "invalid csr", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "invalid csr", http.StatusBadRequest)
		return
	}
	der, err := f.clientCA.signNodeCSR(csr, f.nodeID)
	if err != nil {
		http.Error(w, "sign failed", http.StatusInternalServerError)
		return
	}

	f.mu.Lock()
	f.enrolled = req
	f.enrollCSR = csr
	f.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{
		"node_id":  f.nodeID,
		"cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ca_pem":   string(f.clientCA.pem),
	})
}

// handleConnect 校验客户端证书 CN 后升级为 WebSocket，记录注册与心跳帧
func (f *fakeCenter) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if cn := r.TLS.VerifiedChains[0][0].Subject.CommonName; cn != f.nodeID {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	f.mu.Lock()
	f.conns++
	n := f.conns
	f.mu.Unlock()
	if n == 2 {
		select {
		case f.secondConn <- time.Now():
		default:
		}
	}

	for {
		var env tunnel.Envelope
		if err := conn.ReadJSON(&env); err != nil {
			return
		}
		switch env.Type {
		case tunnel.TypeRegister:
			// 中心从 register 帧中读取版本，空版本也照常应答但测试会失败
			var payload struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(env.Payload, &payload)
			if err := conn.WriteJSON(tunnel.Envelope{Type: tunnel.TypeRegisterAck}); err != nil {
				return
			}
			select {
			case f.registerCh <- payload.Version:
			default:
			}
			if f.dropFirst && n == 1 {
				return // 模拟中心侧主动断开
			}
		case tunnel.TypeHeartbeat:
			select {
			case f.heartbeatCh <- env:
			default:
			}
		}
	}
}

// writeJSON 写出 JSON 响应
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// enrollConfig 构造首次启动的节点配置：预先写入中心 TLS 证书的信任锚
func (f *fakeCenter) enrollConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	caPath := filepath.Join(dir, "server-ca.crt")
	if err := os.WriteFile(caPath, f.tlsCA.pem, 0o644); err != nil {
		t.Fatalf("写入中心 CA: %v", err)
	}
	return Config{
		ServerURL: f.serverURL,
		Token:     f.token,
		CAFile:    caPath,
		DataDir:   dir,
		NodeName:  "node-test",
	}
}

// TestAgentRegistersAndHeartbeats 验证首启注册换证、注册帧、版本上报与心跳
func TestAgentRegistersAndHeartbeats(t *testing.T) {
	f := newFakeCenter(t, "enroll-token", false)
	cfg := f.enrollConfig(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- Run(ctx, cfg) }()

	var version string
	select {
	case version = <-f.registerCh:
	case <-time.After(5 * time.Second):
		t.Fatal("未在 5s 内收到 register 帧")
	}
	if version != Version {
		t.Fatalf("register 帧版本 = %q, 期望 %q", version, Version)
	}
	select {
	case <-f.heartbeatCh:
	case <-time.After(5 * time.Second):
		t.Fatal("未在 5s 内收到 heartbeat 帧")
	}

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run 返回错误: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("上下文取消后 Run 未退出")
	}

	f.mu.Lock()
	enrolled := f.enrolled
	csr := f.enrollCSR
	f.mu.Unlock()

	if enrolled.Token != "enroll-token" {
		t.Fatalf("注册令牌 = %q, 期望 enroll-token", enrolled.Token)
	}
	if enrolled.Version == "" {
		t.Fatal("注册请求未上报版本")
	}
	if len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 {
		t.Fatalf("CSR 不应携带名称: dns=%v ip=%v", csr.DNSNames, csr.IPAddresses)
	}

	block, _ := pem.Decode([]byte(enrolled.EncPublicKeyPEM))
	if block == nil {
		t.Fatal("上报的公钥不是合法 PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("解析上报公钥: %v", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("上报公钥类型 = %T, 期望 RSA", pub)
	}
	if rsaPub.Size() != 384 {
		t.Fatalf("上报公钥长度 = %d 字节, 期望 RSA-3072 的 384", rsaPub.Size())
	}

	// 换证后身份文件必须落盘
	for _, name := range []string{"node.crt", "node.key", "enc.key", "ca.crt"} {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, name)); err != nil {
			t.Fatalf("%s 未落盘: %v", name, err)
		}
	}

	// 信任锚必须保持运维预置的内容；注册响应 CA 只作为参考文件保存
	trust, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		t.Fatalf("读取信任锚: %v", err)
	}
	if string(trust) != string(f.tlsCA.pem) {
		t.Fatal("注册响应覆盖了中心 TLS 信任锚")
	}
	refCA, err := os.ReadFile(filepath.Join(cfg.DataDir, "ca.crt"))
	if err != nil {
		t.Fatalf("读取参考 CA: %v", err)
	}
	if string(refCA) != string(f.clientCA.pem) {
		t.Fatal("ca.crt 应保存注册响应中的节点客户端 CA")
	}
}

// TestAgentRetriesAfterDisconnect 验证服务端主动断开后客户端在 2s 内重连并重新注册
func TestAgentRetriesAfterDisconnect(t *testing.T) {
	f := newFakeCenter(t, "enroll-token", true)
	cfg := f.enrollConfig(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- Run(ctx, cfg) }()

	select {
	case <-f.registerCh:
	case <-time.After(5 * time.Second):
		t.Fatal("首次连接未收到 register 帧")
	}
	select {
	case <-f.secondConn:
	case <-time.After(2 * time.Second):
		t.Fatal("服务端断开后 2s 内未重连")
	}

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run 返回错误: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("上下文取消后 Run 未退出")
	}
}

// TestAgentUsesPreseededDefaultCA 验证默认路径 <DataDir>/ca.crt 预置后可用，且不被注册响应覆盖
func TestAgentUsesPreseededDefaultCA(t *testing.T) {
	f := newFakeCenter(t, "enroll-token", false)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), f.tlsCA.pem, 0o644); err != nil {
		t.Fatalf("预置 ca.crt: %v", err)
	}
	cfg := Config{ServerURL: f.serverURL, Token: f.token, DataDir: dir, NodeName: "node-test"}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- Run(ctx, cfg) }()

	select {
	case <-f.registerCh:
	case <-time.After(5 * time.Second):
		t.Fatal("预置默认 CA 后未完成注册连接")
	}
	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run 返回错误: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("上下文取消后 Run 未退出")
	}

	trust, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatalf("读取 ca.crt: %v", err)
	}
	if string(trust) != string(f.tlsCA.pem) {
		t.Fatal("默认信任锚被注册响应覆盖")
	}
}

// TestAgentFailsWithoutTrustAnchor 验证未配置信任锚且中心证书不受系统信任时明确失败
func TestAgentFailsWithoutTrustAnchor(t *testing.T) {
	f := newFakeCenter(t, "enroll-token", false)
	// 不提供 CAFile：假中心证书由测试 CA 签发，不在系统根证书中
	cfg := Config{
		ServerURL: f.serverURL,
		Token:     f.token,
		DataDir:   t.TempDir(),
		NodeName:  "node-test",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := Run(ctx, cfg)
	if err == nil {
		t.Fatal("无可信中心证书时应失败，而不是静默成功")
	}
	if !strings.Contains(err.Error(), "节点首次注册") || !strings.Contains(err.Error(), "x509") {
		t.Fatalf("错误信息未说明证书校验失败: %v", err)
	}
}

// TestEnrollFailsWhenExplicitCAFileMissing 验证显式配置的 CA 文件缺失时失败关闭，不回退系统根证书
func TestEnrollFailsWhenExplicitCAFileMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	err := Enroll(context.Background(), Config{
		ServerURL: "https://127.0.0.1:1",
		Token:     "secret-token",
		CAFile:    missing,
		DataDir:   t.TempDir(),
	})
	if err == nil {
		t.Fatal("显式配置的 CA 文件缺失时应失败")
	}
	if !strings.Contains(err.Error(), "中心 CA 文件") || !strings.Contains(err.Error(), missing) {
		t.Fatalf("错误信息未指明缺失的 CA 文件: %v", err)
	}
}

// TestEnrollRejectsPlaintextCenter 验证明文中心地址在发出注册令牌前被拒绝
func TestEnrollRejectsPlaintextCenter(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	err := Enroll(context.Background(), Config{
		ServerURL: srv.URL,
		Token:     "secret-token",
		DataDir:   t.TempDir(),
	})
	if err == nil {
		t.Fatal("明文中心地址应被拒绝")
	}
	if !strings.Contains(err.Error(), "https") {
		t.Fatalf("错误信息未提示必须使用 https: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("拒绝前已向中心发出 %d 个请求", hits.Load())
	}
}

// TestConnectURLKeepsBasePath 验证隧道地址保留中心地址中的路径前缀并拒绝明文协议
func TestConnectURLKeepsBasePath(t *testing.T) {
	got, err := connectURL("https://center.example.com/ops")
	if err != nil {
		t.Fatalf("connectURL: %v", err)
	}
	want := "wss://center.example.com/ops/api/node/connect"
	if got != want {
		t.Fatalf("connectURL = %q, 期望 %q", got, want)
	}
	if _, err := connectURL("http://center.example.com"); err == nil {
		t.Fatal("明文中心地址应被拒绝")
	}
}

// TestEnsureIdentityIsStableAcrossRestarts 验证重复启动复用同一加密密钥与 TLS 私钥
func TestEnsureIdentityIsStableAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{DataDir: dir, NodeName: "node-test"}

	first, err := EnsureIdentity(cfg)
	if err != nil {
		t.Fatalf("首次 EnsureIdentity: %v", err)
	}
	firstKey, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("读取 node.key: %v", err)
	}

	second, err := EnsureIdentity(cfg)
	if err != nil {
		t.Fatalf("二次 EnsureIdentity: %v", err)
	}
	secondKey, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("二次读取 node.key: %v", err)
	}

	if first.E != second.E || first.N.Cmp(second.N) != 0 {
		t.Fatal("两次启动返回了不同的加密公钥")
	}
	if string(firstKey) != string(secondKey) {
		t.Fatal("两次启动生成了不同的 TLS 私钥")
	}
	if first.Size() != 384 {
		t.Fatalf("加密密钥长度 = %d 字节, 期望 384", first.Size())
	}
}
