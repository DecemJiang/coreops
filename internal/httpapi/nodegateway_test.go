// 文件名: nodegateway_test.go
// 描述: 节点隧道入口的测试：无客户端证书拒绝、按证书 CN 挂载 Peer
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodes"
	"github.com/coreops/coreops/internal/tunnel"
)

// stubNodeStatus 内存版节点状态与证书指纹查询
type stubNodeStatus struct {
	status string
	fp     string
	err    error
}

// NodeStatus 返回预置状态
func (s stubNodeStatus) NodeStatus(context.Context, uuid.UUID) (string, error) {
	return s.status, s.err
}

// CertFingerprint 返回预置证书指纹
func (s stubNodeStatus) CertFingerprint(context.Context, uuid.UUID) (string, error) {
	return s.fp, s.err
}

// SetCertFingerprint 内存桩不落库，直接成功
func (s stubNodeStatus) SetCertFingerprint(context.Context, uuid.UUID, string) error {
	return nil
}

// waitGatewayPeer 轮询等待节点挂载到 Hub
func waitGatewayPeer(t *testing.T, hub *tunnel.Hub, nodeID uuid.UUID) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := hub.Peer(nodeID); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("节点 %s 未挂载到 Hub", nodeID)
}

// clientCertFor 用节点 CA 为指定 CN 签发客户端证书
func clientCertFor(t *testing.T, ca *nodes.CA, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.SignCSR(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), cn)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestConnectRequiresClientCert 校验未携带客户端证书的连接返回 401
func TestConnectRequiresClientCert(t *testing.T) {
	mux := http.NewServeMux()
	NewNodeGateway(tunnel.NewHub(), stubNodeStatus{status: "online"}).Register(mux)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/api/node/connect")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("状态码 = %d, 期望 401", resp.StatusCode)
	}
}

// TestConnectRejectsNonUUIDSubjectCN 校验证书 CN 不是合法 UUID 时返回 401 而不 panic
func TestConnectRejectsNonUUIDSubjectCN(t *testing.T) {
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clientCert := clientCertFor(t, ca, "not-a-uuid")

	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	NewNodeGateway(hub, stubNodeStatus{status: "online"}).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{clientCert},
	}}
	conn, resp, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/api/node/connect", nil)
	if err == nil {
		conn.Close()
		t.Fatal("CN 非 UUID 时不应升级成功")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("状态码 = %v, 期望 401", resp)
	}
}

// TestConnectAttachesPeerFromClientCert 校验按证书 CN 挂载 Peer，忽略请求参数里的节点 ID
func TestConnectAttachesPeerFromClientCert(t *testing.T) {
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	nodeID := uuid.New()
	clientCert := clientCertFor(t, ca, nodeID.String())

	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	NewNodeGateway(hub, stubNodeStatus{status: "online"}).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{clientCert},
	}}
	// 请求参数里塞一个伪造节点 ID，服务端必须忽略它
	spoofed := uuid.New()
	conn, _, err := dialer.Dial(
		"wss"+strings.TrimPrefix(srv.URL, "https")+"/api/node/connect?node_id="+spoofed.String(), nil)
	if err != nil {
		t.Fatalf("连接: %v", err)
	}
	defer conn.Close()

	waitGatewayPeer(t, hub, nodeID)
	if _, ok := hub.Peer(spoofed); ok {
		t.Fatal("不应使用请求参数中的节点 ID")
	}
}

// TestConnectRejectsDisabledNode 集成：已禁用的节点即使证书有效也不能建立隧道
func TestConnectRejectsDisabledNode(t *testing.T) {
	ctx, pool := integrationPool(t)
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	site, err := store.CreateSite(ctx, "禁用节点站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "禁用节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	if _, err := pool.Exec(ctx, `update nodes set status = 'disabled' where id = $1`, node.ID); err != nil {
		t.Fatal(err)
	}

	clientCert := clientCertFor(t, ca, node.ID.String())
	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	NewNodeGateway(hub, nodes.NewRegistry(pool, ca, audit.New(pool))).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{clientCert},
	}}
	conn, resp, err := dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/api/node/connect", nil)
	if err == nil {
		conn.Close()
		t.Fatal("禁用节点不应升级成功")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("状态码 = %v, 期望 403", resp)
	}
	if _, ok := hub.Peer(node.ID); ok {
		t.Fatal("禁用节点不应挂载到 Hub")
	}
}

// setupGatewayNode 创建测试节点并返回站点、节点与 CA
func setupGatewayNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, namePrefix string) (inventory.Site, inventory.Node, *nodes.CA) {
	t.Helper()
	ca, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	site, err := store.CreateSite(ctx, namePrefix+"站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, namePrefix+"-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	return site, node, ca
}

// dialGateway 用给定客户端证书连接节点隧道入口
func dialGateway(t *testing.T, srv *httptest.Server, cert tls.Certificate) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
	}}
	return dialer.Dial("wss"+strings.TrimPrefix(srv.URL, "https")+"/api/node/connect", nil)
}

// TestNodeConnectRejectsFingerprintMismatch 校验证书指纹与库中不一致时返回 403 且不挂载
func TestNodeConnectRejectsFingerprintMismatch(t *testing.T) {
	ctx, pool := integrationPool(t)
	_, node, ca := setupGatewayNode(t, ctx, pool, "指纹不一致节点")
	if _, err := pool.Exec(ctx,
		`update nodes set cert_fingerprint = 'sha256:deadbeef' where id = $1`, node.ID); err != nil {
		t.Fatal(err)
	}

	clientCert := clientCertFor(t, ca, node.ID.String())
	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	NewNodeGateway(hub, nodes.NewRegistry(pool, ca, audit.New(pool))).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	conn, resp, err := dialGateway(t, srv, clientCert)
	if err == nil {
		conn.Close()
		t.Fatal("指纹不一致时不应升级成功")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("状态码 = %v, 期望 403", resp)
	}
	if _, ok := hub.Peer(node.ID); ok {
		t.Fatal("指纹不一致节点不应挂载到 Hub")
	}
}

// TestNodeConnectRecordsFingerprintWhenEmpty 校验库中指纹为空时握手成功并写回本次证书指纹
func TestNodeConnectRecordsFingerprintWhenEmpty(t *testing.T) {
	ctx, pool := integrationPool(t)
	_, node, ca := setupGatewayNode(t, ctx, pool, "指纹为空节点")
	if _, err := pool.Exec(ctx,
		`update nodes set cert_fingerprint = '' where id = $1`, node.ID); err != nil {
		t.Fatal(err)
	}

	clientCert := clientCertFor(t, ca, node.ID.String())
	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	NewNodeGateway(hub, nodes.NewRegistry(pool, ca, audit.New(pool))).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	conn, resp, err := dialGateway(t, srv, clientCert)
	if err != nil {
		t.Fatalf("连接: %v", err)
	}
	defer conn.Close()
	if resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("状态码 = %v, 期望 101", resp)
	}

	sum := sha256.Sum256(clientCert.Certificate[0])
	want := hex.EncodeToString(sum[:])
	var got string
	if err := pool.QueryRow(ctx,
		`select cert_fingerprint from nodes where id = $1`, node.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("cert_fingerprint = %q, 期望 %q", got, want)
	}
}

// TestNodeConnectRejectsWhenAuditFails 校验写回指纹时审计失败则返回 500 且不升级、不落库
func TestNodeConnectRejectsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	_, node, ca := setupGatewayNode(t, ctx, pool, "指纹审计失败节点")
	if _, err := pool.Exec(ctx,
		`update nodes set cert_fingerprint = '' where id = $1`, node.ID); err != nil {
		t.Fatal(err)
	}

	clientCert := clientCertFor(t, ca, node.ID.String())
	hub := tunnel.NewHub()
	mux := http.NewServeMux()
	// auditor 为 nil 模拟审计服务不可用，状态变更必须 fail closed
	NewNodeGateway(hub, nodes.NewRegistry(pool, ca, nil)).Register(mux)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{ClientCAs: ca.CertPool(), ClientAuth: tls.VerifyClientCertIfGiven}
	srv.StartTLS()
	defer srv.Close()

	conn, resp, err := dialGateway(t, srv, clientCert)
	if err == nil {
		conn.Close()
		t.Fatal("审计不可用时不应升级成功")
	}
	if resp == nil || resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("状态码 = %v, 期望 500", resp)
	}
	if _, ok := hub.Peer(node.ID); ok {
		t.Fatal("审计失败节点不应挂载到 Hub")
	}
	var got string
	if err := pool.QueryRow(ctx,
		`select cert_fingerprint from nodes where id = $1`, node.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("审计失败后 cert_fingerprint = %q, 期望为空", got)
	}
}
