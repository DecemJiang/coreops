// 文件名: credentials_test.go
// 描述: 凭据链路 HTTP 接口测试：节点公钥下发与密文写入只存密文、不泄露明文
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// TestCredentialRoutesRequireAuth 校验未登录访问公钥与密文写入接口均返回 401
func TestCredentialRoutesRequireAuth(t *testing.T) {
	mux := http.NewServeMux()
	NewInventory(stubInventoryStore{}, nil).Register(mux, nil)

	hostID := uuid.New().String()
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/hosts/" + hostID + "/node-public-key"},
		{http.MethodGet, "/api/nodes/" + hostID + "/public-key"},
		{http.MethodPut, "/api/hosts/" + hostID + "/accounts/app"},
	}
	for _, tc := range cases {
		rec := doJSON(mux, tc.method, tc.path, nil, `{}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s 状态码 = %d, 期望 401", tc.method, tc.path, rec.Code)
		}
	}
}

// TestCredentialEndpointStoresCiphertextOnly 集成：
// PUT 写入的凭据必须原样落库，节点公钥接口原样返回 PEM，任何响应都不含明文
func TestCredentialEndpointStoresCiphertextOnly(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "凭据测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "凭据测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "凭据测试主机-" + suffix, Address: "10.14.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	// 节点注册后库里保存的公钥 PEM，接口必须逐字节返回
	publicKeyPEM := "-----BEGIN PUBLIC KEY-----\nZmFrZS1wdWJsaWMta2V5\n-----END PUBLIC KEY-----\n"
	if _, err := pool.Exec(ctx, `update nodes set enc_public_key = $2 where id = $1`, node.ID, publicKeyPEM); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	plaintext := "super-secret-密码"
	// 模拟浏览器输出：真实密文不会包含明文，这里用任意字节校验原样存取
	submitted := []byte{0x00, 0x01, 0xfe, 0xff, 'c', 't'}
	body := fmt.Sprintf(`{"username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString(submitted))
	rec := doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/accounts/app", cookie, body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT 状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plaintext) {
		t.Fatal("PUT 响应泄露了明文")
	}

	var stored []byte
	if err := pool.QueryRow(ctx,
		`select credential_ciphertext from host_accounts where host_id = $1 and alias = $2`,
		host.ID, "app").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(submitted) {
		t.Fatalf("落库密文 = %x, 期望 %x（不得解码或改写）", stored, submitted)
	}

	var auditCount int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host_account.create' and actor_id = $1`,
		adminID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount == 0 {
		t.Fatal("PUT 写入凭据未记录 host_account.create 审计")
	}

	// 账户列表只返回元信息，绝不包含明文或密文
	rec = doJSON(mux, http.MethodGet, "/api/hosts/"+host.ID.String()+"/accounts", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("账户列表状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), plaintext) {
		t.Fatal("账户列表泄露了明文")
	}

	// 节点公钥接口返回库中保存的 PEM 原文
	rec = doJSON(mux, http.MethodGet, "/api/hosts/"+host.ID.String()+"/node-public-key", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("公钥接口状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		PEM string `json:"pem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &keyResp); err != nil {
		t.Fatalf("解析公钥响应: %v", err)
	}
	if keyResp.PEM != publicKeyPEM {
		t.Fatalf("公钥 = %q, 期望 %q", keyResp.PEM, publicKeyPEM)
	}
}

// TestCredentialWritesRequireInventoryManage 集成：无授权用户不能读公钥或写凭据
func TestCredentialWritesRequireInventoryManage(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "凭据鉴权站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "凭据鉴权节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "凭据鉴权主机-" + suffix, Address: "10.14.1.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	userID := insertTestUser(t, pool, false)
	cookie := newTestSession(t, sessions, userID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	if rec := doJSON(mux, http.MethodGet, "/api/hosts/"+host.ID.String()+"/node-public-key", cookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("公钥接口状态码 = %d, 期望 403", rec.Code)
	}
	body := fmt.Sprintf(`{"username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString([]byte("ct")))
	if rec := doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/accounts/app", cookie, body); rec.Code != http.StatusForbidden {
		t.Fatalf("PUT 状态码 = %d, 期望 403", rec.Code)
	}
}

// TestAccountBodyRejectsOversizedAndInvalid 集成：
// 账户写入请求体不得超过 64 KiB（413），空密文/非法认证类型/空用户名返回 400 且不落库
func TestAccountBodyRejectsOversizedAndInvalid(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "账户校验站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "账户校验节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "账户校验主机-" + suffix, Address: "10.14.3.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	putPath := "/api/hosts/" + host.ID.String() + "/accounts/app"
	postPath := "/api/hosts/" + host.ID.String() + "/accounts"
	ct := base64.StdEncoding.EncodeToString([]byte("ct"))
	oversized := strings.Repeat("A", 70<<10)
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		status int
	}{
		{"PUT 超大请求体", http.MethodPut, putPath,
			fmt.Sprintf(`{"username":"app","auth_type":"password","ciphertext_b64":%q}`, oversized), http.StatusRequestEntityTooLarge},
		{"POST 超大请求体", http.MethodPost, postPath,
			fmt.Sprintf(`{"alias":"app","username":"app","auth_type":"password","ciphertext_b64":%q}`, oversized), http.StatusRequestEntityTooLarge},
		{"空密文", http.MethodPut, putPath,
			`{"username":"app","auth_type":"password","ciphertext_b64":""}`, http.StatusBadRequest},
		{"非法认证类型", http.MethodPut, putPath,
			fmt.Sprintf(`{"username":"app","auth_type":"token","ciphertext_b64":%q}`, ct), http.StatusBadRequest},
		{"密钥认证暂不支持", http.MethodPut, putPath,
			fmt.Sprintf(`{"username":"app","auth_type":"key","ciphertext_b64":%q}`, ct), http.StatusBadRequest},
		{"空用户名", http.MethodPost, postPath,
			fmt.Sprintf(`{"alias":"app","username":"","auth_type":"password","ciphertext_b64":%q}`, ct), http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if rec := doJSON(mux, tc.method, tc.path, cookie, tc.body); rec.Code != tc.status {
				t.Fatalf("状态码 = %d, 期望 %d，响应 %s", rec.Code, tc.status, rec.Body.String())
			}
		})
	}

	var stored int
	if err := pool.QueryRow(ctx,
		`select count(*) from host_accounts where host_id = $1`, host.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("被拒绝的请求落库了 %d 个账户", stored)
	}
}

// TestNodePublicKeyNotFoundWithoutKey 集成：节点尚未注册加密公钥时返回 404
func TestNodePublicKeyNotFoundWithoutKey(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "无公钥站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "无公钥节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "无公钥主机-" + suffix, Address: "10.14.2.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	if rec := doJSON(mux, http.MethodGet, "/api/hosts/"+host.ID.String()+"/node-public-key", cookie, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("无公钥状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestNodePublicKeyEndpoint 集成：
// 节点公钥接口对平台管理员返回 PEM，仅持 host 范围 inventory:manage 返回 403，不存在的节点返回 404
func TestNodePublicKeyEndpoint(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "节点公钥站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "节点公钥节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	publicKeyPEM := "-----BEGIN PUBLIC KEY-----\nZmFrZS1ub2RlLWtleQ==\n-----END PUBLIC KEY-----\n"
	if _, err := pool.Exec(ctx, `update nodes set enc_public_key = $2 where id = $1`, node.ID, publicKeyPEM); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewSessions(pool, time.Hour)
	adminCookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	rec := doJSON(mux, http.MethodGet, "/api/nodes/"+node.ID.String()+"/public-key", adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("平台管理员状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		PEM string `json:"pem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &keyResp); err != nil {
		t.Fatalf("解析公钥响应: %v", err)
	}
	if keyResp.PEM != publicKeyPEM {
		t.Fatalf("公钥 = %q, 期望 %q", keyResp.PEM, publicKeyPEM)
	}

	hostManagerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, hostManagerID, []rbac.Action{rbac.ActionInventoryManage}, "host", []uuid.UUID{uuid.New()})
	hostManagerCookie := newTestSession(t, sessions, hostManagerID)
	if rec := doJSON(mux, http.MethodGet, "/api/nodes/"+node.ID.String()+"/public-key", hostManagerCookie, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("host 范围授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	if rec := doJSON(mux, http.MethodGet, "/api/nodes/"+uuid.NewString()+"/public-key", adminCookie, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在节点状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}
}
