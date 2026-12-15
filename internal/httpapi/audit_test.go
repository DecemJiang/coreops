// 文件名: audit_test.go
// 描述: 审计写入失败时敏感操作必须中止（fail closed）的集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodes"
)

// TestSensitiveActionAbortsWhenAuditFails 校验审计写库失败时删除主机返回 500 且主机仍在
func TestSensitiveActionAbortsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "审计失败站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "审计失败节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "审计失败主机-" + suffix, Address: "10.10.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where id = $1`, host.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
	})

	// 用已关闭的连接池构造审计服务，使所有审计写入失败
	dead, err := db.Connect(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(dead)).Register(mux, sessions)

	rec := doJSON(mux, http.MethodDelete, "/api/hosts/"+host.ID.String(),
		newTestSession(t, sessions, adminID), "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("状态码 = %d, 期望 500，响应 %s", rec.Code, rec.Body.String())
	}
	if _, err := store.GetHost(ctx, host.ID); err != nil {
		t.Fatalf("审计失败时主机不应被删除: %v", err)
	}
}

// TestCreateHostAppendsAudit 校验成功建主机后恰好追加一条 host.create，target_id 为新主机 ID
func TestCreateHostAppendsAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "正向审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "正向审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	body := fmt.Sprintf(`{"node_id":%q,"name":"audit-host-%s","address":"10.11.0.1","port":22,"os":"linux"}`,
		node.ID.String(), suffix)
	rec := doJSON(mux, http.MethodPost, "/api/hosts", newTestSession(t, sessions, adminID), body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var created inventory.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析响应失败: %v，响应 %s", err, rec.Body.String())
	}

	var count int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host.create' and target_id = $1`,
		created.ID.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("host.create 审计条数 = %d, 期望 1（主机 %s）", count, created.ID)
	}
}

// TestSuccessfulWritesAppendAudit 表驱动校验各类成功写操作都追加了对应 action 的审计
func TestSuccessfulWritesAppendAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "表驱动审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "表驱动审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "表驱动审计主机-" + suffix, Address: "10.12.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	subjectID := insertTestUser(t, pool, false)

	domainName := "表驱动审计域-" + suffix
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id = $1`, host.ID)
		pool.Exec(b, `delete from nodes where site_id = $1`, site.ID)
		pool.Exec(b, `delete from business_domains where name = $1`, domainName)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	nodeCA, err := nodes.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	NewNodes(nodes.NewRegistry(pool, nodeCA, audit.New(pool)), nodeCA, store, audit.New(pool)).Register(mux, sessions)

	accountBody := fmt.Sprintf(`{"alias":"app","username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString([]byte("cipher")))
	cases := []struct {
		name   string
		action string
		method string
		path   string
		body   string
		status int
	}{
		{"建站点", "site.create", http.MethodPost, "/api/sites",
			fmt.Sprintf(`{"name":"表驱动新站点-%s"}`, suffix), http.StatusCreated},
		{"建节点", "node.create", http.MethodPost, "/api/nodes",
			fmt.Sprintf(`{"site_id":%q,"name":"表驱动新节点-%s"}`, site.ID.String(), suffix), http.StatusCreated},
		{"建业务域", "domain.create", http.MethodPost, "/api/domains",
			fmt.Sprintf(`{"name":%q}`, domainName), http.StatusCreated},
		{"建主机账户", "host_account.create", http.MethodPost,
			"/api/hosts/" + host.ID.String() + "/accounts", accountBody, http.StatusNoContent},
		{"建授权", "grant.create", http.MethodPost, "/api/grants",
			fmt.Sprintf(`{"subject_id":%q,"actions":["host:terminal"],"scope_type":"global"}`, subjectID.String()),
			http.StatusCreated},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSON(mux, tc.method, tc.path, cookie, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("状态码 = %d, 期望 %d，响应 %s", rec.Code, tc.status, rec.Body.String())
			}
			var count int
			if err := pool.QueryRow(ctx,
				`select count(*) from audit_logs where action = $1 and actor_id = $2`,
				tc.action, adminID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count == 0 {
				t.Fatalf("未找到 action = %q 的审计记录", tc.action)
			}
		})
	}
}

// TestMalformedWritesLeaveNoAudit 校验纯校验失败时不留下审计记录
func TestMalformedWritesLeaveNoAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "非法请求站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "非法请求节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "非法请求主机-" + suffix, Address: "10.13.0.1", Port: 22, OS: "linux",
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
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	countAudit := func() int {
		var n int
		if err := pool.QueryRow(ctx, `select count(*) from audit_logs where actor_id = $1`, adminID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := countAudit()

	badHost := fmt.Sprintf(`{"node_id":%q,"name":"bad","address":"","port":0}`, node.ID.String())
	if rec := doJSON(mux, http.MethodPost, "/api/hosts", cookie, badHost); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法主机状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	badAccount := fmt.Sprintf(`{"alias":"","username":"app","auth_type":"password","ciphertext_b64":%q}`,
		base64.StdEncoding.EncodeToString([]byte("cipher")))
	if rec := doJSON(mux, http.MethodPost, "/api/hosts/"+host.ID.String()+"/accounts", cookie, badAccount); rec.Code != http.StatusBadRequest {
		t.Fatalf("空别名账户状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "bad.csv", "wrong,header\n"); rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 CSV 状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	if after := countAudit(); after != before {
		t.Fatalf("非法请求新增了 %d 条审计, 期望 0", after-before)
	}
}
