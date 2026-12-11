// 文件名: audit_test.go
// 描述: 审计写入失败时敏感操作必须中止（fail closed）的集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
)

// TestSensitiveActionAbortsWhenAuditFails 校验审计写库失败时删除主机返回 500 且主机仍在
func TestSensitiveActionAbortsWhenAuditFails(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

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
