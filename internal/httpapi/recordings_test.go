// 文件名: recordings_test.go
// 描述: 会话录像接口的集成测试：属主、audit:view 持有者与无关用户三种授权结果
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/recording"
)

// TestRecordingEndpointAuthorization 校验录像回放只放行会话属主与 audit:view 持有者
func TestRecordingEndpointAuthorization(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	site, err := store.CreateSite(ctx, "录像站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "录像节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "录像主机-" + suffix, Address: "10.20.30.40", Port: 22, OS: "linux",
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

	ownerID := insertTestUser(t, pool, false)
	viewerID := insertTestUser(t, pool, false)
	strangerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, viewerID, []rbac.Action{rbac.ActionAuditView}, "global", nil)

	sessionID := uuid.New()
	cast := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hi\"]\n"
	key := fmt.Sprintf("recordings/2026/12/%s.cast", sessionID)
	storage := recording.NewLocalStorage(t.TempDir())
	if err := storage.Put(ctx, key, strings.NewReader(cast)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, ended_at, status)
		 values ($1, $2, $3, $4, 'app', 80, 24, now() - interval '1 minute', now(), 'closed')`,
		sessionID, ownerID, host.ID, node.ID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into recordings (terminal_session_id, object_key, size_bytes, duration_ms)
		 values ($1, $2, $3, 60000)`, sessionID, key, len(cast),
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from recordings where terminal_session_id = $1`, sessionID)
		pool.Exec(b, `delete from terminal_sessions where id = $1`, sessionID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewRecordings(pool, store, storage).Register(mux, sessions)
	path := "/api/sessions/" + sessionID.String() + "/recording"

	owner := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, ownerID), "")
	if owner.Code != http.StatusOK {
		t.Fatalf("属主状态码 = %d, 期望 200，响应 %s", owner.Code, owner.Body.String())
	}
	if ct := owner.Header().Get("Content-Type"); ct != "application/x-asciicast" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if owner.Body.String() != cast {
		t.Fatalf("属主响应 = %q, 期望 %q", owner.Body.String(), cast)
	}

	viewer := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, viewerID), "")
	if viewer.Code != http.StatusOK {
		t.Fatalf("audit:view 持有者状态码 = %d, 期望 200，响应 %s", viewer.Code, viewer.Body.String())
	}

	stranger := doJSON(mux, http.MethodGet, path, newTestSession(t, sessions, strangerID), "")
	if stranger.Code != http.StatusForbidden {
		t.Fatalf("无关用户状态码 = %d, 期望 403，响应 %s", stranger.Code, stranger.Body.String())
	}

	// 列表：属主只看到自己的会话；audit:view 持有者可看到该会话
	ownerList := doJSON(mux, http.MethodGet, "/api/sessions", newTestSession(t, sessions, ownerID), "")
	if ownerList.Code != http.StatusOK || !strings.Contains(ownerList.Body.String(), sessionID.String()) {
		t.Fatalf("属主列表 = %d %s", ownerList.Code, ownerList.Body.String())
	}
	strangerList := doJSON(mux, http.MethodGet, "/api/sessions", newTestSession(t, sessions, strangerID), "")
	if strings.Contains(strangerList.Body.String(), sessionID.String()) {
		t.Fatalf("无关用户的列表不应包含他人会话: %s", strangerList.Body.String())
	}
}

// TestScopedAuditViewListsOnlyScopedHosts 校验仅有 host 范围 audit:view 时只看到该主机的会话与回放
func TestScopedAuditViewListsOnlyScopedHosts(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	site, err := store.CreateSite(ctx, "范围审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "范围审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host1, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "审计主机1-" + suffix, Address: "10.20.30.41", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	host2, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "审计主机2-" + suffix, Address: "10.20.30.42", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id in ($1, $2)`, host1.ID, host2.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	ownerID := insertTestUser(t, pool, false)
	scopedID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, scopedID, []rbac.Action{rbac.ActionAuditView}, "host", []uuid.UUID{host1.ID})

	cast := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hi\"]\n"
	storage := recording.NewLocalStorage(t.TempDir())
	insertSession := func(hostID uuid.UUID) uuid.UUID {
		id := uuid.New()
		key := fmt.Sprintf("recordings/2026/12/%s.cast", id)
		if err := storage.Put(ctx, key, strings.NewReader(cast)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx,
			`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, ended_at, status)
			 values ($1, $2, $3, $4, 'app', 80, 24, now() - interval '1 minute', now(), 'closed')`,
			id, ownerID, hostID, node.ID,
		); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx,
			`insert into recordings (terminal_session_id, object_key, size_bytes, duration_ms)
			 values ($1, $2, $3, 60000)`, id, key, len(cast),
		); err != nil {
			t.Fatal(err)
		}
		return id
	}
	session1 := insertSession(host1.ID)
	session2 := insertSession(host2.ID)
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from recordings where terminal_session_id in ($1, $2)`, session1, session2)
		pool.Exec(b, `delete from terminal_sessions where id in ($1, $2)`, session1, session2)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewRecordings(pool, store, storage).Register(mux, sessions)
	cookie := newTestSession(t, sessions, scopedID)

	list := doJSON(mux, http.MethodGet, "/api/sessions", cookie, "")
	if list.Code != http.StatusOK {
		t.Fatalf("受限审计列表状态码 = %d，响应 %s", list.Code, list.Body.String())
	}
	body := list.Body.String()
	if !strings.Contains(body, session1.String()) {
		t.Fatalf("受限审计列表应包含范围内会话: %s", body)
	}
	if strings.Contains(body, session2.String()) {
		t.Fatalf("受限审计列表不应包含范围外会话: %s", body)
	}

	inScope := doJSON(mux, http.MethodGet, "/api/sessions/"+session1.String()+"/recording", cookie, "")
	if inScope.Code != http.StatusOK {
		t.Fatalf("范围内回放状态码 = %d，期望 200，响应 %s", inScope.Code, inScope.Body.String())
	}
	outScope := doJSON(mux, http.MethodGet, "/api/sessions/"+session2.String()+"/recording", cookie, "")
	if outScope.Code != http.StatusForbidden {
		t.Fatalf("范围外回放状态码 = %d，期望 403，响应 %s", outScope.Code, outScope.Body.String())
	}
}

// TestScopedAuditViewByTagAndDomain 校验 domain 与 tag 范围的 audit:view 同样按主机过滤
func TestScopedAuditViewByTagAndDomain(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	site, err := store.CreateSite(ctx, "标签审计站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "标签审计节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := store.CreateDomain(ctx, "标签审计域-"+suffix, &site.ID)
	if err != nil {
		t.Fatal(err)
	}
	tagged, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "标签主机-" + suffix, Address: "10.20.30.43", Port: 22, OS: "linux",
		Tags: map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	domainHost, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "域主机-" + suffix, Address: "10.20.30.44", Port: 22, OS: "linux",
		DomainID: &domain.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from hosts where id in ($1, $2)`, tagged.ID, domainHost.ID)
		pool.Exec(b, `delete from business_domains where id = $1`, domain.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	ownerID := insertTestUser(t, pool, false)
	scopedID := insertTestUser(t, pool, false)
	var grantID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into grants (subject_id, actions, scope_type, scope_ids, scope_tags)
		 values ($1, $2, 'tag', '{}'::uuid[], '{"env":"prod"}'::jsonb) returning id`,
		scopedID, []string{string(rbac.ActionAuditView)},
	).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	var domainGrantID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into grants (subject_id, actions, scope_type, scope_ids, scope_tags)
		 values ($1, $2, 'domain', $3, '{}'::jsonb) returning id`,
		scopedID, []string{string(rbac.ActionAuditView)}, []uuid.UUID{domain.ID},
	).Scan(&domainGrantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from grants where id in ($1, $2)`, grantID, domainGrantID)
	})

	sessionTagged := uuid.New()
	sessionDomain := uuid.New()
	for _, s := range []struct {
		id     uuid.UUID
		hostID uuid.UUID
	}{{sessionTagged, tagged.ID}, {sessionDomain, domainHost.ID}} {
		if _, err := pool.Exec(ctx,
			`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, ended_at, status)
			 values ($1, $2, $3, $4, 'app', 80, 24, now() - interval '1 minute', now(), 'closed')`,
			s.id, ownerID, s.hostID, node.ID,
		); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from terminal_sessions where id in ($1, $2)`, sessionTagged, sessionDomain)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewRecordings(pool, store, recording.NewLocalStorage(t.TempDir())).Register(mux, sessions)
	cookie := newTestSession(t, sessions, scopedID)
	list := doJSON(mux, http.MethodGet, "/api/sessions", cookie, "")
	body := list.Body.String()
	if !strings.Contains(body, sessionTagged.String()) || !strings.Contains(body, sessionDomain.String()) {
		t.Fatalf("标签与域范围审计列表应包含两台主机会话: %s", body)
	}
}
