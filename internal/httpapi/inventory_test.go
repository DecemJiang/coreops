// 文件名: inventory_test.go
// 描述: inventory HTTP 接口的鉴权与委派防提权测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/cmdb"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// stubInventoryStore 内存版 inventory 存储，仅用于无数据库的鉴权测试
type stubInventoryStore struct{}

// ListSites 返回空列表
func (stubInventoryStore) ListSites(context.Context) ([]inventory.Site, error) { return nil, nil }

// CreateSite 返回站点
func (stubInventoryStore) CreateSite(_ context.Context, name, desc string) (inventory.Site, error) {
	return inventory.Site{Name: name, Description: desc}, nil
}

// ListNodes 返回空列表
func (stubInventoryStore) ListNodes(context.Context, uuid.UUID) ([]inventory.Node, error) {
	return nil, nil
}

// NodePublicKey 返回未找到
func (stubInventoryStore) NodePublicKey(context.Context, uuid.UUID) (string, error) {
	return "", inventory.ErrNotFound
}

// CreateNode 返回节点
func (stubInventoryStore) CreateNode(_ context.Context, siteID uuid.UUID, name string) (inventory.Node, error) {
	return inventory.Node{SiteID: siteID, Name: name}, nil
}

// ListHosts 返回空列表
func (stubInventoryStore) ListHosts(context.Context, inventory.HostFilter) ([]inventory.Host, error) {
	return nil, nil
}

// GetHost 返回未找到
func (stubInventoryStore) GetHost(context.Context, uuid.UUID) (inventory.Host, error) {
	return inventory.Host{}, inventory.ErrNotFound
}

// GetHostByEndpoint 返回未找到
func (stubInventoryStore) GetHostByEndpoint(context.Context, uuid.UUID, string, int) (inventory.Host, error) {
	return inventory.Host{}, inventory.ErrNotFound
}

// CreateHost 返回主机
func (stubInventoryStore) CreateHost(_ context.Context, h inventory.Host) (inventory.Host, error) {
	return h, nil
}

// UpdateHost 返回主机
func (stubInventoryStore) UpdateHost(_ context.Context, h inventory.Host) (inventory.Host, error) {
	return h, nil
}

// UpsertHost 返回主机
func (stubInventoryStore) UpsertHost(_ context.Context, h inventory.Host, _ uuid.UUID) (inventory.Host, error) {
	return h, nil
}

// SetHostKey 返回成功
func (stubInventoryStore) SetHostKey(context.Context, uuid.UUID, string) error { return nil }

// PinHostKey 返回成功
func (stubInventoryStore) PinHostKey(context.Context, uuid.UUID, string) error { return nil }

// ArchiveHost 返回成功
func (stubInventoryStore) ArchiveHost(context.Context, uuid.UUID) error { return nil }

// RestoreHost 返回成功
func (stubInventoryStore) RestoreHost(context.Context, uuid.UUID) error { return nil }

// UpsertHostAccount 返回成功
func (stubInventoryStore) UpsertHostAccount(context.Context, inventory.HostAccount) error { return nil }

// ListHostAccounts 返回空列表
func (stubInventoryStore) ListHostAccounts(context.Context, uuid.UUID) ([]inventory.HostAccount, error) {
	return nil, nil
}

// GetHostAccount 返回未找到
func (stubInventoryStore) GetHostAccount(context.Context, uuid.UUID, string) (inventory.HostAccount, error) {
	return inventory.HostAccount{}, inventory.ErrNotFound
}

// CreateHostWithAccount 返回主机，不调用 auditFn
func (stubInventoryStore) CreateHostWithAccount(_ context.Context, h inventory.Host, _ inventory.HostAccount, _ func(ctx context.Context, tx pgx.Tx) error) (inventory.Host, error) {
	return h, nil
}

// ListDomains 返回空列表
func (stubInventoryStore) ListDomains(context.Context) ([]inventory.Domain, error) { return nil, nil }

// CreateDomain 返回业务域
func (stubInventoryStore) CreateDomain(_ context.Context, name string, siteID *uuid.UUID) (inventory.Domain, error) {
	return inventory.Domain{Name: name, SiteID: siteID}, nil
}

// ListGrantsForUser 返回空授权
func (stubInventoryStore) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return nil, nil
}

// CreateGrant 返回授权
func (stubInventoryStore) CreateGrant(_ context.Context, g rbac.Grant) (rbac.Grant, error) {
	return g, nil
}

// SubjectExists 桩实现固定返回不存在
func (stubInventoryStore) SubjectExists(context.Context, string, uuid.UUID) (bool, error) {
	return false, nil
}

// RoleExists 桩实现固定返回不存在
func (stubInventoryStore) RoleExists(context.Context, uuid.UUID) (bool, error) {
	return false, nil
}

// TestHostsEndpointRequiresAuth 校验未登录访问主机列表返回 401
func TestHostsEndpointRequiresAuth(t *testing.T) {
	mux := http.NewServeMux()
	NewInventory(stubInventoryStore{}, nil).Register(mux, nil)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/hosts", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 = %d, 期望 401", rec.Code)
	}
}

// TestCreateSiteRequiresInventoryManage 集成：无授权用户被拒绝，平台管理员放行
func TestCreateSiteRequiresInventoryManage(t *testing.T) {
	_, pool := integrationPool(t)
	userID := insertTestUser(t, pool, false)
	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, userID)

	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	rec := doJSON(mux, http.MethodPost, "/api/sites", cookie, `{"name":"denied"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无授权用户状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	adminID := insertTestUser(t, pool, true)
	adminCookie := newTestSession(t, sessions, adminID)
	siteName := fmt.Sprintf("admin-site-%s", uuid.NewString())
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from sites where name = $1`, siteName)
	})
	rec = doJSON(mux, http.MethodPost, "/api/sites", adminCookie,
		fmt.Sprintf(`{"name":%q}`, siteName))
	if rec.Code != http.StatusCreated {
		t.Fatalf("平台管理员状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestCreateGrantCannotExceedOwnPermissions 集成：委派授权不得超出自身动作集合
func TestCreateGrantCannotExceedOwnPermissions(t *testing.T) {
	_, pool := integrationPool(t)
	actorID := insertTestUser(t, pool, false)
	targetID := insertTestUser(t, pool, false)

	// 授权者只拥有 grant:manage 与 host:terminal（全局）
	insertTestGrant(t, pool, actorID, []rbac.Action{rbac.ActionGrantManage, rbac.ActionHostTerminal}, "global", nil)

	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, actorID)
	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	tooMuch := fmt.Sprintf(`{"subject_id":%q,"actions":["host:terminal","audit:view"],"scope_type":"global"}`, targetID)
	rec := doJSON(mux, http.MethodPost, "/api/grants", cookie, tooMuch)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越权委派状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	ok := fmt.Sprintf(`{"subject_id":%q,"actions":["host:terminal"],"scope_type":"global"}`, targetID)
	rec = doJSON(mux, http.MethodPost, "/api/grants", cookie, ok)
	if rec.Code != http.StatusCreated {
		t.Fatalf("合法委派状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestCreateGrantValidatesBeforeAuthorization 集成：非管理员提交空 scope_tags 的 tag 授权返回 400
// 校验先于委派判定，避免格式错误被掩盖成 403
func TestCreateGrantValidatesBeforeAuthorization(t *testing.T) {
	_, pool := integrationPool(t)
	actorID := insertTestUser(t, pool, false)
	targetID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, actorID, []rbac.Action{rbac.ActionGrantManage}, "global", nil)

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	body := fmt.Sprintf(`{"subject_id":%q,"actions":["cmdb:read"],"scope_type":"tag"}`, targetID.String())
	rec := doJSON(mux, http.MethodPost, "/api/grants", newTestSession(t, sessions, actorID), body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestCreateGrantValidatesSubjectRoleAndActions 集成：管理员提交未知动作、platform:admin、
// 空 actions 且无 role、不存在的主体或角色均返回 400 且不写 grant.create 审计
func TestCreateGrantValidatesSubjectRoleAndActions(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	adminID := insertTestUser(t, pool, true)
	adminCookie := newTestSession(t, sessions, adminID)
	targetID := insertTestUser(t, pool, false)

	auditCount := func() int {
		var n int
		if err := pool.QueryRow(ctx,
			`select count(*) from audit_logs where actor_id = $1 and action = 'grant.create'`, adminID,
		).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := auditCount()

	missingSubject := uuid.NewString()
	missingRole := uuid.NewString()
	bodies := []string{
		fmt.Sprintf(`{"subject_id":%q,"actions":["unknown:action"],"scope_type":"global"}`, targetID),
		fmt.Sprintf(`{"subject_id":%q,"actions":["platform:admin"],"scope_type":"global"}`, targetID),
		fmt.Sprintf(`{"subject_id":%q,"actions":[],"scope_type":"global"}`, targetID),
		fmt.Sprintf(`{"subject_id":%q,"actions":["cmdb:read"],"scope_type":"global"}`, missingSubject),
		fmt.Sprintf(`{"subject_type":"group","subject_id":%q,"actions":["cmdb:read"],"scope_type":"global"}`, missingSubject),
		fmt.Sprintf(`{"subject_id":%q,"actions":[],"role_id":%q,"scope_type":"global"}`, targetID, missingRole),
	}
	for _, body := range bodies {
		rec := doJSON(mux, http.MethodPost, "/api/grants", adminCookie, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法授权 %s 状态码 = %d, 期望 400，响应 %s", body, rec.Code, rec.Body.String())
		}
	}
	if got := auditCount(); got != before {
		t.Fatalf("非法授权后 grant.create 审计数 = %d, 期望保持 %d", got, before)
	}
}

// TestNonAdminCannotCreateGroupOrRoleGrant 集成：持 grant:manage 的普通用户提交组授权或
// 角色引用返回 403，普通用户授权仍返回 201
func TestNonAdminCannotCreateGroupOrRoleGrant(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := newAdminTestMux(pool, sessions)
	actorID := insertTestUser(t, pool, false)
	targetID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, actorID,
		[]rbac.Action{rbac.ActionGrantManage, rbac.ActionHostTerminal}, "global", nil)
	actorCookie := newTestSession(t, sessions, actorID)

	var groupID, roleID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into user_groups (name, description) values ($1, '') returning id`,
		"nonadmin-group-"+uuid.NewString(),
	).Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into roles (name, description, actions) values ($1, '', $2) returning id`,
		"nonadmin-role-"+uuid.NewString(), []string{"monitor:view"},
	).Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from grants where subject_id = $1 and subject_type = 'user'`, targetID)
		pool.Exec(ctx, `delete from roles where id = $1`, roleID)
		pool.Exec(ctx, `delete from user_groups where id = $1`, groupID)
	})

	groupBody := fmt.Sprintf(
		`{"subject_type":"group","subject_id":%q,"actions":["host:terminal"],"scope_type":"global"}`, groupID)
	rec := doJSON(mux, http.MethodPost, "/api/grants", actorCookie, groupBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户组授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	roleBody := fmt.Sprintf(
		`{"subject_id":%q,"role_id":%q,"scope_type":"global"}`, targetID, roleID)
	rec = doJSON(mux, http.MethodPost, "/api/grants", actorCookie, roleBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("普通用户角色引用授权状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	okBody := fmt.Sprintf(
		`{"subject_id":%q,"actions":["host:terminal"],"scope_type":"global"}`, targetID)
	rec = doJSON(mux, http.MethodPost, "/api/grants", actorCookie, okBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("普通用户授权状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestGetGrantsReturnsInheritedEffectiveGrants 集成：组授权经 GET /api/grants 返回时
// subject_type 为 user、subject_id 为当前用户，并包含继承动作
func TestGetGrantsReturnsInheritedEffectiveGrants(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	userID := insertTestUser(t, pool, false)
	groupID := uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into user_groups (id, name, description) values ($1, $2, '')`,
		groupID, "inherit-group-"+uuid.NewString(),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into user_group_members (group_id, user_id) values ($1, $2)`, groupID, userID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into grants (subject_type, subject_id, actions, scope_type)
		 values ('group', $1, $2, 'global')`,
		groupID, []string{string(rbac.ActionInventoryManage)},
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from grants where subject_type = 'group' and subject_id = $1`, groupID)
		pool.Exec(ctx, `delete from user_groups where id = $1`, groupID)
	})

	rec := doJSON(mux, http.MethodGet, "/api/grants", newTestSession(t, sessions, userID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/grants 状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var grants []grantView
	if err := json.Unmarshal(rec.Body.Bytes(), &grants); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range grants {
		if g.SubjectType != "user" || g.SubjectID != userID {
			t.Fatalf("有效授权主体 = %s/%s, 期望 user/%s", g.SubjectType, g.SubjectID, userID)
		}
		for _, a := range g.Actions {
			if a == rbac.ActionInventoryManage {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("GET /api/grants 未包含继承的 inventory:manage: %+v", grants)
	}
}

// TestCreateGrantRejectsInvalidWithoutDB 无数据库校验：非法动作/不存在主体返回 400，
// 非管理员提交组授权或角色引用返回 403，且均在写审计前返回
func TestCreateGrantRejectsInvalidWithoutDB(t *testing.T) {
	h := NewInventory(stubInventoryStore{}, nil)
	adminID := uuid.New()
	userID := uuid.New()
	cases := []struct {
		name     string
		user     auth.User
		body     string
		wantCode int
	}{
		{
			"未知动作",
			auth.User{ID: adminID, IsPlatformAdmin: true},
			fmt.Sprintf(`{"subject_id":%q,"actions":["unknown:action"],"scope_type":"global"}`, uuid.New()),
			http.StatusBadRequest,
		},
		{
			"不存在主体",
			auth.User{ID: adminID, IsPlatformAdmin: true},
			fmt.Sprintf(`{"subject_id":%q,"actions":["cmdb:read"],"scope_type":"global"}`, uuid.New()),
			http.StatusBadRequest,
		},
		{
			"非管理员组授权",
			auth.User{ID: userID},
			fmt.Sprintf(`{"subject_type":"group","subject_id":%q,"actions":["cmdb:read"],"scope_type":"global"}`, uuid.New()),
			http.StatusForbidden,
		},
		{
			"非管理员角色引用",
			auth.User{ID: userID},
			fmt.Sprintf(`{"subject_id":%q,"role_id":%q,"scope_type":"global"}`, uuid.New(), uuid.New()),
			http.StatusForbidden,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/grants", strings.NewReader(tc.body))
			req = req.WithContext(withUser(req.Context(), tc.user))
			rec := httptest.NewRecorder()
			h.createGrant(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("状态码 = %d, 期望 %d，响应 %s", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

// TestHostWritesRespectDomainScope 集成：域级 inventory:manage 只能维护本域主机
func TestHostWritesRespectDomainScope(t *testing.T) {
	_, pool := integrationPool(t)
	ctx := context.Background()
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "域测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "域测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	domainA, err := store.CreateDomain(ctx, "域A-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	domainB, err := store.CreateDomain(ctx, "域B-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
		pool.Exec(ctx, `delete from business_domains where id = any($1)`, []uuid.UUID{domainA.ID, domainB.ID})
	})

	managerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, managerID, []rbac.Action{rbac.ActionInventoryManage}, "domain", []uuid.UUID{domainA.ID})

	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, managerID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	inScope := fmt.Sprintf(`{"node_id":%q,"name":"in-a-%s","address":"10.8.0.1","port":22,"domain_id":%q,"tags":{"env":"prod"}}`,
		node.ID.String(), suffix, domainA.ID.String())
	rec := doJSON(mux, http.MethodPost, "/api/hosts", cookie, inScope)
	if rec.Code != http.StatusCreated {
		t.Fatalf("域内建主机状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}

	outOfScope := fmt.Sprintf(`{"node_id":%q,"name":"in-b-%s","address":"10.8.0.2","port":22,"domain_id":%q}`,
		node.ID.String(), suffix, domainB.ID.String())
	rec = doJSON(mux, http.MethodPost, "/api/hosts", cookie, outOfScope)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("域外建主机状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	// 直接落库一台域外主机，更新与删除都应被拒绝
	outsideID := insertTestHost(t, pool, node.ID, &domainB.ID, suffix)
	updateBody := fmt.Sprintf(`{"node_id":%q,"name":"outside","address":"10.8.0.3","port":22,"domain_id":%q}`,
		node.ID.String(), domainB.ID.String())
	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+outsideID.String(), cookie, updateBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("域外更新状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodDelete, "/api/hosts/"+outsideID.String(), cookie, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("域外删除状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestDeleteHostArchives 集成：DELETE 改为归档，即使有会话历史也返回 204；
// 默认列表排除已归档主机，include_archived=1 可见，已归档主机不可新增账户
func TestDeleteHostArchives(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "归档测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "归档测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "archive-" + suffix, Address: "10.20.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessionUser := insertTestUser(t, pool, false)
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from terminal_sessions where host_id = $1`, host.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})
	// 有终端会话历史的主机也必须可归档，不再依赖外键返回 409
	if _, err := pool.Exec(ctx,
		`insert into terminal_sessions (user_id, host_id, node_id, account_alias, cols, rows)
		 values ($1, $2, $3, 'app', 80, 24)`,
		sessionUser, host.ID, node.ID,
	); err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	rec := doJSON(mux, http.MethodDelete, "/api/hosts/"+host.ID.String(), cookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("归档状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}

	var archived bool
	if err := pool.QueryRow(ctx,
		`select archived_at is not null from hosts where id = $1`, host.ID,
	).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if !archived {
		t.Fatal("DELETE 后 archived_at 未置位")
	}

	// 默认列表不含归档主机
	rec = doJSON(mux, http.MethodGet, "/api/hosts?node_id="+node.ID.String(), cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("默认列表状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var hosts []inventory.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.ID == host.ID {
			t.Fatal("默认列表不应包含已归档主机")
		}
	}

	// include_archived=1 包含归档主机
	rec = doJSON(mux, http.MethodGet, "/api/hosts?node_id="+node.ID.String()+"&include_archived=1", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("含归档列表状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	hosts = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range hosts {
		if h.ID == host.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("include_archived=1 应包含已归档主机")
	}

	// 已归档主机加账户返回 409
	accountBody := `{"username":"root","auth_type":"password","ciphertext_b64":"Y2lwaGVy"}`
	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/accounts/app", cookie, accountBody)
	if rec.Code != http.StatusConflict {
		t.Fatalf("归档主机加账户状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestRestoreHost 集成：归档后恢复返回 204，列表重新出现且 archived_at 清空，写 host.restore 审计
func TestRestoreHost(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "恢复测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "恢复测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "restore-" + suffix, Address: "10.20.1.1", Port: 22, OS: "linux",
	})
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
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	rec := doJSON(mux, http.MethodDelete, "/api/hosts/"+host.ID.String(), cookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("归档状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodPost, "/api/hosts/"+host.ID.String()+"/restore", cookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("恢复状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}

	var archivedAt *time.Time
	if err := pool.QueryRow(ctx,
		`select archived_at from hosts where id = $1`, host.ID,
	).Scan(&archivedAt); err != nil {
		t.Fatal(err)
	}
	if archivedAt != nil {
		t.Fatalf("恢复后 archived_at = %v, 期望 NULL", archivedAt)
	}

	rec = doJSON(mux, http.MethodGet, "/api/hosts?node_id="+node.ID.String(), cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var hosts []inventory.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range hosts {
		if h.ID == host.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("恢复后主机应重新出现在默认列表")
	}

	var audits int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host.restore' and target_id = $1`, host.ID.String(),
	).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits == 0 {
		t.Fatal("恢复未写 host.restore 审计")
	}
}

// TestImportArchivedHostPreservesArchive 集成：导入命中已归档主机只更新基础字段，不自动恢复
func TestImportArchivedHostPreservesArchive(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "导入归档测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "导入归档测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "old-" + suffix, Address: "10.20.2.1", Port: 22, OS: "linux",
		Tags: map[string]string{"tier": "a"},
	})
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
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	rec := doJSON(mux, http.MethodDelete, "/api/hosts/"+host.ID.String(), cookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("归档状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}

	csv := "name,address,port,os,node,domain,tags\n" +
		fmt.Sprintf("new-%s,10.20.2.1,22,freebsd,导入归档测试节点-%s,,tier=b\n", suffix, suffix)
	rec = doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Created int                     `json:"created"`
		Errors  []inventory.ImportError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Created != 1 || len(result.Errors) != 0 {
		t.Fatalf("导入结果 = %+v，响应 %s", result, rec.Body.String())
	}

	var (
		archived bool
		name     string
		osName   string
		tier     string
	)
	if err := pool.QueryRow(ctx,
		`select archived_at is not null, name, os, tags->>'tier' from hosts where id = $1`, host.ID,
	).Scan(&archived, &name, &osName, &tier); err != nil {
		t.Fatal(err)
	}
	if !archived {
		t.Fatal("导入不应清除 archived_at")
	}
	if name != "new-"+suffix || osName != "freebsd" || tier != "b" {
		t.Fatalf("基础字段未更新: name=%s os=%s tier=%s", name, osName, tier)
	}
}

// TestImportHostsCSV 集成：按行导入主机，逐行判定业务域权限并按 (node_id,address,port) 幂等写入
func TestImportHostsCSV(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "导入测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "导入测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	domainA, err := store.CreateDomain(ctx, "导入域A-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	domainB, err := store.CreateDomain(ctx, "导入域B-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
		pool.Exec(ctx, `delete from business_domains where id = any($1)`, []uuid.UUID{domainA.ID, domainB.ID})
	})

	managerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, managerID, []rbac.Action{rbac.ActionInventoryManage}, "domain", []uuid.UUID{domainA.ID})

	sessions := auth.NewSessions(pool, time.Hour)
	cookie := newTestSession(t, sessions, managerID)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	csv := "name,address,port,os,node,domain,tags\n" +
		fmt.Sprintf("import-a-%s,10.9.0.1,,,导入测试节点-%s,导入域A-%s,env=prod\n", suffix, suffix, suffix) +
		fmt.Sprintf("import-b-%s,10.9.0.2,22,linux,不存在节点-%s,,\n", suffix, suffix) +
		fmt.Sprintf("import-c-%s,10.9.0.3,22,linux,导入测试节点-%s,导入域B-%s,\n", suffix, suffix, suffix)

	rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Created int                     `json:"created"`
		Errors  []inventory.ImportError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("解析响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if result.Created != 1 {
		t.Fatalf("created = %d, 期望 1，响应 %s", result.Created, rec.Body.String())
	}
	if len(result.Errors) != 2 || result.Errors[0].Line != 3 || result.Errors[1].Line != 4 {
		t.Fatalf("错误行号不符: %+v", result.Errors)
	}

	// 再次导入同一文件应全部走 upsert，节点下主机数量不增加
	rec = doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("二次导入状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	hosts, err := store.ListHosts(ctx, inventory.HostFilter{NodeID: node.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].Address != "10.9.0.1" || hosts[0].Tags["env"] != "prod" {
		t.Fatalf("导入结果不符: %+v", hosts)
	}
}

// TestImportMapsAssetColumns 集成：CSV 资产列导入后资产可查，并按导入人写 asset_history
func TestImportMapsAssetColumns(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "导入资产测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "导入资产测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	adminID := insertTestUser(t, pool, true)
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from asset_history where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(b, `delete from host_assets where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, adminID)

	csv := "name,address,port,os,node,domain,tags,idc,owner,cpu_cores\n" +
		fmt.Sprintf("asset-%s,10.9.2.1,22,linux,导入资产测试节点-%s,,env=prod,idc-a,alice,8\n", suffix, suffix)
	rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Created int                     `json:"created"`
		Errors  []inventory.ImportError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Created != 1 || len(result.Errors) != 0 {
		t.Fatalf("导入结果 = %+v，响应 %s", result, rec.Body.String())
	}

	host, err := store.GetHostByEndpoint(ctx, node.ID, "10.9.2.1", 22)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := cmdb.NewStore(pool).Asset(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if asset.IDC != "idc-a" || asset.Owner != "alice" || asset.CPUCores == nil || *asset.CPUCores != 8 {
		t.Fatalf("导入资产不符: %+v", asset)
	}

	var (
		actorID *uuid.UUID
		changes map[string]any
	)
	if err := pool.QueryRow(ctx,
		`select actor_id, changes from asset_history where host_id = $1 order by id desc limit 1`, host.ID,
	).Scan(&actorID, &changes); err != nil {
		t.Fatalf("未找到 asset_history: %v", err)
	}
	if actorID == nil || *actorID != adminID {
		t.Fatalf("asset_history actor = %v, 期望导入人 %s", actorID, adminID)
	}
	for _, field := range []string{"idc", "owner", "cpu_cores"} {
		if _, ok := changes[field]; !ok {
			t.Fatalf("asset_history 缺少字段 %s: %+v", field, changes)
		}
	}
}

// TestImportSSHHostKey 集成：导入写入 ssh_host_key、空值不覆盖已有指纹、不改变归档且不写资产历史
func TestImportSSHHostKey(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())
	site, err := store.CreateSite(ctx, "导入指纹测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "导入指纹测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "fp-" + suffix, Address: "10.9.4.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ArchiveHost(ctx, host.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from asset_history where host_id = $1`, host.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))
	fp := "SHA256:" + strings.Repeat("B", 43)
	csv := "name,address,port,os,node,domain,tags,ssh_host_key\n" +
		fmt.Sprintf("fp-%s,10.9.4.1,22,linux,导入指纹测试节点-%s,,,%s\n", suffix, suffix, fp)
	rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	got, err := store.GetHost(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SSHHostKey != fp || got.ArchivedAt == nil {
		t.Fatalf("导入应写入指纹且保留归档: key=%q archived=%v", got.SSHHostKey, got.ArchivedAt)
	}
	var historyCount int
	if err := pool.QueryRow(ctx, `select count(*) from asset_history where host_id = $1`, host.ID).Scan(&historyCount); err != nil {
		t.Fatal(err)
	}
	if historyCount != 0 {
		t.Fatalf("导入 ssh_host_key 不应写资产历史，实际 %d 条", historyCount)
	}

	// 再次导入但不提供指纹：已有指纹保持不变
	csvEmpty := "name,address,port,os,node,domain,tags,ssh_host_key\n" +
		fmt.Sprintf("fp-%s,10.9.4.1,22,linux,导入指纹测试节点-%s,,,\n", suffix, suffix)
	rec = doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csvEmpty)
	if rec.Code != http.StatusOK {
		t.Fatalf("二次导入状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	got, err = store.GetHost(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SSHHostKey != fp {
		t.Fatalf("空指纹导入不应清除已有指纹: %q", got.SSHHostKey)
	}

	// 非法指纹返回 400 并指出行号
	csvBad := "name,address,port,os,node,domain,tags,ssh_host_key\n" +
		fmt.Sprintf("bad-%s,10.9.4.2,22,linux,导入指纹测试节点-%s,,,bad-fp\n", suffix, suffix)
	rec = doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csvBad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法指纹状态码 = %d，期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "第 2 行") {
		t.Fatalf("非法指纹错误应包含行号: %s", rec.Body.String())
	}
}

// TestImportRejectsInvalidNumericAsset 集成：资产数值列非法返回 400 并指出行号
func TestImportRejectsInvalidNumericAsset(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())
	site, err := store.CreateSite(ctx, "非法数值测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "非法数值测试节点-"+suffix)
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
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	csv := "name,address,port,os,node,domain,tags,mem_mb\n" +
		fmt.Sprintf("bad-%s,10.9.3.1,22,linux,非法数值测试节点-%s,,,not-a-number\n", suffix, suffix)
	rec := doMultipart(mux, "/api/hosts/import", cookie, "file", "hosts.csv", csv)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "第 2 行") || !strings.Contains(body, "mem_mb") {
		t.Fatalf("错误响应应包含行号与列名: %s", body)
	}
}

// TestListHostsSearchPaginationAndValidation 集成：HTTP 列表支持资产筛选、分页参数与非法参数校验
func TestListHostsSearchPaginationAndValidation(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "列表检索测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "列表检索测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from asset_history where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(b, `delete from host_assets where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	for i, h := range []inventory.Host{
		{Name: "list-a-" + suffix, Address: "10.9.4.1", Port: 22, IDC: "idc-x", Owner: "alice", Env: "prod"},
		{Name: "list-b-" + suffix, Address: "10.9.4.2", Port: 22, IDC: "idc-x", Owner: "bob", Env: "prod"},
		{Name: "list-c-" + suffix, Address: "10.9.4.3", Port: 22, IDC: "idc-y", Owner: "alice", Env: "dev"},
	} {
		h.NodeID = node.ID
		if _, err := store.UpsertHost(ctx, h, uuid.Nil); err != nil {
			t.Fatalf("准备主机 %d 失败: %v", i, err)
		}
	}

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)
	cookie := newTestSession(t, sessions, insertTestUser(t, pool, true))

	// q + idc + owner 组合检索并返回资产字段
	rec := doJSON(mux, http.MethodGet,
		"/api/hosts?node_id="+node.ID.String()+"&q=list&idc=idc-x&owner=alice", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var hosts []inventory.Host
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].Address != "10.9.4.1" || hosts[0].IDC != "idc-x" || hosts[0].Owner != "alice" {
		t.Fatalf("组合检索结果不符: %+v", hosts)
	}

	// 分页：limit=2 与 offset=2
	rec = doJSON(mux, http.MethodGet, "/api/hosts?node_id="+node.ID.String()+"&limit=2", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("分页状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	hosts = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("limit=2 返回 %d 条, 期望 2", len(hosts))
	}
	firstPage := map[uuid.UUID]bool{hosts[0].ID: true, hosts[1].ID: true}
	rec = doJSON(mux, http.MethodGet, "/api/hosts?node_id="+node.ID.String()+"&limit=2&offset=2", cookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("分页状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	hosts = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || firstPage[hosts[0].ID] {
		t.Fatalf("offset=2 分页结果不符: %+v", hosts)
	}

	// 非法 limit/offset 返回 400
	for _, query := range []string{"limit=-1", "offset=-1", "limit=abc"} {
		rec = doJSON(mux, http.MethodGet, "/api/hosts?"+query, cookie, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 状态码 = %d, 期望 400，响应 %s", query, rec.Code, rec.Body.String())
		}
	}
}

// TestImportHostsCSVRejectsTakeover 集成：不能通过导入把已有主机从无权管理的业务域改到自己的域
func TestImportHostsCSVRejectsTakeover(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "接管测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "接管测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	domainA, err := store.CreateDomain(ctx, "接管域A-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	domainB, err := store.CreateDomain(ctx, "接管域B-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	existing, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "keep-" + suffix, Address: "10.9.1.1", Port: 22,
		OS: "freebsd", DomainID: &domainB.ID, Tags: map[string]string{"tier": "b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
		pool.Exec(ctx, `delete from business_domains where id = any($1)`, []uuid.UUID{domainA.ID, domainB.ID})
	})

	managerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, managerID, []rbac.Action{rbac.ActionInventoryManage}, "domain", []uuid.UUID{domainA.ID})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	csv := "name,address,port,os,node,domain,tags\n" +
		fmt.Sprintf("takeover-%s,10.9.1.1,22,windows,接管测试节点-%s,接管域A-%s,tier=a\n", suffix, suffix, suffix)
	rec := doMultipart(mux, "/api/hosts/import", newTestSession(t, sessions, managerID), "file", "hosts.csv", csv)
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var result struct {
		Created int                     `json:"created"`
		Errors  []inventory.ImportError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if result.Created != 0 || len(result.Errors) != 1 || result.Errors[0].Line != 2 {
		t.Fatalf("接管应被拒绝: %s", rec.Body.String())
	}

	got, err := store.GetHost(ctx, existing.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DomainID == nil || *got.DomainID != domainB.ID || got.Tags["tier"] != "b" ||
		got.Name != existing.Name || got.OS != "freebsd" {
		t.Fatalf("域 B 主机被改动: %+v", got)
	}
}

// TestImportHostsCSVRequiresInventoryManage 集成：无 inventory:manage 授权时仅表头也返回 403
func TestImportHostsCSVRequiresInventoryManage(t *testing.T) {
	_, pool := integrationPool(t)
	userID := insertTestUser(t, pool, false)
	sessions := auth.NewSessions(pool, time.Hour)

	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	rec := doMultipart(mux, "/api/hosts/import", newTestSession(t, sessions, userID),
		"file", "hosts.csv", "name,address,port,os,node,domain,tags\n")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestImportHostsCSVHeaderOnlyForManager 集成：域级管理员上传仅表头返回 200 与空错误数组
func TestImportHostsCSVHeaderOnlyForManager(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	domain, err := store.CreateDomain(ctx, "仅表头域-"+suffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from business_domains where id = $1`, domain.ID)
	})
	managerID := insertTestUser(t, pool, false)
	insertTestGrant(t, pool, managerID, []rbac.Action{rbac.ActionInventoryManage}, "domain", []uuid.UUID{domain.ID})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	rec := doMultipart(mux, "/api/hosts/import", newTestSession(t, sessions, managerID),
		"file", "hosts.csv", "name,address,port,os,node,domain,tags\n")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"created":0,"errors":[]}` {
		t.Fatalf("响应 = %s, 期望空错误数组", body)
	}
}

// doMultipart 以 multipart/form-data 上传单个文件字段，可携带 Cookie
func doMultipart(h http.Handler, path string, cookie *http.Cookie, field, filename, content string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	part, err := writer.CreateFormFile(field, filename)
	if err != nil {
		panic(err)
	}
	part.Write([]byte(content))
	writer.Close()

	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestPutHostKeySetsClearsAndAudits 集成：管理员设置/清除主机指纹，校验范围权限、格式与 host.host_key 审计
func TestPutHostKeySetsClearsAndAudits(t *testing.T) {
	ctx, pool := integrationPool(t)
	store := inventory.NewPGStore(pool)
	suffix := fmt.Sprintf("%s", uuid.NewString())
	validFP := "SHA256:" + strings.Repeat("A", 43)
	site, err := store.CreateSite(ctx, "指纹测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "指纹测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := store.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "指纹测试主机", Address: "10.1.1.1", Port: 22,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from hosts where id = $1`, host.ID)
		pool.Exec(context.Background(), `delete from nodes where id = $1`, node.ID)
		pool.Exec(context.Background(), `delete from sites where id = $1`, site.ID)
	})

	sessions := auth.NewSessions(pool, time.Hour)
	mux := http.NewServeMux()
	NewInventory(store, audit.New(pool)).Register(mux, sessions)

	deniedID := insertTestUser(t, pool, false)
	rec := doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/host-key",
		newTestSession(t, sessions, deniedID), fmt.Sprintf(`{"fingerprint":%q}`, validFP))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无授权用户状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}

	adminID := insertTestUser(t, pool, true)
	adminCookie := newTestSession(t, sessions, adminID)
	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/host-key", adminCookie,
		fmt.Sprintf(`{"fingerprint":%q}`, validFP))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("设置指纹状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	var got string
	if err := pool.QueryRow(ctx, `select ssh_host_key from hosts where id = $1`, host.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != validFP {
		t.Fatalf("ssh_host_key = %q, 期望 %q", got, validFP)
	}
	var detail string
	if err := pool.QueryRow(ctx,
		`select detail::text from audit_logs where action = 'host.host_key' and target_id = $1 order by id desc limit 1`,
		host.ID.String()).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if detail != fmt.Sprintf(`{"fingerprint": "%s"}`, validFP) && detail != fmt.Sprintf(`{"fingerprint":"%s"}`, validFP) {
		t.Fatalf("审计 detail = %s, 只应包含 fingerprint", detail)
	}

	// 非法格式返回 400，不写审计也不改库
	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/host-key", adminCookie,
		`{"fingerprint":"SHA256:short"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法指纹状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host.host_key' and target_id = $1`,
		host.ID.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("非法指纹不应写审计，host.host_key 条数 = %d, 期望 1", n)
	}

	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String()+"/host-key", adminCookie,
		`{"fingerprint":""}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("清除指纹状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	if err := pool.QueryRow(ctx, `select ssh_host_key from hosts where id = $1`, host.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("清除后 ssh_host_key = %q, 期望为空", got)
	}
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'host.host_key' and target_id = $1`,
		host.ID.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("host.host_key 审计条数 = %d, 期望 2", n)
	}

	// PinHostKey 条件更新：空值时固定；已有值时并发写不覆盖且不报错
	if err := store.PinHostKey(ctx, host.ID, validFP); err != nil {
		t.Fatalf("PinHostKey 空值固定: %v", err)
	}
	otherFP := "SHA256:" + strings.Repeat("B", 43)
	if err := store.PinHostKey(ctx, host.ID, otherFP); err != nil {
		t.Fatalf("PinHostKey 已有值不应报错: %v", err)
	}
	if err := pool.QueryRow(ctx, `select ssh_host_key from hosts where id = $1`, host.ID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != validFP {
		t.Fatalf("PinHostKey 覆盖了已有指纹: got %q, 期望 %q", got, validFP)
	}
}

// TestCreateSiteRejectsInvalidInputBeforeAudit 校验非法站点入参在写审计前返回 400（无数据库依赖）
func TestCreateSiteRejectsInvalidInputBeforeAudit(t *testing.T) {
	h := NewInventory(stubInventoryStore{}, nil)
	for _, body := range []string{`{"name":""}`, `{"name":"   "}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/sites", strings.NewReader(body))
		req = req.WithContext(withUser(req.Context(), auth.User{ID: uuid.New(), IsPlatformAdmin: true}))
		rec := httptest.NewRecorder()
		h.createSite(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法请求 %s 状态码 = %d, 期望 400，响应 %s", body, rec.Code, rec.Body.String())
		}
	}
}

// TestCreateSiteValidatesInputBeforeAudit 集成：非法站点入参返回 400 且不写审计，合法请求名称去除首尾空白
func TestCreateSiteValidatesInputBeforeAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	sessions := auth.NewSessions(pool, time.Hour)
	adminID := insertTestUser(t, pool, true)
	cookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewInventory(inventory.NewPGStore(pool), audit.New(pool)).Register(mux, sessions)

	auditCount := func() int {
		var n int
		if err := pool.QueryRow(ctx,
			`select count(*) from audit_logs where actor_id = $1 and action = 'site.create'`, adminID,
		).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := auditCount()

	invalid := []string{
		`{"name":""}`,
		`{"name":"   "}`,
		fmt.Sprintf(`{"name":%q}`, strings.Repeat("a", 101)),
		fmt.Sprintf(`{"name":"ok","description":%q}`, strings.Repeat("d", 501)),
	}
	for _, body := range invalid {
		rec := doJSON(mux, http.MethodPost, "/api/sites", cookie, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法请求 %s 状态码 = %d, 期望 400，响应 %s", body, rec.Code, rec.Body.String())
		}
	}
	if got := auditCount(); got != before {
		t.Fatalf("非法请求后 site.create 审计数 = %d, 期望保持 %d", got, before)
	}

	siteName := "站点-" + uuid.NewString()
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from sites where name = $1`, siteName)
	})
	rec := doJSON(mux, http.MethodPost, "/api/sites", cookie,
		fmt.Sprintf(`{"name":"  %s  ","description":"d"}`, siteName))
	if rec.Code != http.StatusCreated {
		t.Fatalf("合法请求状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	var site inventory.Site
	if err := json.Unmarshal(rec.Body.Bytes(), &site); err != nil {
		t.Fatal(err)
	}
	if site.Name != siteName {
		t.Fatalf("返回站点名称 = %q, 期望去空白后的 %q", site.Name, siteName)
	}
	if got := auditCount(); got != before+1 {
		t.Fatalf("合法请求后 site.create 审计数 = %d, 期望 %d", got, before+1)
	}
}

// integrationPool 连接测试库，未配置时跳过
func integrationPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// 不假设共享库已迁移，测试自己保证表结构就绪
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

// insertTestUser 插入随机用户名用户，返回主键
func insertTestUser(t *testing.T, pool *pgxpool.Pool, admin bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := pool.QueryRow(context.Background(),
		`insert into users (username, display_name, source, is_platform_admin)
		 values ($1, $2, 'local', $3) returning id`,
		fmt.Sprintf("inv-test-%s", uuid.NewString()), "库存测试", admin,
	).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, id)
	})
	return id
}

// insertTestGrant 为指定用户写入一条无资源限定的全局授权
func insertTestGrant(t *testing.T, pool *pgxpool.Pool, userID uuid.UUID, actions []rbac.Action, scopeType string, ids []uuid.UUID) {
	t.Helper()
	actionStrings := make([]string, 0, len(actions))
	for _, a := range actions {
		actionStrings = append(actionStrings, string(a))
	}
	if ids == nil {
		ids = []uuid.UUID{}
	}
	if _, err := pool.Exec(context.Background(),
		`insert into grants (subject_id, actions, scope_type, scope_ids, scope_tags)
		 values ($1, $2, $3, $4, '{}'::jsonb)`,
		userID, actionStrings, scopeType, ids,
	); err != nil {
		t.Fatal(err)
	}
}

// insertTestHost 直接插入一台主机，返回主键
func insertTestHost(t *testing.T, pool *pgxpool.Pool, nodeID uuid.UUID, domainID *uuid.UUID, suffix string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(),
		`insert into hosts (node_id, name, address, port, domain_id)
		 values ($1, $2, $3, 22, $4) returning id`,
		nodeID, "outside-"+suffix, "10.8.9.9", domainID,
	).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// newTestSession 为用户创建会话并返回 Cookie
func newTestSession(t *testing.T, sessions *auth.Sessions, userID uuid.UUID) *http.Cookie {
	t.Helper()
	token, err := sessions.Create(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: sessionCookieName, Value: token}
}

// doJSON 以指定方法发送 JSON 请求，可携带 Cookie
func doJSON(h http.Handler, method, path string, cookie *http.Cookie, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
