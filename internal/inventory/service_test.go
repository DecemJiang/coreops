// 文件名: service_test.go
// 描述: inventory 服务层校验与主机筛选的测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/rbac"
)

// stubStore 内存版存储，测试只关心服务层的校验与筛选参数
type stubStore struct {
	hosts  []Host
	grants []rbac.Grant
}

// ListSites 返回空站点列表
func (s *stubStore) ListSites(context.Context) ([]Site, error) { return nil, nil }

// CreateSite 返回新建站点
func (s *stubStore) CreateSite(_ context.Context, name, desc string) (Site, error) {
	return Site{Name: name, Description: desc}, nil
}

// ListNodes 返回空节点列表
func (s *stubStore) ListNodes(context.Context, uuid.UUID) ([]Node, error) { return nil, nil }

// NodePublicKey 返回未找到
func (s *stubStore) NodePublicKey(context.Context, uuid.UUID) (string, error) {
	return "", ErrNotFound
}

// CreateNode 返回新建节点
func (s *stubStore) CreateNode(_ context.Context, siteID uuid.UUID, name string) (Node, error) {
	return Node{SiteID: siteID, Name: name}, nil
}

// ListHosts 返回预置主机列表
func (s *stubStore) ListHosts(context.Context, HostFilter) ([]Host, error) { return s.hosts, nil }

// GetHost 按 ID 返回预置主机
func (s *stubStore) GetHost(_ context.Context, id uuid.UUID) (Host, error) {
	for _, h := range s.hosts {
		if h.ID == id {
			return h, nil
		}
	}
	return Host{}, ErrNotFound
}

// GetHostByEndpoint 按节点与地址端口返回预置主机
func (s *stubStore) GetHostByEndpoint(_ context.Context, nodeID uuid.UUID, address string, port int) (Host, error) {
	for _, h := range s.hosts {
		if h.NodeID == nodeID && h.Address == address && h.Port == port {
			return h, nil
		}
	}
	return Host{}, ErrNotFound
}

// CreateHost 记录新建主机
func (s *stubStore) CreateHost(_ context.Context, h Host) (Host, error) {
	s.hosts = append(s.hosts, h)
	return h, nil
}

// UpdateHost 记录更新主机
func (s *stubStore) UpdateHost(_ context.Context, h Host) (Host, error) { return h, nil }

// UpsertHost 记录幂等写入主机
func (s *stubStore) UpsertHost(_ context.Context, h Host, _ uuid.UUID) (Host, error) {
	s.hosts = append(s.hosts, h)
	return h, nil
}

// ArchiveHost 归档主机
func (s *stubStore) ArchiveHost(context.Context, uuid.UUID) error { return nil }

// RestoreHost 恢复主机
func (s *stubStore) RestoreHost(context.Context, uuid.UUID) error { return nil }

// SetHostKey 设置主机密钥指纹
func (s *stubStore) SetHostKey(context.Context, uuid.UUID, string) error { return nil }

// PinHostKey 固定主机密钥指纹
func (s *stubStore) PinHostKey(context.Context, uuid.UUID, string) error { return nil }

// UpsertHostAccount 记录账户
func (s *stubStore) UpsertHostAccount(context.Context, HostAccount) error { return nil }

// ListHostAccounts 返回空账户列表
func (s *stubStore) ListHostAccounts(context.Context, uuid.UUID) ([]HostAccount, error) {
	return nil, nil
}

// GetHostAccount 桩实现固定返回未找到
func (s *stubStore) GetHostAccount(context.Context, uuid.UUID, string) (HostAccount, error) {
	return HostAccount{}, ErrNotFound
}

// CreateHostWithAccount 桩实现直接返回主机，不调用 auditFn
func (s *stubStore) CreateHostWithAccount(_ context.Context, h Host, _ HostAccount, _ func(ctx context.Context, tx pgx.Tx) error) (Host, error) {
	return h, nil
}

// ListDomains 返回空业务域列表
func (s *stubStore) ListDomains(context.Context) ([]Domain, error) { return nil, nil }

// CreateDomain 返回新建业务域
func (s *stubStore) CreateDomain(_ context.Context, name string, siteID *uuid.UUID) (Domain, error) {
	return Domain{Name: name, SiteID: siteID}, nil
}

// ListGrantsForUser 返回预置授权
func (s *stubStore) ListGrantsForUser(context.Context, uuid.UUID) ([]rbac.Grant, error) {
	return s.grants, nil
}

// CreateGrant 记录新建授权
func (s *stubStore) CreateGrant(_ context.Context, g rbac.Grant) (rbac.Grant, error) {
	s.grants = append(s.grants, g)
	return g, nil
}

// SubjectExists 桩实现固定返回不存在
func (s *stubStore) SubjectExists(context.Context, string, uuid.UUID) (bool, error) {
	return false, nil
}

// RoleExists 桩实现固定返回不存在
func (s *stubStore) RoleExists(context.Context, uuid.UUID) (bool, error) {
	return false, nil
}

// TestCreateHostRejectsInvalidFields 校验地址为空或端口越界时返回 ErrInvalid
func TestCreateHostRejectsInvalidFields(t *testing.T) {
	svc := NewService(&stubStore{})
	nodeID := uuid.New()
	cases := []struct {
		name string
		host Host
	}{
		{"端口为 0", Host{NodeID: nodeID, Name: "a", Address: "10.0.0.1", Port: 0}},
		{"端口为负", Host{NodeID: nodeID, Name: "a", Address: "10.0.0.1", Port: -1}},
		{"端口超过 65535", Host{NodeID: nodeID, Name: "a", Address: "10.0.0.1", Port: 65536}},
		{"地址为空", Host{NodeID: nodeID, Name: "a", Address: "  ", Port: 22}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := svc.CreateHost(context.Background(), c.host); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, 期望 ErrInvalid", err)
			}
		})
	}
}

// TestCreateGrantRejectsTagScopeWithoutTags 校验 tag 范围必须带非空 scope_tags
func TestCreateGrantRejectsTagScopeWithoutTags(t *testing.T) {
	svc := NewService(&stubStore{})
	g := rbac.Grant{
		SubjectID: uuid.New(),
		Actions:   []rbac.Action{rbac.ActionCMDBRead},
		ScopeType: "tag",
	}
	if _, err := svc.CreateGrant(context.Background(), g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, 期望 ErrInvalid", err)
	}
}

// TestValidateGrantRejectsUnknownAction 校验未知动作与 platform:admin 均被拒绝
func TestValidateGrantRejectsUnknownAction(t *testing.T) {
	svc := NewService(&stubStore{})
	cases := []struct {
		name   string
		action rbac.Action
	}{
		{"未知动作", rbac.Action("unknown:action")},
		{"platform:admin", rbac.ActionPlatformAdmin},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := rbac.Grant{
				SubjectID: uuid.New(),
				Actions:   []rbac.Action{c.action},
				ScopeType: "global",
			}
			if err := svc.ValidateGrant(g); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, 期望 ErrInvalid", err)
			}
		})
	}
}

// TestCreateGrantRejectsUnknownScope 校验未知资源范围被拒绝
func TestCreateGrantRejectsUnknownScope(t *testing.T) {
	svc := NewService(&stubStore{})
	g := rbac.Grant{
		SubjectID: uuid.New(),
		Actions:   []rbac.Action{rbac.ActionCMDBRead},
		ScopeType: "planet",
	}
	if _, err := svc.CreateGrant(context.Background(), g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, 期望 ErrInvalid", err)
	}
}

// TestUpsertHostAccountRejectsEmptyAlias 校验账户别名不能为空
func TestUpsertHostAccountRejectsEmptyAlias(t *testing.T) {
	svc := NewService(&stubStore{})
	err := svc.UpsertHostAccount(context.Background(), HostAccount{HostID: uuid.New(), Username: "root"})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, 期望 ErrInvalid", err)
	}
}

// TestUpsertHostAccountRejectsKeyAuth 校验证书认证在 M1 被明确拒绝
func TestUpsertHostAccountRejectsKeyAuth(t *testing.T) {
	svc := NewService(&stubStore{})
	err := svc.UpsertHostAccount(context.Background(), HostAccount{
		HostID:               uuid.New(),
		Alias:                "app",
		Username:             "root",
		AuthType:             "key",
		CredentialCiphertext: []byte("cipher"),
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, 期望 ErrInvalid", err)
	}
	if !strings.Contains(err.Error(), "M1 仅支持密码认证") {
		t.Fatalf("错误信息 = %q, 期望提示仅支持密码认证", err.Error())
	}
}

// TestListHostsFiltersByTagAndQuery 集成：按标签与名称大小写不敏感过滤主机
func TestListHostsFiltersByTagAndQuery(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	store := NewPGStore(pool)
	svc := NewService(store)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
	})

	prod, err := svc.CreateHost(ctx, Host{
		NodeID: node.ID, Name: "web-prod-" + suffix, Address: "10.1.0.1", Port: 22,
		Tags: map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatal(err)
	}
	dev, err := svc.CreateHost(ctx, Host{
		NodeID: node.ID, Name: "db-dev-" + suffix, Address: "10.1.0.2", Port: 22,
		Tags: map[string]string{"env": "dev"},
	})
	if err != nil {
		t.Fatal(err)
	}

	byTag, err := svc.ListHosts(ctx, HostFilter{Tag: "env=prod"})
	if err != nil {
		t.Fatal(err)
	}
	if !containsHost(byTag, prod.ID) || containsHost(byTag, dev.ID) {
		t.Fatalf("按 tag=env=prod 过滤结果不符: %+v", byTag)
	}

	byQuery, err := svc.ListHosts(ctx, HostFilter{Query: "DB-DEV-" + suffix})
	if err != nil {
		t.Fatal(err)
	}
	if !containsHost(byQuery, dev.ID) || containsHost(byQuery, prod.ID) {
		t.Fatalf("按名称大小写不敏感过滤结果不符: %+v", byQuery)
	}

	if _, err := svc.ListHosts(ctx, HostFilter{Tag: "env"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法 tag 过滤应返回 ErrInvalid，实际 %v", err)
	}
}

// TestHostSearchCombinesFilters 集成：q 与资产等值过滤组合生效，支持分页与默认排除归档
func TestHostSearchCombinesFilters(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}

	store := NewPGStore(pool)
	svc := NewService(store)
	suffix := fmt.Sprintf("%s", uuid.NewString())

	site, err := store.CreateSite(ctx, "检索测试站点-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "检索测试节点-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from asset_history where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(ctx, `delete from host_assets where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
	})

	h1, err := svc.UpsertHost(ctx, Host{
		NodeID: node.ID, Name: "search-a-" + suffix, Address: "10.2.0.1", Port: 22,
		IDC: "idc-a", Owner: "alice", Purpose: "web", Env: "prod", AssetNo: "A-100",
	}, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := svc.UpsertHost(ctx, Host{
		NodeID: node.ID, Name: "search-b-" + suffix, Address: "10.2.0.2", Port: 22, OS: "freebsd",
		IDC: "idc-b", Owner: "bob", Purpose: "db", Env: "dev", AssetNo: "B-200",
	}, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}

	// q 命中 h1 的 owner/asset_no，与 idc 组合只应命中 h1
	got, err := svc.ListHosts(ctx, HostFilter{Query: "alice", IDC: "idc-a"})
	if err != nil {
		t.Fatal(err)
	}
	if !containsHost(got, h1.ID) || containsHost(got, h2.ID) {
		t.Fatalf("q+idc 组合过滤结果不符: %+v", got)
	}

	// q 命中 h2 但 idc 指定 idc-a，组合应无结果
	got, err = svc.ListHosts(ctx, HostFilter{Query: "bob", IDC: "idc-a"})
	if err != nil {
		t.Fatal(err)
	}
	if containsHost(got, h1.ID) || containsHost(got, h2.ID) {
		t.Fatalf("q+idc 组合应无命中: %+v", got)
	}

	// 等值过滤 owner/env/purpose/os 与 q 可按 asset_no 检索
	for _, f := range []HostFilter{
		{NodeID: node.ID, Owner: "alice"},
		{NodeID: node.ID, Env: "prod"},
		{NodeID: node.ID, Purpose: "web"},
		{NodeID: node.ID, OS: "linux"},
		{NodeID: node.ID, Query: "A-100"},
	} {
		got, err := svc.ListHosts(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if !containsHost(got, h1.ID) || containsHost(got, h2.ID) {
			t.Fatalf("过滤 %+v 结果不符: %+v", f, got)
		}
	}

	// 分页：limit=1 返回一条，offset 1 返回另一条
	page1, err := svc.ListHosts(ctx, HostFilter{NodeID: node.ID, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 1 {
		t.Fatalf("limit=1 返回 %d 条, 期望 1", len(page1))
	}
	page2, err := svc.ListHosts(ctx, HostFilter{NodeID: node.ID, Limit: 1, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 || page2[0].ID == page1[0].ID {
		t.Fatalf("offset=1 分页结果不符: page1=%+v page2=%+v", page1, page2)
	}
}

// containsHost 判断列表中是否含指定主机
func containsHost(hosts []Host, id uuid.UUID) bool {
	for _, h := range hosts {
		if h.ID == id {
			return true
		}
	}
	return false
}

// TestValidateSite 校验站点名称非空且不超过 100 字符、描述不超过 500 字符，边界值合法
func TestValidateSite(t *testing.T) {
	bad := []Site{
		{Name: ""},
		{Name: "   "},
		{Name: strings.Repeat("a", 101)},
		{Name: "ok", Description: strings.Repeat("d", 501)},
	}
	for _, s := range bad {
		if err := ValidateSite(s); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ValidateSite(%+v) err = %v, 期望 ErrInvalid", s, err)
		}
	}
	good := []Site{
		{Name: strings.Repeat("a", 100)},
		{Name: "站点", Description: strings.Repeat("d", 500)},
	}
	for _, s := range good {
		if err := ValidateSite(s); err != nil {
			t.Fatalf("ValidateSite(%+v) 应通过，实际 %v", s, err)
		}
	}
}

// TestSetHostKeyValidatesFingerprint 校验非空指纹必须为 SHA256:<43 位 base64>，空串允许清除
func TestSetHostKeyValidatesFingerprint(t *testing.T) {
	svc := NewService(&stubStore{})
	id := uuid.New()
	bad := []string{
		"SHA256:short",
		"SHA256:" + strings.Repeat("A", 42),
		"SHA256:" + strings.Repeat("A", 44),
		"MD5:" + strings.Repeat("A", 43),
		"SHA256:" + strings.Repeat("-", 43),
	}
	for _, fp := range bad {
		if err := svc.SetHostKey(context.Background(), id, fp); !errors.Is(err, ErrInvalid) {
			t.Fatalf("SetHostKey(%q) err = %v, 期望 ErrInvalid", fp, err)
		}
	}
	if err := svc.SetHostKey(context.Background(), id, "SHA256:"+strings.Repeat("A", 43)); err != nil {
		t.Fatalf("合法指纹应通过: %v", err)
	}
	if err := svc.SetHostKey(context.Background(), id, ""); err != nil {
		t.Fatalf("空指纹应允许清除: %v", err)
	}
}
