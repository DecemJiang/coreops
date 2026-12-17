// 文件名: repo_test.go
// 描述: inventory PostgreSQL 仓储的集成测试，验证有效授权展开组与角色
// 作者: 江超欢
// 创建日期: 2026-12-15
package inventory

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/rbac"
)

// TestListGrantsForUserExpandsGroupsAndRoles 集成：有效授权合并直接授权、组授权与角色动作，移除成员后组授权失效
func TestListGrantsForUserExpandsGroupsAndRoles(t *testing.T) {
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
	userID := uuid.New()
	groupID := uuid.New()
	roleID := uuid.New()
	suffix := uuid.NewString()

	if _, err := pool.Exec(ctx,
		`insert into users (id, username, display_name, source) values ($1, $2, '', 'local')`,
		userID, "u-"+suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into user_groups (id, name, description) values ($1, $2, '')`,
		groupID, "g-"+suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into user_group_members (group_id, user_id) values ($1, $2)`,
		groupID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`insert into roles (id, name, description, actions) values ($1, $2, '', $3)`,
		roleID, "r-"+suffix, []string{string(rbac.ActionMonitorView)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from grants where subject_id in ($1, $2)`, userID, groupID)
		pool.Exec(ctx, `delete from user_group_members where group_id = $1`, groupID)
		pool.Exec(ctx, `delete from user_groups where id = $1`, groupID)
		pool.Exec(ctx, `delete from roles where id = $1`, roleID)
		pool.Exec(ctx, `delete from users where id = $1`, userID)
	})

	direct, err := store.CreateGrant(ctx, rbac.Grant{
		SubjectID: userID,
		Actions:   []rbac.Action{rbac.ActionHostTerminal},
		ScopeType: "global",
	})
	if err != nil {
		t.Fatal(err)
	}
	groupGrant, err := store.CreateGrant(ctx, rbac.Grant{
		SubjectType: "group",
		SubjectID:   groupID,
		Actions:     []rbac.Action{},
		RoleID:      &roleID,
		ScopeType:   "global",
	})
	if err != nil {
		t.Fatal(err)
	}

	grants, err := store.ListGrantsForUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 2 {
		t.Fatalf("有效授权条数 = %d, 期望 2: %+v", len(grants), grants)
	}
	var actions []rbac.Action
	seenDirect := false
	seenGroup := false
	for _, g := range grants {
		if g.SubjectID != userID {
			t.Fatalf("SubjectID = %s, 期望用户 %s", g.SubjectID, userID)
		}
		if g.Actions == nil {
			t.Fatalf("Actions 不应为 nil")
		}
		actions = append(actions, g.Actions...)
		if g.ID == direct.ID {
			seenDirect = true
		}
		if g.ID == groupGrant.ID {
			seenGroup = true
		}
	}
	if !seenDirect || !seenGroup {
		t.Fatalf("未同时返回直接授权与组授权: direct=%v group=%v", seenDirect, seenGroup)
	}
	for _, want := range []rbac.Action{rbac.ActionHostTerminal, rbac.ActionMonitorView} {
		if !slices.Contains(actions, want) {
			t.Fatalf("动作并集缺少 %q: %+v", want, actions)
		}
	}

	if _, err := pool.Exec(ctx,
		`delete from user_group_members where group_id = $1 and user_id = $2`,
		groupID, userID); err != nil {
		t.Fatal(err)
	}
	grants, err = store.ListGrantsForUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].ID != direct.ID {
		t.Fatalf("移除成员后应只剩直接授权: %+v", grants)
	}
	for _, g := range grants {
		if slices.Contains(g.Actions, rbac.ActionMonitorView) {
			t.Fatalf("移除成员后不应再含组角色动作: %+v", grants)
		}
	}
}

// TestCreateHostWithAccountTransactional 集成：审计失败时主机与账户整体回滚，成功时同一事务写入主机密钥与账户密文
func TestCreateHostWithAccountTransactional(t *testing.T) {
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
	suffix := uuid.NewString()
	site, err := store.CreateSite(ctx, "site-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.CreateNode(ctx, site.ID, "node-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		pool.Exec(ctx, `delete from host_accounts where host_id in (select id from hosts where node_id = $1)`, node.ID)
		pool.Exec(ctx, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(ctx, `delete from nodes where id = $1`, node.ID)
		pool.Exec(ctx, `delete from sites where id = $1`, site.ID)
	})

	ciphertext := []byte{0x01, 0x02, 0x03}
	failedHostID := uuid.New()
	_, err = store.CreateHostWithAccount(ctx,
		Host{
			ID: failedHostID, NodeID: node.ID, Name: "fail-" + suffix,
			Address: "10.0.0.1", Port: 22, OS: "linux", SSHHostKey: "SHA256:fail",
			Tags: map[string]string{"env": "test"},
		},
		HostAccount{
			HostID: failedHostID, Alias: "root", Username: "root",
			AuthType: "password", CredentialCiphertext: ciphertext,
		},
		func(context.Context, pgx.Tx) error { return errors.New("audit down") },
	)
	if err == nil {
		t.Fatal("审计失败时 CreateHostWithAccount 应返回错误")
	}
	if _, err := store.GetHost(ctx, failedHostID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("审计失败后主机不应落库: err=%v", err)
	}
	if _, err := store.GetHostAccount(ctx, failedHostID, "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("审计失败后账户不应落库: err=%v", err)
	}

	auditCalled := false
	host, err := store.CreateHostWithAccount(ctx,
		Host{
			NodeID: node.ID, Name: "ok-" + suffix,
			Address: "10.0.0.2", Port: 22, OS: "linux", SSHHostKey: "SHA256:ok",
			Tags: map[string]string{"env": "prod"},
		},
		HostAccount{
			Alias: "deploy", Username: "deploy",
			AuthType: "password", CredentialCiphertext: ciphertext,
		},
		func(context.Context, pgx.Tx) error {
			auditCalled = true
			return nil
		},
	)
	if err != nil {
		t.Fatalf("创建主机与账户失败: %v", err)
	}
	if host.ID == uuid.Nil {
		t.Fatal("主机 ID 应自动生成")
	}
	if !auditCalled {
		t.Fatal("应调用 auditFn")
	}
	if host.SSHHostKey != "SHA256:ok" {
		t.Fatalf("SSHHostKey = %q, 期望 SHA256:ok", host.SSHHostKey)
	}
	gotHost, err := store.GetHost(ctx, host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotHost.SSHHostKey != "SHA256:ok" {
		t.Fatalf("落库 SSHHostKey = %q, 期望 SHA256:ok", gotHost.SSHHostKey)
	}
	gotAccount, err := store.GetHostAccount(ctx, host.ID, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	if gotAccount.HostID != host.ID {
		t.Fatalf("账户 HostID = %s, 期望主机 %s", gotAccount.HostID, host.ID)
	}
	if !bytes.Equal(gotAccount.CredentialCiphertext, ciphertext) {
		t.Fatalf("账户凭据密文 = %x, 期望 %x", gotAccount.CredentialCiphertext, ciphertext)
	}
}
