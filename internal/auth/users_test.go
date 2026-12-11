// 文件名: users_test.go
// 描述: LDAP 用户映射到本地用户表的单元与集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/db"
)

// fakeLDAPAuth 返回预置的 LDAP 主体
type fakeLDAPAuth struct {
	principal Principal
	err       error
}

// Name 返回认证器名称
func (f fakeLDAPAuth) Name() string { return "ldap" }

// Authenticate 返回预置主体与错误
func (f fakeLDAPAuth) Authenticate(context.Context, string, string) (Principal, error) {
	return f.principal, f.err
}

// fakeUpserter 记录调用并返回预置用户
type fakeUpserter struct {
	user       User
	err        error
	usernames  []string
	displaySet []string
}

// Upsert 记录参数并返回预置结果
func (f *fakeUpserter) Upsert(_ context.Context, username, displayName string) (User, error) {
	f.usernames = append(f.usernames, username)
	f.displaySet = append(f.displaySet, displayName)
	return f.user, f.err
}

// TestLDAPProvisionerSetsUserID 校验 LDAP 认证成功后回填本地用户主键
func TestLDAPProvisionerSetsUserID(t *testing.T) {
	userID := uuid.New()
	users := &fakeUpserter{user: User{ID: userID, Username: "alice", DisplayName: "Alice", Source: "ldap"}}
	authn := NewLDAPProvisioner(fakeLDAPAuth{
		principal: Principal{Username: "alice", DisplayName: "alice", Source: "ldap"},
	}, users)

	p, err := authn.Authenticate(context.Background(), "alice", "secret")
	if err != nil {
		t.Fatalf("认证应通过: %v", err)
	}
	if p.ID != userID || p.DisplayName != "Alice" || p.Source != "ldap" {
		t.Fatalf("主体信息未回填: %+v", p)
	}
	if len(users.usernames) != 1 || users.usernames[0] != "alice" {
		t.Fatalf("应按用户名映射用户: %+v", users.usernames)
	}
}

// TestLDAPProvisionerStopsOnAuthFailure 校验认证失败时不再写用户
func TestLDAPProvisionerStopsOnAuthFailure(t *testing.T) {
	users := &fakeUpserter{}
	authn := NewLDAPProvisioner(fakeLDAPAuth{err: ErrInvalidCredentials}, users)

	if _, err := authn.Authenticate(context.Background(), "alice", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("应返回 ErrInvalidCredentials，实际 %v", err)
	}
	if len(users.usernames) != 0 {
		t.Fatal("认证失败时不应写用户")
	}
}

// TestLDAPProvisionerMapsStoreErrors 校验用户映射失败按不可用或凭据错误处理
func TestLDAPProvisionerMapsStoreErrors(t *testing.T) {
	conflict := NewLDAPProvisioner(fakeLDAPAuth{principal: Principal{Username: "alice"}},
		&fakeUpserter{err: ErrInvalidCredentials})
	if _, err := conflict.Authenticate(context.Background(), "alice", "secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("用户名冲突应返回 ErrInvalidCredentials，实际 %v", err)
	}

	broken := NewLDAPProvisioner(fakeLDAPAuth{principal: Principal{Username: "alice"}},
		&fakeUpserter{err: errors.New("db down")})
	if _, err := broken.Authenticate(context.Background(), "alice", "secret"); !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("存储错误应返回 ErrAuthUnavailable，实际 %v", err)
	}
}

// TestLDAPUserStoreUpsertIsIdempotent 校验同一用户名多次登录复用同一条用户记录
func TestLDAPUserStoreUpsertIsIdempotent(t *testing.T) {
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

	username := fmt.Sprintf("ldap-test-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})

	store := NewLDAPUserStore(pool)
	first, err := store.Upsert(ctx, username, "LDAP 用户")
	if err != nil {
		t.Fatalf("首次写入: %v", err)
	}
	second, err := store.Upsert(ctx, username, "LDAP 用户改名")
	if err != nil {
		t.Fatalf("二次写入: %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("应复用同一用户，首次 %s，二次 %s", first.ID, second.ID)
	}
	if second.Source != "ldap" || second.DisplayName != "LDAP 用户改名" {
		t.Fatalf("用户信息不符: %+v", second)
	}

	var count int
	var hash *string
	if err := pool.QueryRow(ctx,
		`select count(*), max(password_hash) from users where username = $1`, username,
	).Scan(&count, &hash); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("用户记录数 = %d, 期望 1", count)
	}
	if hash != nil {
		t.Fatal("LDAP 用户不应有密码哈希")
	}
}

// TestLDAPUserStoreRejectsLocalUser 校验同名本地账号不会被 LDAP 登录接管
func TestLDAPUserStoreRejectsLocalUser(t *testing.T) {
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

	username := fmt.Sprintf("ldap-conflict-%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx,
		`insert into users (username, display_name, source) values ($1, $2, 'local')`,
		username, "本地用户",
	); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where username = $1`, username)
	})

	store := NewLDAPUserStore(pool)
	if _, err := store.Upsert(ctx, username, "LDAP 用户"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("同名本地账号应返回 ErrInvalidCredentials，实际 %v", err)
	}
}
