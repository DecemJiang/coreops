// 文件名: ldap_test.go
// 描述: LDAP 认证的单元测试，使用假 Binder 与假搜索，不依赖真实 LDAP 服务
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// bindCall 记录一次绑定的参数
type bindCall struct {
	addr     string
	dn       string
	password string
}

// fakeBinder 记录每次 Bind 的参数，并按顺序返回预置错误
type fakeBinder struct {
	calls []bindCall
	errs  []error
}

// Bind 记录参数并返回预置错误；错误用完后一律成功
func (f *fakeBinder) Bind(_ context.Context, addr, bindDN, password string) error {
	f.calls = append(f.calls, bindCall{addr: addr, dn: bindDN, password: password})
	if len(f.calls) <= len(f.errs) {
		return f.errs[len(f.calls)-1]
	}
	return nil
}

// testLDAPConfig 返回一份测试用配置
func testLDAPConfig() LDAPConfig {
	return LDAPConfig{
		URL:          "ldap://ldap.example.com:389",
		BaseDN:       "ou=people,dc=example,dc=com",
		BindDN:       "cn=coreops,dc=example,dc=com",
		BindPassword: "service-secret",
		UserFilter:   "(uid=%s)",
	}
}

// TestEscapeFilter 校验 RFC 4515 特殊字符转义
func TestEscapeFilter(t *testing.T) {
	cases := map[string]string{
		`a*b`:           `a\2ab`,
		`a(b)`:          `a\28b\29`,
		`a\b`:           `a\5cb`,
		"a\x00b":        `a\00b`,
		`*()\` + "\x00": `\2a\28\29\5c\00`,
	}
	for in, want := range cases {
		if got := EscapeFilter(in); got != want {
			t.Errorf("EscapeFilter(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestLDAPUsesUserBindAfterSearch 校验先服务绑定、再搜索、最后用用户 DN 与用户密码绑定
func TestLDAPUsesUserBindAfterSearch(t *testing.T) {
	userDN := "uid=alice,ou=people,dc=example,dc=com"
	binder := &fakeBinder{}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)

	var gotBaseDN, gotFilter string
	ldapAuth.search = func(_ context.Context, baseDN, filter string) (string, error) {
		gotBaseDN, gotFilter = baseDN, filter
		return userDN, nil
	}

	p, err := ldapAuth.Authenticate(context.Background(), "alice", "user-secret")
	if err != nil {
		t.Fatalf("认证应通过: %v", err)
	}
	if p.Username != "alice" || p.Source != "ldap" {
		t.Fatalf("主体信息不符: %+v", p)
	}
	if gotBaseDN != "ou=people,dc=example,dc=com" || gotFilter != "(uid=alice)" {
		t.Fatalf("搜索参数不符: base=%q filter=%q", gotBaseDN, gotFilter)
	}
	if len(binder.calls) != 2 {
		t.Fatalf("应绑定两次，实际 %d 次: %+v", len(binder.calls), binder.calls)
	}
	if binder.calls[0].dn != "cn=coreops,dc=example,dc=com" || binder.calls[0].password != "service-secret" {
		t.Fatalf("第一次应为服务账号绑定: %+v", binder.calls[0])
	}
	if binder.calls[1].dn != userDN || binder.calls[1].password != "user-secret" {
		t.Fatalf("第二次应为用户 DN + 用户密码: %+v", binder.calls[1])
	}
}

// TestLDAPRejectsWhenUserNotFound 校验搜索无结果时拒绝认证且不再尝试用户绑定
func TestLDAPRejectsWhenUserNotFound(t *testing.T) {
	binder := &fakeBinder{}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)
	ldapAuth.search = func(context.Context, string, string) (string, error) {
		return "", nil
	}

	if _, err := ldapAuth.Authenticate(context.Background(), "nobody", "whatever"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("用户不存在应返回 ErrInvalidCredentials，实际 %v", err)
	}
	if len(binder.calls) != 1 {
		t.Fatalf("用户不存在时只应做服务绑定，实际 %d 次", len(binder.calls))
	}
}

// TestLDAPServiceBindFailure 校验服务账号绑定失败时返回 ErrAuthUnavailable
func TestLDAPServiceBindFailure(t *testing.T) {
	binder := &fakeBinder{errs: []error{errors.New("connection refused")}}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)

	_, err := ldapAuth.Authenticate(context.Background(), "alice", "user-secret")
	if !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("服务绑定失败应返回 ErrAuthUnavailable，实际 %v", err)
	}
}

// TestLDAPSearchFailure 校验搜索失败时返回 ErrAuthUnavailable
func TestLDAPSearchFailure(t *testing.T) {
	binder := &fakeBinder{}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)
	ldapAuth.search = func(context.Context, string, string) (string, error) {
		return "", errors.New("search failed")
	}

	_, err := ldapAuth.Authenticate(context.Background(), "alice", "user-secret")
	if !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("搜索失败应返回 ErrAuthUnavailable，实际 %v", err)
	}
}

// TestLDAPUserBindFailure 校验用户密码错误时返回 ErrInvalidCredentials
func TestLDAPUserBindFailure(t *testing.T) {
	binder := &fakeBinder{errs: []error{nil, errors.New("invalid credentials")}}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)
	ldapAuth.search = func(context.Context, string, string) (string, error) {
		return "uid=alice,ou=people,dc=example,dc=com", nil
	}

	_, err := ldapAuth.Authenticate(context.Background(), "alice", "wrong-secret")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("用户绑定失败应返回 ErrInvalidCredentials，实际 %v", err)
	}
}

// TestLDAPEscapesUsernameInFilter 校验用户名中的特殊字符不会改变过滤条件
func TestLDAPEscapesUsernameInFilter(t *testing.T) {
	binder := &fakeBinder{}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)

	var gotFilter string
	ldapAuth.search = func(_ context.Context, _, filter string) (string, error) {
		gotFilter = filter
		return "", nil
	}

	ldapAuth.Authenticate(context.Background(), "a*", "user-secret")
	if gotFilter != `(uid=a\2a)` {
		t.Fatalf("用户名未转义: %q", gotFilter)
	}
}

// TestNewLDAPDisabledWithoutURL 校验未配置 URL 时不启用 LDAP
func TestNewLDAPDisabledWithoutURL(t *testing.T) {
	if NewLDAP(LDAPConfig{}, &fakeBinder{}) != nil {
		t.Fatal("未配置 URL 时 NewLDAP 应返回 nil")
	}
}

// TestNewLDAPDisabledWithoutPlaceholder 校验过滤条件缺少 %s 时禁用，避免匹配到错误用户
func TestNewLDAPDisabledWithoutPlaceholder(t *testing.T) {
	cfg := testLDAPConfig()
	cfg.UserFilter = "(uid=alice)"
	if NewLDAP(cfg, &fakeBinder{}) != nil {
		t.Fatal("过滤条件缺少用户名占位符时 NewLDAP 应返回 nil")
	}
}

// TestLDAPErrorsDoNotLeakDN 校验对外错误不包含用户 DN 等内部信息
func TestLDAPErrorsDoNotLeakDN(t *testing.T) {
	userDN := "uid=alice,ou=people,dc=example,dc=com"
	binder := &fakeBinder{errs: []error{errors.New("bind " + userDN + " failed")}}
	ldapAuth := NewLDAP(testLDAPConfig(), binder)
	ldapAuth.search = func(context.Context, string, string) (string, error) {
		return userDN, nil
	}

	_, err := ldapAuth.Authenticate(context.Background(), "alice", "user-secret")
	if err == nil {
		t.Fatal("期望认证失败")
	}
	if strings.Contains(err.Error(), userDN) {
		t.Fatalf("错误信息泄露了 DN: %v", err)
	}
}
