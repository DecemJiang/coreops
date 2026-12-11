// 文件名: multi_test.go
// 描述: 组合认证器的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"testing"
)

// stubAuthenticator 返回预置结果的认证器，供组合认证测试使用
type stubAuthenticator struct {
	name      string
	principal Principal
	err       error
}

// Name 返回预置名称
func (s stubAuthenticator) Name() string { return s.name }

// Authenticate 返回预置主体与错误
func (s stubAuthenticator) Authenticate(context.Context, string, string) (Principal, error) {
	return s.principal, s.err
}

// TestMultiTriesNextAfterInvalidCredentials 校验前一个认证器拒绝后继续尝试下一个
func TestMultiTriesNextAfterInvalidCredentials(t *testing.T) {
	local := stubAuthenticator{name: "local", err: ErrInvalidCredentials}
	ldap := stubAuthenticator{name: "ldap", principal: Principal{Username: "alice", Source: "ldap"}}

	p, err := Multi{local, ldap}.Authenticate(context.Background(), "alice", "secret")
	if err != nil {
		t.Fatalf("应回落到 LDAP 并成功: %v", err)
	}
	if p.Source != "ldap" {
		t.Fatalf("应返回 LDAP 主体: %+v", p)
	}
}

// TestMultiReturnsUnavailableWhenAllFail 校验全部失败时保留不可用错误
func TestMultiReturnsUnavailableWhenAllFail(t *testing.T) {
	local := stubAuthenticator{name: "local", err: ErrInvalidCredentials}
	ldap := stubAuthenticator{name: "ldap", err: ErrAuthUnavailable}

	_, err := Multi{local, ldap}.Authenticate(context.Background(), "alice", "secret")
	if !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("应返回 ErrAuthUnavailable，实际 %v", err)
	}
}
