// 文件名: multi.go
// 描述: 组合认证器，按顺序尝试本地与 LDAP 认证
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
)

// Multi 依次尝试多个认证器，用于本地管理员在 LDAP 之外保底登录
type Multi []Authenticator

// Name 返回认证器名称
func (m Multi) Name() string {
	return "multi"
}

// Authenticate 依次尝试认证器：任一成功即通过；全部失败时优先返回不可用错误
func (m Multi) Authenticate(ctx context.Context, username, password string) (Principal, error) {
	var unavailable error
	for _, a := range m {
		p, err := a.Authenticate(ctx, username, password)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, ErrInvalidCredentials) {
			unavailable = err
		}
	}
	if unavailable != nil {
		return Principal{}, unavailable
	}
	return Principal{}, ErrInvalidCredentials
}
