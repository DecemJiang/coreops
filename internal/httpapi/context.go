// 文件名: context.go
// 描述: 在请求上下文中携带当前登录用户
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"

	"github.com/coreops/coreops/internal/auth"
)

// userCtxKey 用户上下文键，使用独立类型避免与其他包冲突
type userCtxKey struct{}

// withUser 把已认证用户写入上下文
func withUser(ctx context.Context, user auth.User) context.Context {
	return context.WithValue(ctx, userCtxKey{}, user)
}

// UserFrom 从上下文取出当前登录用户
func UserFrom(ctx context.Context) (auth.User, bool) {
	user, ok := ctx.Value(userCtxKey{}).(auth.User)
	return user, ok
}
