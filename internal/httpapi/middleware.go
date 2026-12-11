// 文件名: middleware.go
// 描述: HTTP 认证中间件，校验会话并把用户放入请求上下文
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"net/http"

	"github.com/coreops/coreops/internal/auth"
)

// sessionCookieName 会话 Cookie 名称
const sessionCookieName = "coreops_session"

// RequireUser 返回要求登录的中间件，会话无效时返回 401
func RequireUser(sessions *auth.Sessions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(sessionCookieName)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			user, err := sessions.Lookup(r.Context(), cookie.Value)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(withUser(r.Context(), user)))
		})
	}
}
