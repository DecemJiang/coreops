// 文件名: auth.go
// 描述: 登录、登出与当前用户接口
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
)

// loginRequest 登录请求体
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// meResponse 当前用户响应体
type meResponse struct {
	ID              string `json:"id"`
	Username        string `json:"username"`
	DisplayName     string `json:"display_name"`
	IsPlatformAdmin bool   `json:"is_platform_admin"`
}

// Login 处理登录：校验凭据、先写审计再创建会话并下发 Cookie
func Login(authn auth.Authenticator, sessions *auth.Sessions, auditor *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req loginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		principal, err := authn.Authenticate(r.Context(), req.Username, req.Password)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}

		// 先写审计，失败则不创建会话
		if !writeAudit(w, r, auditor, audit.Entry{
			ActorID:    &principal.ID,
			Action:     "auth.login",
			TargetType: "user",
			TargetID:   principal.ID.String(),
			Detail:     map[string]any{"username": principal.Username},
		}) {
			return
		}

		token, err := sessions.Create(r.Context(), principal.ID)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   r.TLS != nil, // 本地 HTTP 开发不启用 Secure
			SameSite: http.SameSiteLaxMode,
		})
		writeJSON(w, http.StatusOK, map[string]string{"username": principal.Username})
	}
}

// Logout 删除当前会话并清除 Cookie；先写审计，失败则不删除会话
func Logout(sessions *auth.Sessions, auditor *audit.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			// 会话有效时以对应用户为审计主体；无效会话直接清理 Cookie
			user, lookupErr := sessions.Lookup(r.Context(), cookie.Value)
			if lookupErr != nil && !errors.Is(lookupErr, auth.ErrSessionInvalid) {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if lookupErr == nil {
				if !writeAudit(w, r, auditor, audit.Entry{
					ActorID:    &user.ID,
					Action:     "auth.logout",
					TargetType: "user",
					TargetID:   user.ID.String(),
					Detail:     map[string]any{"username": user.Username},
				}) {
					return
				}
			}
			if err := sessions.Delete(r.Context(), cookie.Value); err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
		}
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   r.TLS != nil,
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

// Me 返回当前登录用户
func Me(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, meResponse{
		ID:              user.ID.String(),
		Username:        user.Username,
		DisplayName:     user.DisplayName,
		IsPlatformAdmin: user.IsPlatformAdmin,
	})
}

// writeAudit 写审计，失败时返回 500 并返回 false，调用方必须中止后续动作
func writeAudit(w http.ResponseWriter, r *http.Request, auditor *audit.Service, e audit.Entry) bool {
	if err := auditor.Log(r.Context(), e); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return false
	}
	return true
}

// auditActor 从请求上下文取当前用户 ID 作为审计主体
func auditActor(r *http.Request) *uuid.UUID {
	user, ok := UserFrom(r.Context())
	if !ok {
		return nil
	}
	id := user.ID
	return &id
}

// writeJSON 以 JSON 写回响应
func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
