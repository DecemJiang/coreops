// 文件名: auth.go
// 描述: 登录、登出与当前用户接口
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
)

// 登录失败限流参数：5 分钟内失败 5 次后锁定 5 分钟
const (
	maxLoginFailures   = 5
	loginFailureWindow = 5 * time.Minute
	loginLockout       = 5 * time.Minute
)

// 限流表容量上限与清理间隔：限制攻击者用不同用户名撑大内存，且清理最多每 30 秒一次
const (
	maxThrottleEntries    = 10000
	throttleSweepInterval = 30 * time.Second
)

// loginAttempt 单个 username+客户端 IP 的失败计数
type loginAttempt struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

// LoginThrottle 进程内登录失败限流，键为用户名+客户端 IP 的 SHA-256
type LoginThrottle struct {
	mu        sync.Mutex
	entries   map[string]*loginAttempt
	lastSweep time.Time
}

// NewLoginThrottle 构造登录限流器
func NewLoginThrottle() *LoginThrottle {
	return &LoginThrottle{entries: make(map[string]*loginAttempt)}
}

// Locked 判断键是否处于锁定期
func (t *LoginThrottle) Locked(key string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.maybeSweepLocked(now)
	e, ok := t.entries[key]
	if !ok {
		return false
	}
	return !e.lockedUntil.IsZero() && now.Before(e.lockedUntil)
}

// Fail 记录一次失败；达到阈值后在 5 分钟内锁定该键
func (t *LoginThrottle) Fail(key string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	e, ok := t.entries[key]
	if !ok || now.Sub(e.windowStart) > loginFailureWindow {
		// 达到容量上限时先尝试回收过期条目；仍满则放弃计数，登录本身不受影响
		if !ok && len(t.entries) >= maxThrottleEntries {
			t.maybeSweepLocked(now)
			if len(t.entries) >= maxThrottleEntries {
				return
			}
		}
		e = &loginAttempt{windowStart: now}
		t.entries[key] = e
	}
	e.failures++
	if e.failures >= maxLoginFailures {
		e.lockedUntil = now.Add(loginLockout)
	}
	t.maybeSweepLocked(now)
}

// Reset 登录成功后清除该键的失败计数
func (t *LoginThrottle) Reset(key string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, key)
}

// maybeSweepLocked 最多每 30 秒执行一次全表清理，避免每次登录都扫描整张表
func (t *LoginThrottle) maybeSweepLocked(now time.Time) {
	if !t.lastSweep.IsZero() && now.Sub(t.lastSweep) < throttleSweepInterval {
		return
	}
	t.lastSweep = now
	t.cleanupLocked(now)
}

// cleanupLocked 删除锁定期已过或失败窗口已过期的条目，避免 map 无限增长
func (t *LoginThrottle) cleanupLocked(now time.Time) {
	for key, e := range t.entries {
		if !e.lockedUntil.IsZero() {
			if !now.Before(e.lockedUntil) {
				delete(t.entries, key)
			}
			continue
		}
		if now.Sub(e.windowStart) > loginFailureWindow {
			delete(t.entries, key)
		}
	}
}

// loginThrottleKey 用用户名与客户端 IP 的 SHA-256 组成定长限流键，避免保留原始用户名
func loginThrottleKey(r *http.Request, username string) string {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = host
	}
	sum := sha256.Sum256([]byte(username + "|" + ip))
	return hex.EncodeToString(sum[:])
}

// cookieSecure 按 COREOPS_COOKIE_SECURE 决定 Cookie 是否设置 Secure
func cookieSecure(r *http.Request, mode string) bool {
	switch mode {
	case "true":
		return true
	case "false":
		return false
	default:
		return r.TLS != nil // 本地 HTTP 开发不启用 Secure
	}
}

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

// Login 处理登录：校验限流与凭据、先写审计再创建会话并下发 Cookie
func Login(authn auth.Authenticator, sessions *auth.Sessions, auditor *audit.Service, secureMode string, throttle *LoginThrottle) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		var req loginRequest
		if !decodeJSON(w, r, &req) {
			return
		}

		key := loginThrottleKey(r, req.Username)
		if throttle.Locked(key) {
			http.Error(w, "too many login attempts", http.StatusTooManyRequests)
			return
		}

		principal, err := authn.Authenticate(r.Context(), req.Username, req.Password)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			throttle.Fail(key)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		throttle.Reset(key)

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
			Secure:   cookieSecure(r, secureMode),
			SameSite: http.SameSiteLaxMode,
		})
		writeJSON(w, http.StatusOK, map[string]string{"username": principal.Username})
	}
}

// Logout 删除当前会话并清除 Cookie；先写审计，失败则不删除会话
func Logout(sessions *auth.Sessions, auditor *audit.Service, secureMode string) http.HandlerFunc {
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
			Secure:   cookieSecure(r, secureMode),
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
