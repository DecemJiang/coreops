// 文件名: server.go
// 描述: 中心节点的 HTTP 服务构造与路由注册
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/httpapi"
	"github.com/coreops/coreops/internal/inventory"
)

// Deps 服务运行依赖；Pool 为空时只注册健康检查
type Deps struct {
	Pool *pgxpool.Pool
}

// New 根据配置与依赖构造 HTTP 服务
func New(cfg config.Config, deps Deps) *http.Server {
	mux := http.NewServeMux()
	// 健康检查供负载均衡与容器探针使用，固定返回 ok
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	if deps.Pool != nil {
		sessions := auth.NewSessions(deps.Pool, cfg.SessionTTL)
		local := auth.NewLocal(auth.NewPGUserStore(deps.Pool))
		// 配置了 LDAP 时叠加 LDAP 认证，本地账号仍可保底登录
		var authn auth.Authenticator = local
		if ldapAuth := auth.NewLDAP(auth.LDAPConfig{
			URL:          cfg.LDAPURL,
			BaseDN:       cfg.LDAPBaseDN,
			BindDN:       cfg.LDAPBindDN,
			BindPassword: cfg.LDAPBindPassword,
			UserFilter:   cfg.LDAPUserFilter,
		}, nil); ldapAuth != nil {
			// LDAP 用户落库后才能创建会话，第二次登录复用同一用户
			provisioned := auth.NewLDAPProvisioner(ldapAuth, auth.NewLDAPUserStore(deps.Pool))
			authn = auth.Multi{local, provisioned}
		}
		auditor := audit.New(deps.Pool)
		mux.HandleFunc("POST /api/login", httpapi.Login(authn, sessions, auditor))
		mux.HandleFunc("POST /api/logout", httpapi.Logout(sessions, auditor))
		mux.Handle("GET /api/me", httpapi.RequireUser(sessions)(http.HandlerFunc(httpapi.Me)))
		// inventory 路由全部要求登录，写操作的权限判定在 handler 内经 rbac 完成
		httpapi.NewInventory(inventory.NewPGStore(deps.Pool), auditor).Register(mux, sessions)
	}

	return &http.Server{
		Addr:    cfg.Listen,
		Handler: mux,
	}
}
