// 文件名: server.go
// 描述: 中心节点的 HTTP 服务构造与路由注册
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/admin"
	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/cmdb"
	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/danger"
	"github.com/coreops/coreops/internal/httpapi"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/monitor"
	"github.com/coreops/coreops/internal/nodepkg"
	"github.com/coreops/coreops/internal/nodes"
	"github.com/coreops/coreops/internal/recording"
	"github.com/coreops/coreops/internal/sftp"
	"github.com/coreops/coreops/internal/task"
	"github.com/coreops/coreops/internal/terminal"
	"github.com/coreops/coreops/internal/tunnel"
)

// Deps 服务运行依赖；Pool 为空时只注册健康检查
type Deps struct {
	Pool *pgxpool.Pool
	// Ctx 进程生命周期上下文，取消时调度循环退出；为空时使用 Background
	Ctx context.Context
}

// New 根据配置与依赖构造 HTTP 服务
func New(cfg config.Config, deps Deps) (*http.Server, error) {
	mux := http.NewServeMux()
	// 健康检查供负载均衡与容器探针使用，固定返回 ok
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	// 前端构建产物存在时由中心直接托管；/api 与健康检查之外的路径回退 index.html 以支持前端路由
	if indexExists(cfg.WebDir) {
		mux.Handle("GET /", spaHandler(cfg.WebDir))
	}

	// 节点 CA 首次启动生成，之后复用 <DataDir>/ca 下的证书与私钥；TLS 也需要它校验客户端证书
	var nodeCA *nodes.CA
	if deps.Pool != nil || (cfg.TLSCert != "" && cfg.TLSKey != "") {
		loaded, err := nodes.LoadOrCreateCA(filepath.Join(cfg.DataDir, "ca"))
		if err != nil {
			return nil, fmt.Errorf("加载节点 CA: %w", err)
		}
		nodeCA = loaded
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// 不设置全局 WriteTimeout：WebSocket 连接自行管理读写截止时间
	}
	// 配置了证书即启用 HTTPS；节点注册前无证书，因此客户端证书为“有则校验”
	if cfg.TLSCert != "" && cfg.TLSKey != "" && nodeCA != nil {
		srv.TLSConfig = &tls.Config{
			ClientCAs:  nodeCA.CertPool(),
			ClientAuth: tls.VerifyClientCertIfGiven,
			MinVersion: tls.VersionTLS12,
		}
	}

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
		loginThrottle := httpapi.NewLoginThrottle()
		mux.HandleFunc("POST /api/login",
			httpapi.Login(authn, sessions, auditor, cfg.CookieSecure, loginThrottle))
		mux.HandleFunc("POST /api/logout", httpapi.Logout(sessions, auditor, cfg.CookieSecure))
		mux.Handle("GET /api/me", httpapi.RequireUser(sessions)(http.HandlerFunc(httpapi.Me)))
		// inventory 路由全部要求登录，写操作的权限判定在 handler 内经 rbac 完成
		invStore := inventory.NewPGStore(deps.Pool)
		httpapi.NewInventory(invStore, auditor).Register(mux, sessions)
		// 系统管理接口：用户/用户组/角色/授权，仅平台管理员可访问
		adminStore := admin.NewPGStore(deps.Pool)
		adminSvc := admin.NewService(adminStore)
		httpapi.NewAdmin(adminSvc, invStore, inventory.NewService(invStore), auditor).Register(mux, sessions)
		// CMDB 资产接口：资产读写按主机范围判定，字段定义维护仅全局 cmdb:manage
		httpapi.NewCMDB(cmdb.NewStore(deps.Pool), invStore, auditor).Register(mux, sessions)
		// 节点创建与注册换证：创建走 inventory:manage，注册以一次性令牌为凭据
		registry := nodes.NewRegistry(deps.Pool, nodeCA, auditor)
		httpapi.NewNodes(registry, nodeCA, invStore, auditor).Register(mux, sessions)
		// 节点隧道：注册/心跳落库由 Registry 完成，连接入口要求 mTLS 客户端证书并校验节点未被禁用
		hub := tunnel.NewHub()
		hub.Status = registry
		// 录像分块由中心组装后落到 <DataDir>，key 前缀 recordings/yyyy/mm
		recStorage := recording.NewLocalStorage(cfg.DataDir)
		hub.Recordings = recording.NewUploadSink(deps.Pool, recStorage, filepath.Join(cfg.DataDir, "rec-tmp"))
		httpapi.NewNodeGateway(hub, registry).Register(mux)
		// 主机扫描、批量创建与信息采集：扫描与批量要求全局 inventory:manage，采集按主机范围 cmdb:manage
		httpapi.NewHostOps(invStore, cmdb.NewStore(deps.Pool), httpapi.HostOpsHubPeers(hub), auditor).Register(mux, sessions)
		// 节点升级包：平台管理员上传/列表，节点凭 mTLS 客户端证书下载
		pkgStore := nodepkg.NewStore(deps.Pool, cfg.NodePackageDir)
		httpapi.NewNodePackages(pkgStore, registry, auditor).Register(mux, sessions)
		// 危险命令规则：仅平台管理员维护，规则变更对终端后续输入立即生效
		dangerStore := danger.NewStore(deps.Pool)
		dangerSvc := danger.NewService(dangerStore, auditor)
		httpapi.NewDanger(dangerSvc).Register(mux, sessions)
		// 终端网关：升级前完成授权与节点在线检查，通过后经隧道桥接浏览器与节点
		terminalGW := terminal.NewGateway(invStore, terminal.NewPGSessions(deps.Pool),
			terminal.HubPeers(hub), auditor, httpapi.UserFrom)
		terminalGW.SetDangerRules(dangerSvc)
		mux.Handle("GET /api/hosts/{id}/terminal", httpapi.RequireUser(sessions)(terminalGW))
		// SFTP：授权与审计在 handler 内完成，文件内容分块经隧道转发
		sftpSvc := sftp.NewService(invStore, sftp.HubPeers(hub), auditor, httpapi.UserFrom)
		httpapi.NewSFTP(sftpSvc).Register(mux, sessions)
		// 会话列表与录像回放：属主或 audit:view 可见
		httpapi.NewRecordings(deps.Pool, invStore, recStorage).Register(mux, sessions)
		// 批量任务：创建时展开目标并逐台授权，审计与任务落库 fail-closed
		taskStore := task.NewStore(deps.Pool)
		taskSvc := task.NewService(taskStore, invStore, hub, pkgStore, auditor)
		taskSvc.BackupRetentionDays = cfg.BackupRetentionDays
		httpapi.NewTasks(taskSvc).Register(mux, sessions)
		// 任务调度器：随进程生命周期运行，启动时恢复中断任务并轮询待执行任务
		schedCtx := deps.Ctx
		if schedCtx == nil {
			schedCtx = context.Background()
		}
		scheduler := task.NewScheduler(taskStore, invStore, hub, registry, auditor, task.SchedulerConfig{
			TaskRetentionDays: cfg.TaskRetentionDays,
		})
		go scheduler.Run(schedCtx)
		// 审计查询/导出/验链：仅平台管理员或全局 audit:view 且无 deny 可用
		httpapi.NewAudit(auditor, invStore).Register(mux, sessions)
		// 监控源：路由始终注册（未配密钥时写接口由服务拒绝），轮询与过期清理随进程生命周期运行
		monStore := monitor.NewStore(deps.Pool)
		monSvc := monitor.NewService(monStore, invStore, auditor, cfg.SecretKey)
		httpapi.NewMonitor(monSvc).Register(mux, sessions)
		poller := monitor.NewPoller(monStore, monitor.NewHTTPClient(), cfg.SecretKey, cfg.MonitorRetentionDays)
		go poller.Run(schedCtx)
	}

	return srv, nil
}

// indexExists 判断目录下是否存在 index.html，用于决定是否启用静态服务
func indexExists(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "index.html"))
	return err == nil && !info.IsDir()
}

// spaHandler 托管前端文件：命中文件直接返回，/api 与 /healthz 保留 404，其余路径回退 index.html
func spaHandler(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "api" || strings.HasPrefix(clean, "api/") || clean == "healthz" {
			http.NotFound(w, r)
			return
		}
		if clean != "" {
			if info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(clean))); err == nil && !info.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
		}
		http.ServeFile(w, r, filepath.Join(dir, "index.html"))
	})
}
