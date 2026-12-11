// 文件名: main.go
// 描述: 中心节点进程入口，加载配置、连接数据库并启动 HTTP 服务
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"log"

	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/server"
)

// main 加载配置、迁移数据库后阻塞运行 HTTP 服务
func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	ctx := context.Background()
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("连接数据库失败: %v", err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		log.Fatalf("执行数据库迁移失败: %v", err)
	}
	// 首次启动没有用户时按环境变量创建管理员，便于完成首次登录
	if err := ensureBootstrapAdmin(ctx, pool); err != nil {
		log.Fatalf("初始化管理员失败: %v", err)
	}

	srv, err := server.New(cfg, server.Deps{Pool: pool})
	if err != nil {
		log.Fatalf("构造 HTTP 服务失败: %v", err)
	}
	log.Printf("中心节点监听 %s", srv.Addr)
	// 未配置证书时以明文运行，仅限开发环境
	if cfg.TLSCert == "" || cfg.TLSKey == "" {
		log.Printf("警告: 未配置 TLS 证书，以明文 HTTP 运行（仅限开发环境）")
		if err := srv.ListenAndServe(); err != nil {
			log.Fatalf("HTTP 服务退出: %v", err)
		}
		return
	}
	if err := srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey); err != nil {
		log.Fatalf("HTTPS 服务退出: %v", err)
	}
}
