// 文件名: main.go
// 描述: 中心节点进程入口，加载配置、连接数据库并启动 HTTP 服务
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/db"
	"github.com/coreops/coreops/internal/server"
)

// shutdownTimeout HTTP 服务优雅关闭的最长等待时间
const shutdownTimeout = 10 * time.Second

// main 加载配置、迁移数据库后阻塞运行 HTTP 服务，收到退出信号时优雅关闭
func main() {
	// 注册信号上下文：收到退出信号时取消调度器并触发 HTTP 优雅关闭
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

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

	srv, err := server.New(cfg, server.Deps{Pool: pool, Ctx: ctx})
	if err != nil {
		log.Fatalf("构造 HTTP 服务失败: %v", err)
	}
	log.Printf("中心节点监听 %s", srv.Addr)

	serveErr := make(chan error, 1)
	go func() {
		// 未配置证书时以明文运行，仅限开发环境
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			log.Printf("警告: 未配置 TLS 证书，以明文 HTTP 运行（仅限开发环境）")
			serveErr <- srv.ListenAndServe()
			return
		}
		serveErr <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	}()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 服务退出: %v", err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("关闭 HTTP 服务失败: %v", err)
		}
	}
}
