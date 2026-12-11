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

	srv, err := server.New(cfg, server.Deps{Pool: pool})
	if err != nil {
		log.Fatalf("构造 HTTP 服务失败: %v", err)
	}
	log.Printf("中心节点监听 %s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("HTTP 服务退出: %v", err)
	}
}
