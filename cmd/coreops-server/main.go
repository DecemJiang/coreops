// 文件名: main.go
// 描述: 中心节点进程入口，加载配置并启动 HTTP 服务
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"log"

	"github.com/coreops/coreops/internal/config"
	"github.com/coreops/coreops/internal/server"
)

// main 加载配置后阻塞运行 HTTP 服务
func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	srv := server.New(cfg)
	log.Printf("中心节点监听 %s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("HTTP 服务退出: %v", err)
	}
}
