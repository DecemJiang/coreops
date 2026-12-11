// 文件名: server.go
// 描述: 中心节点的 HTTP 服务构造与健康检查路由
// 作者: 江超欢
// 创建日期: 2026-12-11
package server

import (
	"net/http"

	"github.com/coreops/coreops/internal/config"
)

// New 根据配置构造 HTTP 服务，路由暂只有健康检查
func New(cfg config.Config) *http.Server {
	mux := http.NewServeMux()
	// 健康检查供负载均衡与容器探针使用，固定返回 ok
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	return &http.Server{
		Addr:    cfg.Listen,
		Handler: mux,
	}
}
