// 文件名: config.go
// 描述: 服务端配置加载，从 COREOPS_ 前缀的环境变量读取并校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package config

import (
	"fmt"
	"os"
	"time"
)

// Config 汇总服务端启动所需的配置项
type Config struct {
	// Listen HTTP 监听地址，默认 :8080
	Listen string
	// DatabaseURL PostgreSQL 连接串，必填
	DatabaseURL string
	// DataDir 本地数据目录（录像等），默认 ./data
	DataDir string
	// SessionTTL 会话有效期，默认 8h
	SessionTTL time.Duration
}

// Load 从环境变量加载配置，必填项缺失或格式非法时返回错误
func Load() (Config, error) {
	cfg := Config{
		Listen:      getenv("COREOPS_LISTEN", ":8080"),
		DatabaseURL: os.Getenv("COREOPS_DATABASE_URL"),
		DataDir:     getenv("COREOPS_DATA_DIR", "./data"),
	}

	// 数据库地址没有合理默认值，缺失时直接拒绝启动
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("COREOPS_DATABASE_URL 不能为空")
	}

	ttl, err := time.ParseDuration(getenv("COREOPS_SESSION_TTL", "8h"))
	if err != nil {
		return Config{}, fmt.Errorf("解析 COREOPS_SESSION_TTL: %w", err)
	}
	cfg.SessionTTL = ttl

	return cfg, nil
}

// getenv 读取环境变量，未设置或为空时返回默认值
func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
