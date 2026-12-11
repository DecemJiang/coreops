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
	// LDAPURL LDAP 服务地址；为空时不启用 LDAP 认证
	LDAPURL string
	// LDAPBaseDN LDAP 用户搜索起点
	LDAPBaseDN string
	// LDAPBindDN LDAP 服务账号 DN
	LDAPBindDN string
	// LDAPBindPassword LDAP 服务账号密码
	LDAPBindPassword string
	// LDAPUserFilter LDAP 用户过滤条件，%s 处替换为用户名，默认 (uid=%s)
	LDAPUserFilter string
	// TLSCert HTTPS 证书路径；与 TLSKey 同时配置时启用 HTTPS
	TLSCert string
	// TLSKey HTTPS 私钥路径；与 TLSCert 同时配置时启用 HTTPS
	TLSKey string
	// WebDir 前端构建产物目录；index.html 不存在时跳过静态服务
	WebDir string
}

// Load 从环境变量加载配置，必填项缺失或格式非法时返回错误
func Load() (Config, error) {
	cfg := Config{
		Listen:      getenv("COREOPS_LISTEN", ":8080"),
		DatabaseURL: os.Getenv("COREOPS_DATABASE_URL"),
		DataDir:     getenv("COREOPS_DATA_DIR", "./data"),

		LDAPURL:          os.Getenv("COREOPS_LDAP_URL"),
		LDAPBaseDN:       os.Getenv("COREOPS_LDAP_BASE_DN"),
		LDAPBindDN:       os.Getenv("COREOPS_LDAP_BIND_DN"),
		LDAPBindPassword: os.Getenv("COREOPS_LDAP_BIND_PASSWORD"),
		LDAPUserFilter:   getenv("COREOPS_LDAP_USER_FILTER", "(uid=%s)"),

		TLSCert: os.Getenv("COREOPS_TLS_CERT"),
		TLSKey:  os.Getenv("COREOPS_TLS_KEY"),
		WebDir:  getenv("COREOPS_WEB_DIR", "./web/dist"),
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
