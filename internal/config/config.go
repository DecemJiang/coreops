// 文件名: config.go
// 描述: 服务端配置加载，从 COREOPS_ 前缀的环境变量读取并校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/coreops/coreops/internal/monitor"
)

// Config 汇总服务端启动所需的配置项
type Config struct {
	// Listen HTTP 监听地址，默认 :8080
	Listen string
	// DatabaseURL PostgreSQL 连接串，必填
	DatabaseURL string
	// DataDir 本地数据目录（录像等），默认 ./data
	DataDir string
	// NodePackageDir 节点升级包目录，默认 <DataDir>/node-packages
	NodePackageDir string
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
	// CookieSecure 会话 Cookie 的 Secure 策略：auto（默认，按请求 TLS 判断）、true、false
	CookieSecure string
	// WebDir 前端构建产物目录；index.html 不存在时跳过静态服务
	WebDir string
	// BackupRetentionDays 文件分发备份保留天数，默认 7
	BackupRetentionDays int
	// TaskRetentionDays 任务与输出保留天数，默认 180
	TaskRetentionDays int
	// SecretKey 监控源 Token 加密密钥（32 字节）；未配置时为 nil
	SecretKey []byte
	// MonitorRetentionDays 已恢复监控告警保留天数，默认 7
	MonitorRetentionDays int
}

// Load 从环境变量加载配置，必填项缺失或格式非法时返回错误
func Load() (Config, error) {
	dataDir := getenv("COREOPS_DATA_DIR", "./data")
	cfg := Config{
		Listen:         getenv("COREOPS_LISTEN", ":8080"),
		DatabaseURL:    os.Getenv("COREOPS_DATABASE_URL"),
		DataDir:        dataDir,
		NodePackageDir: getenv("COREOPS_NODE_PACKAGE_DIR", filepath.Join(dataDir, "node-packages")),

		LDAPURL:          os.Getenv("COREOPS_LDAP_URL"),
		LDAPBaseDN:       os.Getenv("COREOPS_LDAP_BASE_DN"),
		LDAPBindDN:       os.Getenv("COREOPS_LDAP_BIND_DN"),
		LDAPBindPassword: os.Getenv("COREOPS_LDAP_BIND_PASSWORD"),
		LDAPUserFilter:   getenv("COREOPS_LDAP_USER_FILTER", "(uid=%s)"),

		TLSCert:      os.Getenv("COREOPS_TLS_CERT"),
		TLSKey:       os.Getenv("COREOPS_TLS_KEY"),
		CookieSecure: getenv("COREOPS_COOKIE_SECURE", "auto"),
		WebDir:       getenv("COREOPS_WEB_DIR", "./web/dist"),
	}

	// 数据库地址没有合理默认值，缺失时直接拒绝启动
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("COREOPS_DATABASE_URL 不能为空")
	}

	// 证书与私钥必须成对配置，半配置直接拒绝启动而不是退回明文 HTTP
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return Config{}, fmt.Errorf("COREOPS_TLS_CERT 与 COREOPS_TLS_KEY 必须同时配置")
	}

	switch cfg.CookieSecure {
	case "auto", "true", "false":
	default:
		return Config{}, fmt.Errorf("COREOPS_COOKIE_SECURE 只能是 auto、true 或 false")
	}

	ttl, err := time.ParseDuration(getenv("COREOPS_SESSION_TTL", "8h"))
	if err != nil {
		return Config{}, fmt.Errorf("解析 COREOPS_SESSION_TTL: %w", err)
	}
	cfg.SessionTTL = ttl

	retentionDays, err := strconv.Atoi(getenv("COREOPS_BACKUP_RETENTION_DAYS", "7"))
	if err != nil || retentionDays < 1 {
		return Config{}, fmt.Errorf("COREOPS_BACKUP_RETENTION_DAYS 必须为正整数")
	}
	cfg.BackupRetentionDays = retentionDays

	taskRetentionDays, err := strconv.Atoi(getenv("COREOPS_TASK_RETENTION_DAYS", "180"))
	if err != nil || taskRetentionDays < 1 {
		return Config{}, fmt.Errorf("COREOPS_TASK_RETENTION_DAYS 必须为正整数")
	}
	cfg.TaskRetentionDays = taskRetentionDays

	secretKey, err := monitor.ParseSecretKey(os.Getenv("COREOPS_SECRET_KEY"))
	if err != nil {
		return Config{}, fmt.Errorf("解析 COREOPS_SECRET_KEY: %w", err)
	}
	cfg.SecretKey = secretKey

	monitorRetentionDays, err := strconv.Atoi(getenv("COREOPS_MONITOR_RETENTION_DAYS", "7"))
	if err != nil || monitorRetentionDays < 1 {
		return Config{}, fmt.Errorf("COREOPS_MONITOR_RETENTION_DAYS 必须为正整数")
	}
	cfg.MonitorRetentionDays = monitorRetentionDays

	return cfg, nil
}

// getenv 读取环境变量，未设置或为空时返回默认值
func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
