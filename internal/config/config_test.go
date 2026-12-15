// 文件名: config_test.go
// 描述: 配置加载的单元测试，校验必填项与默认值
// 作者: 江超欢
// 创建日期: 2026-12-11
package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"
)

// TestLoadRequiresDatabaseURL 校验缺少数据库地址时 Load 返回错误
func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "")
	_, err := Load()
	if err == nil {
		t.Fatal("expected error")
	}
}

// TestLoadDefaults 校验未设置可选变量时使用默认值
func TestLoadDefaults(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_LISTEN", "")
	t.Setenv("COREOPS_DATA_DIR", "")
	t.Setenv("COREOPS_SESSION_TTL", "")
	t.Setenv("COREOPS_BACKUP_RETENTION_DAYS", "")
	t.Setenv("COREOPS_TASK_RETENTION_DAYS", "")
	t.Setenv("COREOPS_NODE_PACKAGE_DIR", "")
	t.Setenv("COREOPS_SECRET_KEY", "")
	t.Setenv("COREOPS_MONITOR_RETENTION_DAYS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen != ":8080" || cfg.DataDir != "./data" || cfg.SessionTTL != 8*time.Hour ||
		cfg.BackupRetentionDays != 7 || cfg.TaskRetentionDays != 180 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.SecretKey != nil || cfg.MonitorRetentionDays != 7 {
		t.Fatalf("SecretKey/MonitorRetentionDays 默认值错误: %+v", cfg)
	}
	wantPkgDir := filepath.Join("./data", "node-packages")
	if cfg.NodePackageDir != wantPkgDir {
		t.Fatalf("NodePackageDir = %q, want %q", cfg.NodePackageDir, wantPkgDir)
	}
}

// TestLoadNodePackageDirOverride 校验 COREOPS_NODE_PACKAGE_DIR 覆盖默认升级包目录
func TestLoadNodePackageDirOverride(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_DATA_DIR", "/var/lib/coreops")
	t.Setenv("COREOPS_NODE_PACKAGE_DIR", "/srv/packages")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.NodePackageDir != "/srv/packages" {
		t.Fatalf("NodePackageDir = %q, 期望 /srv/packages", cfg.NodePackageDir)
	}
}

// TestLoadRejectsInvalidSessionTTL 校验会话时长格式非法时报错
func TestLoadRejectsInvalidSessionTTL(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_SESSION_TTL", "not-a-duration")

	if _, err := Load(); err == nil {
		t.Fatal("expected error")
	}
}

// TestLoadRejectsHalfTLSConfig 校验证书与私钥只配置一个时启动失败，避免静默退回明文
func TestLoadRejectsHalfTLSConfig(t *testing.T) {
	cases := []struct {
		name string
		cert string
		key  string
	}{
		{"只有证书", "server.crt", ""},
		{"只有私钥", "", "server.key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
			t.Setenv("COREOPS_TLS_CERT", tc.cert)
			t.Setenv("COREOPS_TLS_KEY", tc.key)
			if _, err := Load(); err == nil {
				t.Fatal("半配置 TLS 应返回错误")
			}
		})
	}
}

// TestConfigTaskRetentionDays 校验任务保留天数默认 180、可覆盖且拒绝非法取值
func TestConfigTaskRetentionDays(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_TASK_RETENTION_DAYS", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TaskRetentionDays != 180 {
		t.Fatalf("TaskRetentionDays = %d, 期望 180", cfg.TaskRetentionDays)
	}

	t.Setenv("COREOPS_TASK_RETENTION_DAYS", "30")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.TaskRetentionDays != 30 {
		t.Fatalf("TaskRetentionDays = %d, 期望 30", cfg.TaskRetentionDays)
	}

	for _, bad := range []string{"0", "-1", "abc"} {
		t.Setenv("COREOPS_TASK_RETENTION_DAYS", bad)
		if _, err := Load(); err == nil {
			t.Fatalf("非法 TaskRetentionDays %q 应返回错误", bad)
		}
	}
}

// TestConfigSecretKeyAndMonitorRetention 校验密钥解析与监控告警保留天数配置
func TestConfigSecretKeyAndMonitorRetention(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}

	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_SECRET_KEY", "")
	t.Setenv("COREOPS_MONITOR_RETENTION_DAYS", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SecretKey != nil || cfg.MonitorRetentionDays != 7 {
		t.Fatalf("默认值错误: SecretKey=%x days=%d", cfg.SecretKey, cfg.MonitorRetentionDays)
	}

	t.Setenv("COREOPS_SECRET_KEY", base64.StdEncoding.EncodeToString(key))
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(base64): %v", err)
	}
	if !bytes.Equal(cfg.SecretKey, key) {
		t.Fatalf("base64 解析结果错误: %x", cfg.SecretKey)
	}

	t.Setenv("COREOPS_SECRET_KEY", hex.EncodeToString(key))
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(hex): %v", err)
	}
	if !bytes.Equal(cfg.SecretKey, key) {
		t.Fatalf("hex 解析结果错误: %x", cfg.SecretKey)
	}

	t.Setenv("COREOPS_SECRET_KEY", "bad-secret-key")
	if _, err := Load(); err == nil {
		t.Fatal("非法 COREOPS_SECRET_KEY 应返回错误")
	}

	t.Setenv("COREOPS_SECRET_KEY", "")
	t.Setenv("COREOPS_MONITOR_RETENTION_DAYS", "14")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(retention): %v", err)
	}
	if cfg.MonitorRetentionDays != 14 {
		t.Fatalf("MonitorRetentionDays = %d, 期望 14", cfg.MonitorRetentionDays)
	}
	for _, bad := range []string{"0", "-1", "abc"} {
		t.Setenv("COREOPS_MONITOR_RETENTION_DAYS", bad)
		if _, err := Load(); err == nil {
			t.Fatalf("非法 MonitorRetentionDays %q 应返回错误", bad)
		}
	}
}

// TestLoadCookieSecure 校验 Cookie Secure 默认 auto 且拒绝非法取值
func TestLoadCookieSecure(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_COOKIE_SECURE", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CookieSecure != "auto" {
		t.Fatalf("CookieSecure = %q, 期望 auto", cfg.CookieSecure)
	}

	t.Setenv("COREOPS_COOKIE_SECURE", "sometimes")
	if _, err := Load(); err == nil {
		t.Fatal("非法 CookieSecure 应返回错误")
	}
}
