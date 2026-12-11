// 文件名: ldap_config_test.go
// 描述: LDAP 相关配置加载的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package config

import "testing"

// TestLoadLDAPConfig 校验 LDAP 环境变量被正确读取，且过滤条件有默认值
func TestLoadLDAPConfig(t *testing.T) {
	t.Setenv("COREOPS_DATABASE_URL", "postgres://localhost/coreops")
	t.Setenv("COREOPS_LDAP_URL", "ldap://ldap.example.com:389")
	t.Setenv("COREOPS_LDAP_BASE_DN", "ou=people,dc=example,dc=com")
	t.Setenv("COREOPS_LDAP_BIND_DN", "cn=coreops,dc=example,dc=com")
	t.Setenv("COREOPS_LDAP_BIND_PASSWORD", "service-secret")
	t.Setenv("COREOPS_LDAP_USER_FILTER", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAPURL != "ldap://ldap.example.com:389" ||
		cfg.LDAPBaseDN != "ou=people,dc=example,dc=com" ||
		cfg.LDAPBindDN != "cn=coreops,dc=example,dc=com" ||
		cfg.LDAPBindPassword != "service-secret" ||
		cfg.LDAPUserFilter != "(uid=%s)" {
		t.Fatalf("LDAP 配置不符: %+v", cfg)
	}
}
