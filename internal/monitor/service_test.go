// 文件名: service_test.go
// 描述: 监控源服务层的参数校验、Token 加解密、审计与映射测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
)

// testSecretKey 构造固定的 32 字节测试密钥
func testSecretKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

// validSourceInput 构造一份合法的创建输入，名称带唯一后缀
func validSourceInput(env *monitorTestEnv, token string) SourceInput {
	return SourceInput{
		Name:                env.name("service-src"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		WebURL:              "http://zabbix",
		Token:               token,
		SyncIntervalSeconds: 60,
		MetricKeys:          map[string]string{},
	}
}

// countSourcesByName 统计指定名称的源数量
func countSourcesByName(t *testing.T, env *monitorTestEnv, name string) int {
	t.Helper()
	var count int
	if err := env.pool.QueryRow(env.ctx,
		`select count(*) from monitor_sources where name = $1`, name,
	).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// TestServiceCreateSourceValidatesAndEncrypts 验证缺密钥、参数校验、加密落库与视图不回显密文
func TestServiceCreateSourceValidatesAndEncrypts(t *testing.T) {
	env := newMonitorTestEnv(t)
	key := testSecretKey()
	token := "plain-secret-token-xyz"

	// 未配置密钥：返回 ErrNoSecretKey 且不落库
	noKeySvc := NewService(env.store, nil, env.auditor, nil)
	in := validSourceInput(env, token)
	if _, err := noKeySvc.CreateSource(env.ctx, &env.userID, in); !errors.Is(err, ErrNoSecretKey) {
		t.Fatalf("缺少密钥应返回 ErrNoSecretKey，实际 %v", err)
	}
	if n := countSourcesByName(t, env, in.Name); n != 0 {
		t.Fatalf("缺少密钥不应落库: %d", n)
	}

	svc := NewService(env.store, nil, env.auditor, key)

	// 非法输入均返回 ErrInvalid
	invalidCases := []struct {
		label string
		edit  func(*SourceInput)
	}{
		{"空名称", func(s *SourceInput) { s.Name = "   " }},
		{"名称过长", func(s *SourceInput) { s.Name = strings.Repeat("a", 101) }},
		{"非法 api_url scheme", func(s *SourceInput) { s.APIURL = "ftp://zabbix/api" }},
		{"相对 api_url", func(s *SourceInput) { s.APIURL = "/api_jsonrpc.php" }},
		{"api_url 无 host", func(s *SourceInput) { s.APIURL = "http:///api" }},
		{"api_url 过长", func(s *SourceInput) { s.APIURL = "http://zabbix.example/" + strings.Repeat("a", 2000) }},
		{"非法 web_url", func(s *SourceInput) { s.WebURL = "javascript:alert(1)" }},
		{"web_url 过长", func(s *SourceInput) { s.WebURL = "http://zabbix.example/" + strings.Repeat("a", 2000) }},
		{"间隔过小", func(s *SourceInput) { s.SyncIntervalSeconds = 14 }},
		{"间隔过大", func(s *SourceInput) { s.SyncIntervalSeconds = 3601 }},
		{"未知指标 key", func(s *SourceInput) { s.MetricKeys = map[string]string{"cpu": "a", "bogus": "b"} }},
		{"指标值为空", func(s *SourceInput) { s.MetricKeys = map[string]string{"cpu": "  "} }},
		{"指标值过长", func(s *SourceInput) { s.MetricKeys = map[string]string{"cpu": strings.Repeat("x", 201)} }},
		{"token 为空", func(s *SourceInput) { s.Token = "   " }},
	}
	for _, tc := range invalidCases {
		item := validSourceInput(env, token)
		item.Name = env.name("invalid-" + tc.label)
		tc.edit(&item)
		if _, err := svc.CreateSource(env.ctx, &env.userID, item); !errors.Is(err, ErrInvalid) {
			t.Fatalf("用例 %s 应返回 ErrInvalid，实际 %v", tc.label, err)
		}
		if n := countSourcesByName(t, env, item.Name); n != 0 {
			t.Fatalf("用例 %s 不应落库", tc.label)
		}
	}

	// 合法输入：密文可解出原文，视图 TokenSet 为 true 且 JSON 不含明文或密文
	view, err := svc.CreateSource(env.ctx, &env.userID, validSourceInput(env, token))
	if err != nil {
		t.Fatalf("创建源失败: %v", err)
	}
	if !view.TokenSet || view.Status != "pending" || view.SyncIntervalSeconds != 60 {
		t.Fatalf("视图字段不符: %+v", view)
	}
	var cipher []byte
	if err := env.pool.QueryRow(env.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, view.ID,
	).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	if len(cipher) <= 12 || bytes.Contains(cipher, []byte(token)) {
		t.Fatalf("密文落库异常: len=%d", len(cipher))
	}
	plain, err := OpenToken(key, cipher)
	if err != nil {
		t.Fatalf("解密失败: %v", err)
	}
	if plain != token {
		t.Fatalf("解密原文不符: %q", plain)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)
	if strings.Contains(js, token) || strings.Contains(js, "token_ciphertext") {
		t.Fatalf("视图 JSON 泄露 Token/密文: %s", js)
	}
}

// TestServiceUpdateSourceTokenBlankKeepsExisting 验证留空 Token 保留旧密文、字段重置规则与审计字段名
func TestServiceUpdateSourceTokenBlankKeepsExisting(t *testing.T) {
	env := newMonitorTestEnv(t)
	key := testSecretKey()
	svc := NewService(env.store, nil, env.auditor, key)

	created, err := svc.CreateSource(env.ctx, &env.userID, SourceInput{
		Name:                env.name("update-src"),
		APIURL:              "http://zabbix/api_jsonrpc.php",
		WebURL:              "http://zabbix",
		Token:               "old-token-value",
		SyncIntervalSeconds: 30,
		MetricKeys:          map[string]string{"cpu": "custom.cpu"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var oldCipher []byte
	if err := env.pool.QueryRow(env.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID,
	).Scan(&oldCipher); err != nil {
		t.Fatal(err)
	}

	// 更新其他字段且 token 留空：密文不变；web_url 清空；间隔 0 取 60；metric_keys 省略重置 {}
	updated, err := svc.UpdateSource(env.ctx, &env.userID, created.ID, SourceInput{
		Name:   env.name("update-renamed"),
		APIURL: "http://zabbix/api_jsonrpc.php",
		Token:  "",
	})
	if err != nil {
		t.Fatalf("更新失败: %v", err)
	}
	if updated.Name != env.name("update-renamed") || updated.WebURL != "" ||
		updated.SyncIntervalSeconds != 60 || len(updated.MetricKeys) != 0 || !updated.TokenSet {
		t.Fatalf("更新结果不符: %+v", updated)
	}
	var cipherAfter []byte
	if err := env.pool.QueryRow(env.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID,
	).Scan(&cipherAfter); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldCipher, cipherAfter) {
		t.Fatalf("token 留空应保留原密文")
	}

	// 审计 detail 只记变更字段名，不记值与 Token
	var detailRaw []byte
	if err := env.pool.QueryRow(env.ctx,
		`select detail from audit_logs where action = 'monitor.source.update' and target_id = $1 order by id desc limit 1`,
		created.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatal(err)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	detailJSON := string(detailRaw)
	if strings.Contains(detailJSON, "old-token-value") || strings.Contains(detailJSON, "custom.cpu") ||
		strings.Contains(detailJSON, updated.Name) || strings.Contains(detailJSON, "http://zabbix") {
		t.Fatalf("更新审计 detail 不应包含值/Token: %s", detailJSON)
	}
	if detail["name"] != nil || detail["api_url"] != nil {
		t.Fatalf("更新审计 detail 只应记变更字段名，不应包含 name/api_url 值: %s", detailJSON)
	}
	changedRaw, ok := detail["changed"].([]any)
	if !ok {
		t.Fatalf("审计 detail 缺少 changed 字段: %s", detailJSON)
	}
	changed := map[string]bool{}
	for _, v := range changedRaw {
		changed[v.(string)] = true
	}
	for _, f := range []string{"name", "web_url", "sync_interval_seconds", "metric_keys"} {
		if !changed[f] {
			t.Fatalf("changed 缺少字段 %s: %v", f, changedRaw)
		}
	}
	if changed["api_url"] {
		t.Fatalf("未变更字段 api_url 不应出现: %v", changedRaw)
	}

	// 换新 token：密文可解出新值
	updated2, err := svc.UpdateSource(env.ctx, &env.userID, created.ID, SourceInput{
		Name:       updated.Name,
		APIURL:     updated.APIURL,
		Token:      "new-token-value",
		MetricKeys: map[string]string{"memory": "custom.mem"},
	})
	if err != nil {
		t.Fatalf("更换 Token 更新失败: %v", err)
	}
	if updated2.MetricKeys["memory"] != "custom.mem" || !updated2.TokenSet {
		t.Fatalf("更换 Token 后视图不符: %+v", updated2)
	}
	var newCipher []byte
	if err := env.pool.QueryRow(env.ctx,
		`select token_ciphertext from monitor_sources where id = $1`, created.ID,
	).Scan(&newCipher); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldCipher, newCipher) {
		t.Fatalf("新 token 应生成不同密文")
	}
	plain, err := OpenToken(key, newCipher)
	if err != nil || plain != "new-token-value" {
		t.Fatalf("新密文解密不符: %q err=%v", plain, err)
	}
}

// TestServiceRejectsOverlongQuery 验证告警列表与来源主机列表 q 超过 200 字符返回 ErrInvalid
func TestServiceRejectsOverlongQuery(t *testing.T) {
	env := newMonitorTestEnv(t)
	svc := NewService(env.store, nil, env.auditor, testSecretKey())
	longQ := strings.Repeat("q", 201)
	if _, err := svc.ListProblems(env.ctx, auth.User{ID: env.userID, IsPlatformAdmin: true}, ProblemFilter{Query: longQ}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("告警列表 q 过长应返回 ErrInvalid，实际 %v", err)
	}
	if _, err := svc.ListSourceHosts(env.ctx, uuid.New(), SourceHostFilter{Query: longQ}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("来源主机列表 q 过长应返回 ErrInvalid，实际 %v", err)
	}
}

// TestServiceAuditUsesLogTx 验证真实审计服务写入 monitor.source.create，且审计失败时创建回滚
func TestServiceAuditUsesLogTx(t *testing.T) {
	env := newMonitorTestEnv(t)
	key := testSecretKey()
	svc := NewService(env.store, nil, env.auditor, key)
	token := "audit-secret-token"
	in := validSourceInput(env, token)

	view, err := svc.CreateSource(env.ctx, &env.userID, in)
	if err != nil {
		t.Fatalf("创建源失败: %v", err)
	}

	var actorID uuid.UUID
	var detailRaw []byte
	if err := env.pool.QueryRow(env.ctx,
		`select actor_id, detail from audit_logs where action = 'monitor.source.create' and target_id = $1 order by id desc limit 1`,
		view.ID.String(),
	).Scan(&actorID, &detailRaw); err != nil {
		t.Fatalf("查询审计失败: %v", err)
	}
	if actorID != env.userID {
		t.Fatalf("审计 actor_id 不符: %v", actorID)
	}
	detailJSON := string(detailRaw)
	if strings.Contains(detailJSON, token) {
		t.Fatalf("审计 detail 泄露 Token: %s", detailJSON)
	}
	var detail map[string]any
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["name"] != in.Name || detail["api_url"] != in.APIURL {
		t.Fatalf("审计 detail 字段不符: %s", detailJSON)
	}

	// 审计服务不可用（nil auditor 的 LogTx 返回错误）使创建失败并回滚，不留源行
	failingSvc := NewService(env.store, nil, nil, key)
	badIn := validSourceInput(env, token)
	badIn.Name = env.name("audit-rollback")
	if _, err := failingSvc.CreateSource(env.ctx, &env.userID, badIn); err == nil {
		t.Fatalf("审计失败时创建应返回错误")
	}
	if n := countSourcesByName(t, env, badIn.Name); n != 0 {
		t.Fatalf("审计失败后应回滚，实际存在 %d 行", n)
	}
}

// TestServiceSetMappingAudit 验证手工映射写入 monitor.mapping.update 审计且 detail 含新旧主机与 zhost
func TestServiceSetMappingAudit(t *testing.T) {
	env := newMonitorTestEnv(t)
	key := testSecretKey()
	svc := NewService(env.store, nil, env.auditor, key)
	token := "mapping-secret-token"
	src, err := svc.CreateSource(env.ctx, &env.userID, validSourceInput(env, token))
	if err != nil {
		t.Fatal(err)
	}
	hostID := env.createHost(t, env.name("mapping-host"), "10.5.0.1", false)
	env.insertHostRow(t, src.ID, "4242", "z-mapping", "z-mapping", "10.5.0.1")

	result, err := svc.SetMapping(env.ctx, &env.userID, src.ID, "4242", MappingRequest{Mode: "manual", HostID: &hostID})
	if err != nil {
		t.Fatalf("设置映射失败: %v", err)
	}
	if result.HostID == nil || *result.HostID != hostID || result.Mapping != "manual" {
		t.Fatalf("映射结果不符: %+v", result)
	}

	var detailRaw []byte
	if err := env.pool.QueryRow(env.ctx,
		`select detail from audit_logs where action = 'monitor.mapping.update' and target_id = $1 order by id desc limit 1`,
		src.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatalf("查询映射审计失败: %v", err)
	}
	detail := map[string]any{}
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	detailJSON := string(detailRaw)
	if strings.Contains(detailJSON, token) {
		t.Fatalf("映射审计 detail 泄露 Token: %s", detailJSON)
	}
	if detail["source_id"] != src.ID.String() || detail["zabbix_hostid"] != "4242" ||
		detail["zabbix_name"] != "z-mapping" || detail["mode"] != "manual" ||
		detail["new_host_id"] != hostID.String() || detail["old_host_id"] != nil {
		t.Fatalf("映射审计 detail 不符: %s", detailJSON)
	}

	// 解绑后 old_host_id 为原主机、new_host_id 为空
	if _, err := svc.SetMapping(env.ctx, &env.userID, src.ID, "4242", MappingRequest{Mode: "manual"}); err != nil {
		t.Fatal(err)
	}
	if err := env.pool.QueryRow(env.ctx,
		`select detail from audit_logs where action = 'monitor.mapping.update' and target_id = $1 order by id desc limit 1`,
		src.ID.String(),
	).Scan(&detailRaw); err != nil {
		t.Fatal(err)
	}
	detail = map[string]any{}
	if err := json.Unmarshal(detailRaw, &detail); err != nil {
		t.Fatal(err)
	}
	if detail["old_host_id"] != hostID.String() || detail["new_host_id"] != nil {
		t.Fatalf("解绑审计 detail 不符: %s", detailRaw)
	}
}
