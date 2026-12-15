// 文件名: cmdb_test.go
// 描述: CMDB 资产接口测试：按主机范围授权、更新主机拒绝资产字段、资产历史与审计
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/cmdb"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// stubCMDBStore 内存版 CMDB 存储，用于无数据库的授权与校验测试
type stubCMDBStore struct {
	asset     cmdb.Asset
	history   []cmdb.History
	fields    []cmdb.Field
	saveCalls int
	lastSaved cmdb.Asset
}

// Asset 返回预置资产，主机 ID 不匹配时返回未找到
func (s *stubCMDBStore) Asset(_ context.Context, hostID uuid.UUID) (cmdb.Asset, error) {
	if hostID != s.asset.HostID {
		return cmdb.Asset{}, cmdb.ErrHostNotFound
	}
	return s.asset, nil
}

// SaveAsset 记录最近一次保存的资产
func (s *stubCMDBStore) SaveAsset(_ context.Context, _ uuid.UUID, a cmdb.Asset, _ *uuid.UUID) error {
	s.saveCalls++
	s.lastSaved = a
	return nil
}

// ApplyAssetPatch 在内存资产上应用补丁并调用审计回调
func (s *stubCMDBStore) ApplyAssetPatch(ctx context.Context, _ uuid.UUID, patch cmdb.AssetPatch, _ *uuid.UUID, auditFn cmdb.AssetAuditFunc) error {
	s.saveCalls++
	s.asset = applyPatchToAsset(s.asset, patch)
	s.lastSaved = s.asset
	if auditFn != nil {
		return auditFn(ctx, nil, []string{})
	}
	return nil
}

// History 返回预置历史
func (s *stubCMDBStore) History(_ context.Context, _ uuid.UUID, _ int) ([]cmdb.History, error) {
	return s.history, nil
}

// Fields 返回预置字段定义
func (s *stubCMDBStore) Fields(_ context.Context) ([]cmdb.Field, error) {
	return s.fields, nil
}

// CreateField 返回成功
func (s *stubCMDBStore) CreateField(_ context.Context, _ cmdb.Field) error { return nil }

// DeleteField 返回成功
func (s *stubCMDBStore) DeleteField(_ context.Context, _ string) error { return nil }

// stubCMDBHosts 内存版主机与授权查询
type stubCMDBHosts struct {
	hosts  map[uuid.UUID]inventory.Host
	grants map[uuid.UUID][]rbac.Grant
}

// GetHost 返回预置主机
func (s *stubCMDBHosts) GetHost(_ context.Context, id uuid.UUID) (inventory.Host, error) {
	h, ok := s.hosts[id]
	if !ok {
		return inventory.Host{}, inventory.ErrNotFound
	}
	return h, nil
}

// ListGrantsForUser 返回预置授权
func (s *stubCMDBHosts) ListGrantsForUser(_ context.Context, userID uuid.UUID) ([]rbac.Grant, error) {
	return s.grants[userID], nil
}

// newStubGrant 构造一条全局或指定范围的 allow 授权
func newStubGrant(userID uuid.UUID, actions []rbac.Action, scopeType string, ids []uuid.UUID) rbac.Grant {
	return rbac.Grant{
		ID:        uuid.New(),
		SubjectID: userID,
		Actions:   actions,
		ScopeType: scopeType,
		ScopeIDs:  ids,
		Effect:    "allow",
	}
}

// doCMDB 直接调用 handler 并注入用户与路径参数，绕过需数据库的会话中间件
func doCMDB(h http.HandlerFunc, method string, user auth.User, pathValues map[string]string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	for k, v := range pathValues {
		req.SetPathValue(k, v)
	}
	if user.ID != uuid.Nil {
		req = req.WithContext(withUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// TestAssetsRequireCMDBManageScope 验证资产读写按主机范围判定，平台管理员短路放行
func TestAssetsRequireCMDBManageScope(t *testing.T) {
	hostA := uuid.New()
	hostB := uuid.New()
	archivedHost := uuid.New()
	domainID := uuid.New()

	hosts := &stubCMDBHosts{
		hosts: map[uuid.UUID]inventory.Host{
			hostA: {ID: hostA, DomainID: &domainID, Tags: map[string]string{"env": "prod"}},
			hostB: {ID: hostB, Tags: map[string]string{"env": "prod"}},
			// 已归档主机用于验证资产写入返回 409
			archivedHost: {ID: archivedHost, ArchivedAt: func() *time.Time { now := time.Now(); return &now }()},
		},
		grants: map[uuid.UUID][]rbac.Grant{},
	}
	readUser := uuid.New()
	manageUser := uuid.New()
	hosts.grants[readUser] = []rbac.Grant{
		newStubGrant(readUser, []rbac.Action{rbac.ActionCMDBRead}, "host", []uuid.UUID{hostA}),
	}
	hosts.grants[manageUser] = []rbac.Grant{
		newStubGrant(manageUser, []rbac.Action{rbac.ActionCMDBManage}, "host", []uuid.UUID{hostA, archivedHost}),
	}
	store := &stubCMDBStore{asset: cmdb.Asset{HostID: hostA, IDC: "idc-a", Custom: map[string]any{}}}
	h := NewCMDB(store, hosts, nil)

	// 被授权主机可读
	rec := doCMDB(h.getAssets, http.MethodGet, auth.User{ID: readUser}, map[string]string{"id": hostA.String()}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("授权主机读取状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	// 越权主机读取拒绝
	rec = doCMDB(h.getAssets, http.MethodGet, auth.User{ID: readUser}, map[string]string{"id": hostB.String()}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越权主机读取状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	// 只读授权不能写
	rec = doCMDB(h.putAssets, http.MethodPut, auth.User{ID: readUser},
		map[string]string{"id": hostA.String()}, `{"owner":"bob"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("只读授权写入状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	// 管理授权仍不能写范围外主机
	rec = doCMDB(h.putAssets, http.MethodPut, auth.User{ID: manageUser},
		map[string]string{"id": hostB.String()}, `{"owner":"bob"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越权主机写入状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	// 已归档主机拒绝资产写入
	rec = doCMDB(h.putAssets, http.MethodPut, auth.User{ID: manageUser},
		map[string]string{"id": archivedHost.String()}, `{"owner":"bob"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("已归档主机写入状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	// 平台管理员可读范围外主机
	rec = doCMDB(h.getAssets, http.MethodGet, auth.User{ID: uuid.New(), IsPlatformAdmin: true},
		map[string]string{"id": hostA.String()}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("平台管理员读取状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	// 字段列表要求全局 cmdb:read，主机范围授权不足
	rec = doCMDB(h.listFields, http.MethodGet, auth.User{ID: readUser}, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("主机范围读取字段定义状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
	// 字段维护要求全局 cmdb:manage，主机范围授权不足
	rec = doCMDB(h.createField, http.MethodPost, auth.User{ID: manageUser}, nil,
		`{"key":"cost","label":"成本","kind":"number"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("主机范围创建字段状态码 = %d, 期望 403，响应 %s", rec.Code, rec.Body.String())
	}
}

// TestHostUpdateRejectsAssetFields 单元：更新主机请求体出现资产/归档/密钥字段即视为非法入参
func TestHostUpdateRejectsAssetFields(t *testing.T) {
	baseFields := map[string]json.RawMessage{
		"name": json.RawMessage(`"h1"`),
		"tags": json.RawMessage(`{"env":"prod"}`),
	}
	if err := inventory.ValidateHostUpdateKeys(baseFields); err != nil {
		t.Fatalf("普通主机字段不应被拒绝: %v", err)
	}
	for _, field := range []string{
		"idc", "rack", "purpose", "owner", "env", "cpu_cores", "mem_mb", "disk_gb",
		"asset_no", "ssh_host_key", "archived_at",
	} {
		raw := map[string]json.RawMessage{
			"name": json.RawMessage(`"h1"`),
		}
		raw[field] = json.RawMessage(`""`)
		err := inventory.ValidateHostUpdateKeys(raw)
		if err == nil {
			t.Fatalf("资产字段 %s 应被拒绝", field)
		}
		if !strings.Contains(err.Error(), field) {
			t.Fatalf("错误信息应包含字段名 %s，实际 %v", field, err)
		}
	}
}

// TestApplyAssetUpdateValidation 单元：固定字段按提交键覆盖、自定义字段按 kind 校验
func TestApplyAssetUpdateValidation(t *testing.T) {
	current := cmdb.Asset{
		HostID:   uuid.New(),
		IDC:      "idc-a",
		Owner:    "alice",
		CPUCores: func() *int { v := 4; return &v }(),
		MemMB:    func() *int { v := 2048; return &v }(),
		Custom:   map[string]any{"cost": float64(10)},
	}
	fields := []cmdb.Field{
		{Key: "cost", Kind: "number"},
		{Key: "buy_date", Kind: "date"},
		{Key: "note", Kind: "text"},
	}

	// 只提交部分字段：未提交的固定字段与自定义字段保持不变
	updated, changed, err := applyAssetUpdate(current, map[string]json.RawMessage{
		"owner":  json.RawMessage(`"bob"`),
		"mem_mb": json.RawMessage(`null`),
		"custom": json.RawMessage(`{"cost":12.5,"buy_date":"2026-12-15","note":"机房A"}`),
	}, fields)
	if err != nil {
		t.Fatalf("合法更新失败: %v", err)
	}
	if updated.IDC != "idc-a" || *updated.CPUCores != 4 {
		t.Fatalf("未提交字段被覆盖: %+v", updated)
	}
	if updated.Owner != "bob" || updated.MemMB != nil {
		t.Fatalf("提交字段未生效: %+v", updated)
	}
	if updated.Custom["cost"] != json.Number("12.5") && updated.Custom["cost"] != 12.5 {
		t.Fatalf("自定义数值未写入: %#v", updated.Custom["cost"])
	}
	if updated.Custom["buy_date"] != "2026-12-15" || updated.Custom["note"] != "机房A" {
		t.Fatalf("自定义字符串未写入: %#v", updated.Custom)
	}
	wantChanged := map[string]bool{"owner": true, "mem_mb": true, "custom.cost": true, "custom.buy_date": true, "custom.note": true}
	if len(changed) != len(wantChanged) {
		t.Fatalf("变更字段 = %v, 期望 %v", changed, wantChanged)
	}
	for _, name := range changed {
		if !wantChanged[name] {
			t.Fatalf("出现意外变更字段 %s，全部 %v", name, changed)
		}
	}

	badCases := []struct {
		name string
		body string
	}{
		{"未知自定义键", `{"custom":{"unknown":1}}`},
		{"number 传字符串", `{"custom":{"cost":"abc"}}`},
		{"number 传布尔", `{"custom":{"cost":true}}`},
		{"date 格式错误", `{"custom":{"buy_date":"2026/12/15"}}`},
		{"date 非法日期", `{"custom":{"buy_date":"2026-02-30"}}`},
		{"text 传数字", `{"custom":{"note":123}}`},
		{"固定整数字段传字符串", `{"cpu_cores":"8"}`},
		{"固定整数字段传小数", `{"cpu_cores":1.5}`},
		{"固定文本字段传数字", `{"idc":123}`},
	}
	for _, tc := range badCases {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte(tc.body), &raw); err != nil {
			t.Fatalf("%s 测试体非法: %v", tc.name, err)
		}
		if _, _, err := applyAssetUpdate(current, raw, fields); err == nil {
			t.Fatalf("%s 应返回校验错误", tc.name)
		}
	}
}

// TestAssetUpdateRecordsHistoryAndAudit 集成：资产更新写历史与审计，自定义字段 CRUD 全链路
func TestAssetUpdateRecordsHistoryAndAudit(t *testing.T) {
	ctx, pool := integrationPool(t)
	invStore := inventory.NewPGStore(pool)
	cmdbStore := cmdb.NewStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	site, err := invStore.CreateSite(ctx, "cmdb-http-site-"+suffix, "")
	if err != nil {
		t.Fatal(err)
	}
	node, err := invStore.CreateNode(ctx, site.ID, "cmdb-http-node-"+suffix)
	if err != nil {
		t.Fatal(err)
	}
	host, err := invStore.CreateHost(ctx, inventory.Host{
		NodeID: node.ID, Name: "cmdb-http-host-" + suffix, Address: "10.30.0.1", Port: 22, OS: "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	fieldKey := "cost_" + suffix
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from asset_fields where key = $1`, fieldKey)
		pool.Exec(b, `delete from asset_history where host_id = $1`, host.ID)
		pool.Exec(b, `delete from host_assets where host_id = $1`, host.ID)
		pool.Exec(b, `delete from hosts where node_id = $1`, node.ID)
		pool.Exec(b, `delete from nodes where id = $1`, node.ID)
		pool.Exec(b, `delete from sites where id = $1`, site.ID)
	})

	adminID := insertTestUser(t, pool, true)
	sessions := auth.NewSessions(pool, time.Hour)
	adminCookie := newTestSession(t, sessions, adminID)
	mux := http.NewServeMux()
	NewCMDB(cmdbStore, invStore, audit.New(pool)).Register(mux, sessions)

	// 创建自定义字段定义
	rec := doJSON(mux, http.MethodPost, "/api/cmdb/fields", adminCookie,
		fmt.Sprintf(`{"key":%q,"label":"成本","kind":"number"}`, fieldKey))
	if rec.Code != http.StatusCreated {
		t.Fatalf("创建字段状态码 = %d, 期望 201，响应 %s", rec.Code, rec.Body.String())
	}
	// 重复 key 返回 409
	rec = doJSON(mux, http.MethodPost, "/api/cmdb/fields", adminCookie,
		fmt.Sprintf(`{"key":%q,"label":"成本2","kind":"number"}`, fieldKey))
	if rec.Code != http.StatusConflict {
		t.Fatalf("重复字段状态码 = %d, 期望 409，响应 %s", rec.Code, rec.Body.String())
	}
	// 非法 kind 返回 400
	rec = doJSON(mux, http.MethodPost, "/api/cmdb/fields", adminCookie,
		`{"key":"bad_kind","label":"x","kind":"bool"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 kind 状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	// 字段列表包含新字段
	rec = doJSON(mux, http.MethodGet, "/api/cmdb/fields", adminCookie, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fieldKey) {
		t.Fatalf("字段列表状态码 = %d，响应 %s", rec.Code, rec.Body.String())
	}

	// 更新资产：固定字段 + 自定义字段
	assetPath := "/api/hosts/" + host.ID.String() + "/assets"
	body := fmt.Sprintf(`{"idc":"idc-1","owner":"alice","cpu_cores":8,"custom":{%q:12.5}}`, fieldKey)
	rec = doJSON(mux, http.MethodPut, assetPath, adminCookie, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("资产更新状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	// 只提交 env，不应清空之前提交的 idc/owner/cpu_cores
	rec = doJSON(mux, http.MethodPut, assetPath, adminCookie, `{"env":"prod"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("二次资产更新状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	// 未知自定义键与非法类型返回 400
	rec = doJSON(mux, http.MethodPut, assetPath, adminCookie, `{"custom":{"not_exists":1}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未知自定义键状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(mux, http.MethodPut, assetPath, adminCookie,
		fmt.Sprintf(`{"custom":{%q:"not-a-number"}}`, fieldKey))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法自定义值状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}

	// 读取资产：固定字段保留、自定义字段与两条历史可见
	rec = doJSON(mux, http.MethodGet, assetPath, adminCookie, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("资产读取状态码 = %d, 期望 200，响应 %s", rec.Code, rec.Body.String())
	}
	var view struct {
		IDC      string         `json:"idc"`
		Owner    string         `json:"owner"`
		Env      string         `json:"env"`
		CPUCores *int           `json:"cpu_cores"`
		Custom   map[string]any `json:"custom"`
		History  []cmdb.History `json:"history"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("解析资产响应失败: %v，响应 %s", err, rec.Body.String())
	}
	if view.IDC != "idc-1" || view.Owner != "alice" || view.Env != "prod" || view.CPUCores == nil || *view.CPUCores != 8 {
		t.Fatalf("资产固定字段不符合预期: %+v", view)
	}
	if view.Custom[fieldKey] == nil {
		t.Fatalf("自定义字段缺失: %+v", view.Custom)
	}
	if len(view.History) != 2 {
		t.Fatalf("历史条数 = %d, 期望 2: %+v", len(view.History), view.History)
	}
	if _, ok := view.History[1].Changes["idc"]; !ok {
		t.Fatalf("首次历史缺少 idc 变更: %+v", view.History[1].Changes)
	}
	if view.History[0].ActorID == nil || *view.History[0].ActorID != adminID {
		t.Fatalf("历史 actor 不正确: %+v", view.History[0])
	}

	// 审计：cmdb.field.create、cmdb.update（只含字段名，不含值）、cmdb.field.delete
	var detailText string
	if err := pool.QueryRow(ctx,
		`select detail::text from audit_logs where action = 'cmdb.update' and target_id = $1 order by id desc limit 1`,
		host.ID.String(),
	).Scan(&detailText); err != nil {
		t.Fatalf("未找到 cmdb.update 审计: %v", err)
	}
	var detail struct {
		Fields []string `json:"fields"`
	}
	if err := json.Unmarshal([]byte(detailText), &detail); err != nil {
		t.Fatalf("解析审计 detail 失败: %v", err)
	}
	foundEnv := false
	for _, f := range detail.Fields {
		if f == "env" {
			foundEnv = true
		}
	}
	if !foundEnv {
		t.Fatalf("cmdb.update 审计缺少 env 字段名: %s", detailText)
	}
	if strings.Contains(detailText, "idc-1") || strings.Contains(detailText, "alice") || strings.Contains(detailText, "12.5") {
		t.Fatalf("审计 detail 不应包含资产值: %s", detailText)
	}
	var createCount int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'cmdb.field.create' and detail->>'key' = $1`,
		fieldKey,
	).Scan(&createCount); err != nil {
		t.Fatal(err)
	}
	if createCount == 0 {
		t.Fatalf("未找到 cmdb.field.create 审计")
	}

	// 删除字段并写审计；再次删除返回 404
	rec = doJSON(mux, http.MethodDelete, "/api/cmdb/fields/"+fieldKey, adminCookie, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("删除字段状态码 = %d, 期望 204，响应 %s", rec.Code, rec.Body.String())
	}
	var deleteCount int
	if err := pool.QueryRow(ctx,
		`select count(*) from audit_logs where action = 'cmdb.field.delete' and detail->>'key' = $1`,
		fieldKey,
	).Scan(&deleteCount); err != nil {
		t.Fatal(err)
	}
	if deleteCount == 0 {
		t.Fatalf("未找到 cmdb.field.delete 审计")
	}
	rec = doJSON(mux, http.MethodDelete, "/api/cmdb/fields/"+fieldKey, adminCookie, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("重复删除字段状态码 = %d, 期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// HTTP 层：PUT /api/hosts/{id} 出现资产字段返回 400
	NewInventory(invStore, audit.New(pool)).Register(mux, sessions)
	rec = doJSON(mux, http.MethodPut, "/api/hosts/"+host.ID.String(), adminCookie, `{"idc":"idc-x"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("更新主机携带资产字段状态码 = %d, 期望 400，响应 %s", rec.Code, rec.Body.String())
	}
}
