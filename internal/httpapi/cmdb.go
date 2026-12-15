// 文件名: cmdb.go
// 描述: CMDB 资产信息 HTTP 接口：固定字段与自定义字段读写、变更历史与字段定义维护
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/cmdb"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// errInvalidAsset 资产更新入参校验失败
var errInvalidAsset = errors.New("资产参数不合法")

// cmdbStore CMDB 资产与字段定义存储
type cmdbStore interface {
	Asset(ctx context.Context, hostID uuid.UUID) (cmdb.Asset, error)
	SaveAsset(ctx context.Context, hostID uuid.UUID, a cmdb.Asset, actor *uuid.UUID) error
	ApplyAssetPatch(ctx context.Context, hostID uuid.UUID, patch cmdb.AssetPatch, actor *uuid.UUID, auditFn cmdb.AssetAuditFunc) error
	History(ctx context.Context, hostID uuid.UUID, limit int) ([]cmdb.History, error)
	Fields(ctx context.Context) ([]cmdb.Field, error)
	CreateField(ctx context.Context, f cmdb.Field) error
	DeleteField(ctx context.Context, key string) error
}

// cmdbHosts 资产接口需要的主机与授权查询，inventory.Store 直接满足
type cmdbHosts interface {
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
}

// CMDB CMDB 资产接口
type CMDB struct {
	store   cmdbStore
	hosts   cmdbHosts
	auditor *audit.Service
}

// NewCMDB 构造 CMDB 接口；资产读写按主机范围判定，字段定义维护仅全局授权可做
func NewCMDB(store cmdbStore, hosts cmdbHosts, auditor *audit.Service) *CMDB {
	return &CMDB{store: store, hosts: hosts, auditor: auditor}
}

// Register 注册 CMDB 路由，全部要求登录
func (h *CMDB) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/hosts/{id}/assets", require(h.getAssets))
	mux.Handle("PUT /api/hosts/{id}/assets", require(h.putAssets))
	mux.Handle("GET /api/cmdb/fields", require(h.listFields))
	mux.Handle("POST /api/cmdb/fields", require(h.createField))
	mux.Handle("DELETE /api/cmdb/fields/{key}", require(h.deleteField))
}

// assetView 资产响应体：固定字段与自定义字段平铺，附带最近历史
type assetView struct {
	cmdb.Asset
	History []cmdb.History `json:"history"`
}

// fieldRequest 自定义字段创建请求体
type fieldRequest struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

// require 校验当前用户对动作的授权；host 非空时按主机业务域与标签判定，为空时仅全局授权匹配
func (h *CMDB) require(w http.ResponseWriter, r *http.Request, action rbac.Action, host *inventory.Host) (auth.User, bool) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return auth.User{}, false
	}
	if user.IsPlatformAdmin {
		return user, true
	}
	grants, err := h.hosts.ListGrantsForUser(r.Context(), user.ID)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return auth.User{}, false
	}
	req := rbac.Request{UserID: user.ID, Action: action}
	if host != nil {
		req.HostID = host.ID
		if host.DomainID != nil {
			req.DomainID = *host.DomainID
		}
		req.Tags = host.Tags
	}
	if !rbac.Decide(grants, req).Allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return auth.User{}, false
	}
	return user, true
}

// loadHost 解析路径 id 并读取主机，失败时写回错误响应
func (h *CMDB) loadHost(w http.ResponseWriter, r *http.Request) (inventory.Host, bool) {
	id, ok := pathUUID(w, r)
	if !ok {
		return inventory.Host{}, false
	}
	host, err := h.hosts.GetHost(r.Context(), id)
	if err != nil {
		writeInventoryErr(w, err)
		return inventory.Host{}, false
	}
	return host, true
}

// getAssets 处理 GET /api/hosts/{id}/assets，返回固定字段、自定义字段与最近 50 条历史
func (h *CMDB) getAssets(w http.ResponseWriter, r *http.Request) {
	host, ok := h.loadHost(w, r)
	if !ok {
		return
	}
	if _, ok := h.require(w, r, rbac.ActionCMDBRead, &host); !ok {
		return
	}
	h.writeAssetView(w, r, host.ID)
}

// putAssets 处理 PUT /api/hosts/{id}/assets，仅提交的键生效，先写审计再落库
func (h *CMDB) putAssets(w http.ResponseWriter, r *http.Request) {
	host, ok := h.loadHost(w, r)
	if !ok {
		return
	}
	if _, ok := h.require(w, r, rbac.ActionCMDBManage, &host); !ok {
		return
	}
	// 已归档主机禁止资产写入，与账户写入保持一致
	if host.ArchivedAt != nil {
		writeInventoryErr(w, inventory.ErrHostArchived)
		return
	}
	var raw map[string]json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	fields, err := h.store.Fields(r.Context())
	if err != nil {
		writeCMDBErr(w, err)
		return
	}
	patch, err := parseAssetPatch(raw, fields)
	if err != nil {
		writeCMDBErr(w, err)
		return
	}
	// 在存储事务内锁定并读取最新资产后应用补丁，审计与资产更新同事务 fail-closed
	actor := auditActor(r)
	if err := h.store.ApplyAssetPatch(r.Context(), host.ID, patch, actor, func(ctx context.Context, tx pgx.Tx, changed []string) error {
		if changed == nil {
			changed = []string{}
		}
		return h.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "cmdb.update",
			TargetType: "host",
			TargetID:   host.ID.String(),
			Detail:     map[string]any{"host_id": host.ID.String(), "fields": changed},
		})
	}); err != nil {
		writeCMDBErr(w, err)
		return
	}
	h.writeAssetView(w, r, host.ID)
}

// writeAssetView 读取资产与历史并以 JSON 返回
func (h *CMDB) writeAssetView(w http.ResponseWriter, r *http.Request, hostID uuid.UUID) {
	asset, err := h.store.Asset(r.Context(), hostID)
	if err != nil {
		writeCMDBErr(w, err)
		return
	}
	history, err := h.store.History(r.Context(), hostID, 50)
	if err != nil {
		writeCMDBErr(w, err)
		return
	}
	if history == nil {
		history = []cmdb.History{}
	}
	writeJSON(w, http.StatusOK, assetView{Asset: asset, History: history})
}

// listFields 处理 GET /api/cmdb/fields，要求全局 cmdb:read
func (h *CMDB) listFields(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.require(w, r, rbac.ActionCMDBRead, nil); !ok {
		return
	}
	fields, err := h.store.Fields(r.Context())
	if err != nil {
		writeCMDBErr(w, err)
		return
	}
	if fields == nil {
		fields = []cmdb.Field{}
	}
	writeJSON(w, http.StatusOK, fields)
}

// createField 处理 POST /api/cmdb/fields，要求全局 cmdb:manage，先写审计再落库
func (h *CMDB) createField(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.require(w, r, rbac.ActionCMDBManage, nil); !ok {
		return
	}
	var req fieldRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Key) == "" {
		writeCMDBErr(w, cmdb.ErrInvalidKey)
		return
	}
	switch req.Kind {
	case "text", "number", "date":
	default:
		writeCMDBErr(w, cmdb.ErrInvalidKind)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "cmdb.field.create",
		TargetType: "cmdb_field",
		TargetID:   req.Key,
		Detail:     map[string]any{"key": req.Key, "label": req.Label, "kind": req.Kind},
	}) {
		return
	}
	if err := h.store.CreateField(r.Context(), cmdb.Field{Key: req.Key, Label: req.Label, Kind: req.Kind}); err != nil {
		writeCMDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

// deleteField 处理 DELETE /api/cmdb/fields/{key}，要求全局 cmdb:manage，仅删除定义
func (h *CMDB) deleteField(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.require(w, r, rbac.ActionCMDBManage, nil); !ok {
		return
	}
	key := r.PathValue("key")
	if key == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !writeAudit(w, r, h.auditor, audit.Entry{
		ActorID:    auditActor(r),
		Action:     "cmdb.field.delete",
		TargetType: "cmdb_field",
		TargetID:   key,
		Detail:     map[string]any{"key": key},
	}) {
		return
	}
	if err := h.store.DeleteField(r.Context(), key); err != nil {
		writeCMDBErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// parseAssetPatch 校验请求体并提取只含已提交字段的资产补丁
func parseAssetPatch(raw map[string]json.RawMessage, fields []cmdb.Field) (cmdb.AssetPatch, error) {
	patch := cmdb.AssetPatch{
		Text:   map[string]string{},
		Int:    map[string]*int{},
		Custom: map[string]any{},
	}
	for _, key := range []string{"idc", "rack", "purpose", "owner", "env", "asset_no"} {
		rawVal, ok := raw[key]
		if !ok {
			continue
		}
		var p *string
		if err := json.Unmarshal(rawVal, &p); err != nil {
			return cmdb.AssetPatch{}, fmt.Errorf("%w: 字段 %s 需为字符串", errInvalidAsset, key)
		}
		if p == nil {
			patch.Text[key] = ""
		} else {
			patch.Text[key] = *p
		}
	}
	for _, key := range []string{"cpu_cores", "mem_mb", "disk_gb"} {
		rawVal, ok := raw[key]
		if !ok {
			continue
		}
		var p *int
		if err := json.Unmarshal(rawVal, &p); err != nil {
			return cmdb.AssetPatch{}, fmt.Errorf("%w: 字段 %s 需为整数", errInvalidAsset, key)
		}
		patch.Int[key] = p
	}

	// 自定义字段：未知键或类型不符直接拒绝；null 视为清空为 null 值
	if rawCustom, ok := raw["custom"]; ok && strings.TrimSpace(string(rawCustom)) != "null" {
		var submitted map[string]json.RawMessage
		if err := json.Unmarshal(rawCustom, &submitted); err != nil {
			return cmdb.AssetPatch{}, fmt.Errorf("%w: custom 需为对象", errInvalidAsset)
		}
		kinds := make(map[string]string, len(fields))
		for _, f := range fields {
			kinds[f.Key] = f.Kind
		}
		for k, v := range submitted {
			kind, ok := kinds[k]
			if !ok {
				return cmdb.AssetPatch{}, fmt.Errorf("%w: 未知自定义字段 %s", errInvalidAsset, k)
			}
			val, err := parseCustomValue(kind, k, v)
			if err != nil {
				return cmdb.AssetPatch{}, err
			}
			patch.Custom[k] = val
		}
	}
	return patch, nil
}

// applyPatchToAsset 在当前资产上只覆盖补丁提交的字段，返回新资产（不修改 current）
func applyPatchToAsset(current cmdb.Asset, patch cmdb.AssetPatch) cmdb.Asset {
	updated := current
	updated.Custom = make(map[string]any, len(current.Custom)+len(patch.Custom))
	for k, v := range current.Custom {
		updated.Custom[k] = v
	}
	if v, ok := patch.Text["idc"]; ok {
		updated.IDC = v
	}
	if v, ok := patch.Text["rack"]; ok {
		updated.Rack = v
	}
	if v, ok := patch.Text["purpose"]; ok {
		updated.Purpose = v
	}
	if v, ok := patch.Text["owner"]; ok {
		updated.Owner = v
	}
	if v, ok := patch.Text["env"]; ok {
		updated.Env = v
	}
	if v, ok := patch.Text["asset_no"]; ok {
		updated.AssetNo = v
	}
	if v, ok := patch.Int["cpu_cores"]; ok {
		updated.CPUCores = v
	}
	if v, ok := patch.Int["mem_mb"]; ok {
		updated.MemMB = v
	}
	if v, ok := patch.Int["disk_gb"]; ok {
		updated.DiskGB = v
	}
	for k, v := range patch.Custom {
		updated.Custom[k] = v
	}
	return updated
}

// applyAssetUpdate 在当前资产上只覆盖请求提交的键，返回更新后的资产与发生变化的字段名
func applyAssetUpdate(current cmdb.Asset, raw map[string]json.RawMessage, fields []cmdb.Field) (cmdb.Asset, []string, error) {
	patch, err := parseAssetPatch(raw, fields)
	if err != nil {
		return cmdb.Asset{}, nil, err
	}
	updated := applyPatchToAsset(current, patch)

	changed := make([]string, 0)
	if current.IDC != updated.IDC {
		changed = append(changed, "idc")
	}
	if current.Rack != updated.Rack {
		changed = append(changed, "rack")
	}
	if current.Purpose != updated.Purpose {
		changed = append(changed, "purpose")
	}
	if current.Owner != updated.Owner {
		changed = append(changed, "owner")
	}
	if current.Env != updated.Env {
		changed = append(changed, "env")
	}
	if current.AssetNo != updated.AssetNo {
		changed = append(changed, "asset_no")
	}
	if !cmdbIntPtrEqual(current.CPUCores, updated.CPUCores) {
		changed = append(changed, "cpu_cores")
	}
	if !cmdbIntPtrEqual(current.MemMB, updated.MemMB) {
		changed = append(changed, "mem_mb")
	}
	if !cmdbIntPtrEqual(current.DiskGB, updated.DiskGB) {
		changed = append(changed, "disk_gb")
	}
	submittedKeys := make([]string, 0, len(patch.Custom))
	for k := range patch.Custom {
		submittedKeys = append(submittedKeys, k)
	}
	sort.Strings(submittedKeys)
	for _, k := range submittedKeys {
		if !cmdbJSONEqual(current.Custom[k], updated.Custom[k]) {
			changed = append(changed, "custom."+k)
		}
	}
	return updated, changed, nil
}

// parseCustomValue 按字段 kind 解析自定义字段值，null 原样存为 nil
func parseCustomValue(kind, key string, raw json.RawMessage) (any, error) {
	if strings.TrimSpace(string(raw)) == "null" {
		return nil, nil
	}
	switch kind {
	case "text":
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为文本", errInvalidAsset, key)
		}
		return s, nil
	case "number":
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为数字", errInvalidAsset, key)
		}
		num, ok := v.(json.Number)
		if !ok {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为数字", errInvalidAsset, key)
		}
		if _, err := num.Float64(); err != nil {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为数字", errInvalidAsset, key)
		}
		return num, nil
	case "date":
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为 YYYY-MM-DD 日期", errInvalidAsset, key)
		}
		if len(s) != 10 {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为 YYYY-MM-DD 日期", errInvalidAsset, key)
		}
		if _, err := time.Parse("2006-01-02", s); err != nil {
			return nil, fmt.Errorf("%w: 自定义字段 %s 需为 YYYY-MM-DD 日期", errInvalidAsset, key)
		}
		return s, nil
	default:
		return nil, fmt.Errorf("%w: 自定义字段 %s 类型未知", errInvalidAsset, key)
	}
}

// cmdbIntPtrEqual 比较两个可空整数指针
func cmdbIntPtrEqual(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// cmdbJSONEqual 以 JSON 序列化结果比较两个值
func cmdbJSONEqual(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ab) == string(bb)
}

// writeCMDBErr 把领域错误映射为 HTTP 状态码
func writeCMDBErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errInvalidAsset), errors.Is(err, cmdb.ErrInvalidKey), errors.Is(err, cmdb.ErrInvalidKind):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, cmdb.ErrHostNotFound), errors.Is(err, cmdb.ErrFieldNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, cmdb.ErrDuplicateField):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
