// 文件名: monitor.go
// 描述: 监控聚合 HTTP 接口：主机监控视图、全局告警列表与监控源/映射管理接口
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/monitor"
)

// Monitor 监控聚合接口
type Monitor struct {
	svc *monitor.Service
}

// NewMonitor 构造监控聚合接口
func NewMonitor(svc *monitor.Service) *Monitor {
	return &Monitor{svc: svc}
}

// Register 注册监控路由，全部要求登录；查看接口的 monitor:view 主机范围权限由服务层判定
func (h *Monitor) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	// 查看接口
	mux.Handle("GET /api/hosts/{id}/monitor", require(h.hostMonitor))
	mux.Handle("GET /api/monitor/problems", require(h.listProblems))
	mux.Handle("GET /api/monitor/sources/options", require(h.sourceOptions))
	// 管理接口（仅平台管理员）
	mux.Handle("GET /api/monitor/sources", require(h.listSources))
	mux.Handle("POST /api/monitor/sources", require(h.createSource))
	mux.Handle("PUT /api/monitor/sources/{id}", require(h.updateSource))
	mux.Handle("DELETE /api/monitor/sources/{id}", require(h.deleteSource))
	mux.Handle("POST /api/monitor/sources/{id}/sync", require(h.syncSource))
	mux.Handle("GET /api/monitor/sources/{id}/hosts", require(h.listSourceHosts))
	mux.Handle("PUT /api/monitor/sources/{id}/hosts/{zhostid}/mapping", require(h.setMapping))
}

// monitorSourceRequest 监控源创建/更新请求体
type monitorSourceRequest struct {
	Name                string            `json:"name"`
	APIURL              string            `json:"api_url"`
	WebURL              string            `json:"web_url"`
	Token               string            `json:"token"`
	SyncIntervalSeconds int               `json:"sync_interval_seconds"`
	MetricKeys          map[string]string `json:"metric_keys"`
}

// monitorMappingRequest 手工映射请求体：HostID 用 RawMessage 区分缺失与显式 null，mode 为 auto 或 manual
type monitorMappingRequest struct {
	HostID json.RawMessage `json:"host_id"`
	Mode   string          `json:"mode"`
}

// sourceOptions 处理 GET /api/monitor/sources/options，返回告警页来源筛选选项（仅 id/name）
func (h *Monitor) sourceOptions(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	opts, err := h.svc.ListSourceOptions(r.Context(), user)
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// listSources 处理 GET /api/monitor/sources，返回不含 Token 的监控源列表
func (h *Monitor) listSources(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	sources, err := h.svc.ListSources(r.Context())
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sources)
}

// createSource 处理 POST /api/monitor/sources，校验、加密 Token 并写审计后返回新建源
func (h *Monitor) createSource(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	var req monitorSourceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	view, err := h.svc.CreateSource(r.Context(), &user.ID, monitor.SourceInput{
		Name:                req.Name,
		APIURL:              req.APIURL,
		WebURL:              req.WebURL,
		Token:               req.Token,
		SyncIntervalSeconds: req.SyncIntervalSeconds,
		MetricKeys:          req.MetricKeys,
	})
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// updateSource 处理 PUT /api/monitor/sources/{id}，全量替换可编辑字段（token 留空保留原密文）
func (h *Monitor) updateSource(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req monitorSourceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	view, err := h.svc.UpdateSource(r.Context(), &user.ID, id, monitor.SourceInput{
		Name:                req.Name,
		APIURL:              req.APIURL,
		WebURL:              req.WebURL,
		Token:               req.Token,
		SyncIntervalSeconds: req.SyncIntervalSeconds,
		MetricKeys:          req.MetricKeys,
	})
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// deleteSource 处理 DELETE /api/monitor/sources/{id}，级联删除快照并写审计
func (h *Monitor) deleteSource(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSource(r.Context(), &user.ID, id); err != nil {
		writeMonitorErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// syncSource 处理 POST /api/monitor/sources/{id}/sync，置 next_sync_at=now() 触发下一轮拉取
func (h *Monitor) syncSource(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	if err := h.svc.RequestSync(r.Context(), id); err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

// listSourceHosts 处理 GET /api/monitor/sources/{id}/hosts，解析筛选/分页参数并返回 Zabbix 主机映射列表
func (h *Monitor) listSourceHosts(w http.ResponseWriter, r *http.Request) {
	if _, ok := requirePlatformAdmin(w, r); !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	mapping := r.URL.Query().Get("mapping")
	switch mapping {
	case "", "all":
		mapping = ""
	case "unmapped", "mapped":
	default:
		http.Error(w, "invalid mapping", http.StatusBadRequest)
		return
	}
	limit := 100
	limitPtr, ok := queryOptionalInt(w, r, "limit")
	if !ok {
		return
	}
	if limitPtr != nil {
		if *limitPtr < 1 || *limitPtr > 500 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		limit = *limitPtr
	}
	offset, ok := queryNonNegativeInt(w, r, "offset")
	if !ok {
		return
	}
	page, err := h.svc.ListSourceHosts(r.Context(), id, monitor.SourceHostFilter{
		Mapping: mapping,
		Query:   r.URL.Query().Get("q"),
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// setMapping 处理 PUT /api/monitor/sources/{id}/hosts/{zhostid}/mapping：
// mode=auto 恢复自动匹配；mode 为空或 manual 时必须显式提供 host_id（uuid 或 null），未知 mode 返回 400
func (h *Monitor) setMapping(w http.ResponseWriter, r *http.Request) {
	user, ok := requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	var req monitorMappingRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var mappingReq monitor.MappingRequest
	switch req.Mode {
	case "", "manual":
		if req.HostID == nil {
			http.Error(w, monitor.ErrInvalid.Error(), http.StatusBadRequest)
			return
		}
		var hostID *uuid.UUID
		if err := json.Unmarshal(req.HostID, &hostID); err != nil {
			http.Error(w, "invalid host_id", http.StatusBadRequest)
			return
		}
		mappingReq = monitor.MappingRequest{Mode: "manual", HostID: hostID}
	case "auto":
		mappingReq = monitor.MappingRequest{Mode: "auto"}
	default:
		http.Error(w, monitor.ErrInvalid.Error(), http.StatusBadRequest)
		return
	}
	host, err := h.svc.SetMapping(r.Context(), &user.ID, id, r.PathValue("zhostid"), mappingReq)
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, host)
}

// hostMonitor 处理 GET /api/hosts/{id}/monitor，返回主机在映射监控源上的指标与最近告警
func (h *Monitor) hostMonitor(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	view, err := h.svc.GetHostMonitor(r.Context(), user, id)
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// listProblems 处理 GET /api/monitor/problems，解析筛选与分页参数后返回当前用户可见的告警分页
func (h *Monitor) listProblems(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	severity, ok := queryOptionalInt(w, r, "severity")
	if !ok {
		return
	}
	sourceID, ok := queryOptionalUUID(w, r, "source_id")
	if !ok {
		return
	}
	domainID, ok := queryOptionalUUID(w, r, "domain_id")
	if !ok {
		return
	}
	hostID, ok := queryOptionalUUID(w, r, "host_id")
	if !ok {
		return
	}
	limitPtr, ok := queryOptionalInt(w, r, "limit")
	if !ok {
		return
	}
	offsetPtr, ok := queryOptionalInt(w, r, "offset")
	if !ok {
		return
	}
	limit, offset := 0, 0
	if limitPtr != nil {
		limit = *limitPtr
	}
	if offsetPtr != nil {
		offset = *offsetPtr
	}
	page, err := h.svc.ListProblems(r.Context(), user, monitor.ProblemFilter{
		Status:   r.URL.Query().Get("status"),
		Severity: severity,
		SourceID: sourceID,
		DomainID: domainID,
		HostID:   hostID,
		Query:    r.URL.Query().Get("q"),
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		writeMonitorErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

// queryOptionalInt 解析可选整数查询参数；未传返回 nil，非法整数写 400
func queryOptionalInt(w http.ResponseWriter, r *http.Request, key string) (*int, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return nil, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return nil, false
	}
	return &n, true
}

// queryOptionalUUID 解析可选 UUID 查询参数；未传返回 nil，非法 UUID 写 400
func queryOptionalUUID(w http.ResponseWriter, r *http.Request, key string) (*uuid.UUID, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return nil, true
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return nil, false
	}
	return &id, true
}

// writeMonitorErr 把监控领域错误映射为 HTTP 状态码，未知错误统一返回通用 500 文本避免泄露内部信息
func writeMonitorErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, monitor.ErrNoSecretKey):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, monitor.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, monitor.ErrNotFound), errors.Is(err, monitor.ErrHostNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, monitor.ErrConflict):
		http.Error(w, "conflict", http.StatusConflict)
	case errors.Is(err, monitor.ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, monitor.ErrHostArchived):
		http.Error(w, "host archived", http.StatusConflict)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
