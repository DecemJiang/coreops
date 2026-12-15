// 文件名: monitor.go
// 描述: 监控聚合 HTTP 接口：主机监控视图与全局告警列表（管理接口后续在同文件补充）
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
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
