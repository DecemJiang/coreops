// 文件名: tasks.go
// 描述: 批量任务 HTTP 接口：创建、列表、详情与逐台输出查询
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/task"
)

// 任务列表分页默认值与上限
const (
	defaultTaskLimit = 50
	maxTaskLimit     = 200
)

// maxTaskBodyBytes 请求体上限：200 MiB 文件 base64 编码后大小加 1 MiB 余量
var maxTaskBodyBytes = int64(base64.StdEncoding.EncodedLen(200<<20) + 1<<20)

// Tasks 批量任务接口
type Tasks struct {
	svc *task.Service
}

// NewTasks 构造任务接口
func NewTasks(svc *task.Service) *Tasks {
	return &Tasks{svc: svc}
}

// Register 注册任务路由，全部要求登录
func (h *Tasks) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("POST /api/tasks", require(h.create))
	mux.Handle("GET /api/tasks", require(h.list))
	mux.Handle("GET /api/tasks/{id}", require(h.get))
	mux.Handle("GET /api/tasks/{id}/targets/{hostID}/output", require(h.output))
	mux.Handle("POST /api/tasks/{id}/rollback", require(h.rollback))
	mux.Handle("POST /api/tasks/{id}/retry", require(h.retry))
}

// taskView 任务创建响应体
type taskView struct {
	ID         uuid.UUID     `json:"id"`
	Kind       string        `json:"kind"`
	CreatedBy  uuid.UUID     `json:"created_by"`
	ParentID   *uuid.UUID    `json:"parent_task_id,omitempty"`
	Status     string        `json:"status"`
	Strategy   task.Strategy `json:"strategy"`
	CreatedAt  time.Time     `json:"created_at"`
	StartedAt  *time.Time    `json:"started_at,omitempty"`
	FinishedAt *time.Time    `json:"finished_at,omitempty"`
	Targets    []targetView  `json:"targets"`
}

// targetView 逐台目标响应体，不包含输出内容
type targetView struct {
	TaskID          uuid.UUID  `json:"task_id"`
	TargetID        uuid.UUID  `json:"target_id"`
	NodeID          uuid.UUID  `json:"node_id"`
	TargetType      string     `json:"target_type"`
	AccountAlias    string     `json:"account_alias"`
	Status          string     `json:"status"`
	ExitCode        *int       `json:"exit_code,omitempty"`
	OutputTruncated bool       `json:"output_truncated"`
	DurationMS      int64      `json:"duration_ms"`
	ErrorMessage    string     `json:"error_message"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

// outputView 目标输出响应体
type outputView struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}

// toTargetView 把目标模型转为响应体（不含 stdout/stderr）
func toTargetView(t task.Target) targetView {
	return targetView{
		TaskID:          t.TaskID,
		TargetID:        t.TargetID,
		NodeID:          t.NodeID,
		TargetType:      t.TargetType,
		AccountAlias:    t.AccountAlias,
		Status:          t.Status,
		ExitCode:        t.ExitCode,
		OutputTruncated: t.OutputTruncated,
		DurationMS:      t.DurationMS,
		ErrorMessage:    t.ErrorMessage,
		StartedAt:       t.StartedAt,
		FinishedAt:      t.FinishedAt,
	}
}

// toTaskView 把任务模型与目标列表转为响应体
func toTaskView(t task.Task, targets []task.Target) taskView {
	views := make([]targetView, 0, len(targets))
	for _, target := range targets {
		views = append(views, toTargetView(target))
	}
	return taskView{
		ID:         t.ID,
		Kind:       t.Kind,
		CreatedBy:  t.CreatedBy,
		ParentID:   t.ParentID,
		Status:     t.Status,
		Strategy:   t.Strategy,
		CreatedAt:  t.CreatedAt,
		StartedAt:  t.StartedAt,
		FinishedAt: t.FinishedAt,
		Targets:    views,
	}
}

// create 处理 POST /api/tasks；请求体超限返回 413，校验失败返回 400
func (h *Tasks) create(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskBodyBytes)
	var raw struct {
		task.CreateRequest
		PackageID string   `json:"package_id"`
		NodeIDs   []string `json:"node_ids"`
	}
	if !decodeJSON(w, r, &raw) {
		return
	}
	var (
		created task.Task
		err     error
	)
	if raw.Kind == "node_upgrade" {
		pkgID, parseErr := uuid.Parse(raw.PackageID)
		if parseErr != nil {
			http.Error(w, "invalid package_id", http.StatusBadRequest)
			return
		}
		nodeIDs := make([]uuid.UUID, 0, len(raw.NodeIDs))
		for _, rawID := range raw.NodeIDs {
			id, parseErr := uuid.Parse(rawID)
			if parseErr != nil {
				http.Error(w, "invalid node_id", http.StatusBadRequest)
				return
			}
			nodeIDs = append(nodeIDs, id)
		}
		created, err = h.svc.CreateNodeUpgrade(r.Context(), user, pkgID, nodeIDs)
	} else {
		created, err = h.svc.Create(r.Context(), user, raw.CreateRequest)
	}
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	targets, err := h.svc.Targets(r.Context(), created.ID)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toTaskView(created, targets))
}

// list 处理 GET /api/tasks?limit=&offset=，只返回当前用户可见的任务
func (h *Tasks) list(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	limit, ok := queryInt(w, r, "limit", defaultTaskLimit, 1, maxTaskLimit)
	if !ok {
		return
	}
	offset, ok := queryInt(w, r, "offset", 0, 0, 0)
	if !ok {
		return
	}
	tasks, err := h.svc.ListVisible(r.Context(), user, limit, offset)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	views := make([]taskView, 0, len(tasks))
	for _, t := range tasks {
		views = append(views, toTaskView(t, nil))
	}
	writeJSON(w, http.StatusOK, views)
}

// get 处理 GET /api/tasks/{id}，返回任务与逐台目标（不含输出）
func (h *Tasks) get(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	t, targets, err := h.svc.GetVisible(r.Context(), user, id)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toTaskView(t, targets))
}

// output 处理 GET /api/tasks/{id}/targets/{hostID}/output，返回单台目标输出
func (h *Tasks) output(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	hostID, err := uuid.Parse(r.PathValue("hostID"))
	if err != nil {
		http.Error(w, "invalid host id", http.StatusBadRequest)
		return
	}
	target, err := h.svc.Output(r.Context(), user, id, hostID)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, outputView{
		Stdout:    target.Stdout,
		Stderr:    target.Stderr,
		Truncated: target.OutputTruncated,
	})
}

// rollback 处理 POST /api/tasks/{id}/rollback，返回新建的回滚任务
func (h *Tasks) rollback(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	created, err := h.svc.Rollback(r.Context(), user, id)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	targets, err := h.svc.Targets(r.Context(), created.ID)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toTaskView(created, targets))
}

// retry 处理 POST /api/tasks/{id}/retry，返回新建的重试任务
func (h *Tasks) retry(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := pathUUID(w, r)
	if !ok {
		return
	}
	created, err := h.svc.Retry(r.Context(), user, id)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	targets, err := h.svc.Targets(r.Context(), created.ID)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toTaskView(created, targets))
}

// queryInt 解析整数查询参数，缺省返回 def；越界（min/max 为 0 时不检查）或非法返回 400
func queryInt(w http.ResponseWriter, r *http.Request, key string, def, min, max int) (int, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || (max > 0 && n > max) {
		http.Error(w, "invalid "+key, http.StatusBadRequest)
		return 0, false
	}
	return n, true
}

// writeTaskErr 把任务领域错误映射为 HTTP 状态码
func writeTaskErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, task.ErrInvalid):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, task.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, task.ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
