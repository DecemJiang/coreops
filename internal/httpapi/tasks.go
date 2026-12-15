// 文件名: tasks.go
// 描述: 批量任务 HTTP 接口：POST /api/tasks 创建任务并返回任务与目标列表
// 作者: 江超欢
// 创建日期: 2026-12-15
package httpapi

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/task"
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
	mux.Handle("POST /api/tasks", RequireUser(sessions)(http.HandlerFunc(h.create)))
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
	TaskID       uuid.UUID `json:"task_id"`
	TargetID     uuid.UUID `json:"target_id"`
	NodeID       uuid.UUID `json:"node_id"`
	TargetType   string    `json:"target_type"`
	AccountAlias string    `json:"account_alias"`
	Status       string    `json:"status"`
	ErrorMessage string    `json:"error_message"`
}

// create 处理 POST /api/tasks；请求体超限返回 413，校验失败返回 400
func (h *Tasks) create(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskBodyBytes)
	var req task.CreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	created, err := h.svc.Create(r.Context(), user, req)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	targets, err := h.svc.Targets(r.Context(), created.ID)
	if err != nil {
		writeTaskErr(w, err)
		return
	}
	views := make([]targetView, 0, len(targets))
	for _, t := range targets {
		views = append(views, targetView{
			TaskID:       t.TaskID,
			TargetID:     t.TargetID,
			NodeID:       t.NodeID,
			TargetType:   t.TargetType,
			AccountAlias: t.AccountAlias,
			Status:       t.Status,
			ErrorMessage: t.ErrorMessage,
		})
	}
	writeJSON(w, http.StatusCreated, taskView{
		ID:         created.ID,
		Kind:       created.Kind,
		CreatedBy:  created.CreatedBy,
		ParentID:   created.ParentID,
		Status:     created.Status,
		Strategy:   created.Strategy,
		CreatedAt:  created.CreatedAt,
		StartedAt:  created.StartedAt,
		FinishedAt: created.FinishedAt,
		Targets:    views,
	})
}

// writeTaskErr 把任务领域错误映射为 HTTP 状态码
func writeTaskErr(w http.ResponseWriter, err error) {
	if errors.Is(err, task.ErrInvalid) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
