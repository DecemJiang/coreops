// 文件名: recordings.go
// 描述: 会话与录像回放 HTTP 接口：列表按属主过滤，录像仅属主或 audit:view 可见
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/recording"
)

// recordGrants 录像接口需要的授权查询，inventory.Store 直接满足
type recordGrants interface {
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
}

// Recordings 会话列表与录像回放接口
type Recordings struct {
	pool    *pgxpool.Pool
	grants  recordGrants
	storage recording.Storage
}

// NewRecordings 构造录像接口；storage 提供 asciicast 对象读取
func NewRecordings(pool *pgxpool.Pool, grants recordGrants, storage recording.Storage) *Recordings {
	return &Recordings{pool: pool, grants: grants, storage: storage}
}

// Register 注册会话路由，全部要求登录
func (h *Recordings) Register(mux *http.ServeMux, sessions *auth.Sessions) {
	require := func(fn http.HandlerFunc) http.Handler {
		return RequireUser(sessions)(fn)
	}
	mux.Handle("GET /api/sessions", require(h.list))
	mux.Handle("GET /api/sessions/{id}/recording", require(h.getRecording))
}

// sessionView 会话列表项；录像字段在无录像时为空
type sessionView struct {
	ID           uuid.UUID  `json:"id"`
	UserID       uuid.UUID  `json:"user_id"`
	HostID       uuid.UUID  `json:"host_id"`
	NodeID       uuid.UUID  `json:"node_id"`
	AccountAlias string     `json:"account_alias"`
	Cols         int        `json:"cols"`
	Rows         int        `json:"rows"`
	StartedAt    time.Time  `json:"started_at"`
	EndedAt      *time.Time `json:"ended_at"`
	Status       string     `json:"status"`
	ObjectKey    *string    `json:"object_key"`
	SizeBytes    *int64     `json:"size_bytes"`
	DurationMS   *int64     `json:"duration_ms"`
}

// list 处理 GET /api/sessions；有 audit:view 的用户看全部，其余只看自己的会话
func (h *Recordings) list(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	all, err := h.canViewAll(r.Context(), user)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	// shortcut: 列表固定上限 200 条，前端分页时再加 offset 参数
	rows, err := h.pool.Query(r.Context(),
		`select ts.id, ts.user_id, ts.host_id, ts.node_id, ts.account_alias, ts.cols, ts.rows,
		        ts.started_at, ts.ended_at, ts.status,
		        r.object_key, r.size_bytes, r.duration_ms
		 from terminal_sessions ts
		 left join recordings r on r.terminal_session_id = ts.id
		 where $1 or ts.user_id = $2
		 order by ts.started_at desc
		 limit 200`,
		all, user.ID,
	)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	views := make([]sessionView, 0)
	for rows.Next() {
		var v sessionView
		if err := rows.Scan(&v.ID, &v.UserID, &v.HostID, &v.NodeID, &v.AccountAlias, &v.Cols, &v.Rows,
			&v.StartedAt, &v.EndedAt, &v.Status, &v.ObjectKey, &v.SizeBytes, &v.DurationMS); err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		views = append(views, v)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, views)
}

// getRecording 处理 GET /api/sessions/{id}/recording，返回 asciicast 文本
func (h *Recordings) getRecording(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}

	var (
		ownerID   uuid.UUID
		objectKey *string
	)
	err = h.pool.QueryRow(r.Context(),
		`select ts.user_id, r.object_key
		 from terminal_sessions ts
		 left join recordings r on r.terminal_session_id = ts.id
		 where ts.id = $1`, id,
	).Scan(&ownerID, &objectKey)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	allowed := user.ID == ownerID
	if !allowed {
		allowed, err = h.canViewAll(r.Context(), user)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if objectKey == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	f, err := h.storage.Get(r.Context(), *objectKey)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-asciicast")
	if _, err := io.Copy(w, f); err != nil {
		// 响应已开始写出，无法再改状态码，只能记录
		return
	}
}

// canViewAll 判断用户是否有全局 audit:view；平台管理员短路放行
func (h *Recordings) canViewAll(ctx context.Context, user auth.User) (bool, error) {
	if user.IsPlatformAdmin {
		return true, nil
	}
	grants, err := h.grants.ListGrantsForUser(ctx, user.ID)
	if err != nil {
		return false, err
	}
	return rbac.Decide(grants, rbac.Request{UserID: user.ID, Action: rbac.ActionAuditView}).Allowed, nil
}
