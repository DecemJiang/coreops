// 文件名: recordings.go
// 描述: 会话与录像回放 HTTP 接口：属主可见自己的会话，audit:view 按主机/域/标签范围放行
// 作者: 江超欢
// 创建日期: 2026-12-11
package httpapi

import (
	"context"
	"encoding/json"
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

// list 处理 GET /api/sessions；属主可见自己的会话，其余按覆盖该主机的 audit:view 过滤
func (h *Recordings) list(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFrom(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var grants []rbac.Grant
	if !user.IsPlatformAdmin {
		var err error
		grants, err = h.grants.ListGrantsForUser(r.Context(), user.ID)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}
	// shortcut: 逐行授权判定在内存完成后再截断 200 条，会话量变大后改为 SQL 预过滤主机集合
	rows, err := h.pool.Query(r.Context(),
		`select ts.id, ts.user_id, ts.host_id, ts.node_id, ts.account_alias, ts.cols, ts.rows,
		        ts.started_at, ts.ended_at, ts.status,
		        r.object_key, r.size_bytes, r.duration_ms,
		        h.domain_id, h.tags
		 from terminal_sessions ts
		 join hosts h on h.id = ts.host_id
		 left join recordings r on r.terminal_session_id = ts.id
		 order by ts.started_at desc`,
	)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	views := make([]sessionView, 0)
	for rows.Next() {
		var (
			v        sessionView
			domainID *uuid.UUID
			rawTags  []byte
		)
		if err := rows.Scan(&v.ID, &v.UserID, &v.HostID, &v.NodeID, &v.AccountAlias, &v.Cols, &v.Rows,
			&v.StartedAt, &v.EndedAt, &v.Status, &v.ObjectKey, &v.SizeBytes, &v.DurationMS,
			&domainID, &rawTags); err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if v.UserID != user.ID {
			var domain uuid.UUID
			if domainID != nil {
				domain = *domainID
			}
			tags := map[string]string{}
			if err := json.Unmarshal(rawTags, &tags); err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if !auditAllowed(grants, user, v.HostID, domain, tags) {
				continue
			}
		}
		views = append(views, v)
		if len(views) >= 200 {
			break
		}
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
		hostID    uuid.UUID
		objectKey *string
		domainID  *uuid.UUID
		rawTags   []byte
	)
	err = h.pool.QueryRow(r.Context(),
		`select ts.user_id, ts.host_id, r.object_key, h.domain_id, h.tags
		 from terminal_sessions ts
		 join hosts h on h.id = ts.host_id
		 left join recordings r on r.terminal_session_id = ts.id
		 where ts.id = $1`, id,
	).Scan(&ownerID, &hostID, &objectKey, &domainID, &rawTags)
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
		var domain uuid.UUID
		if domainID != nil {
			domain = *domainID
		}
		tags := map[string]string{}
		if err := json.Unmarshal(rawTags, &tags); err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		allowed, err = h.canView(r.Context(), user, hostID, domain, tags)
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

// canView 判断用户能否查看指定主机的会话；平台管理员或覆盖该主机的 audit:view 放行
func (h *Recordings) canView(ctx context.Context, user auth.User, hostID, domainID uuid.UUID, tags map[string]string) (bool, error) {
	if user.IsPlatformAdmin {
		return true, nil
	}
	grants, err := h.grants.ListGrantsForUser(ctx, user.ID)
	if err != nil {
		return false, err
	}
	return auditAllowed(grants, user, hostID, domainID, tags), nil
}

// auditAllowed 对已加载的授权集合判定 audit:view 是否覆盖目标主机
func auditAllowed(grants []rbac.Grant, user auth.User, hostID, domainID uuid.UUID, tags map[string]string) bool {
	if user.IsPlatformAdmin {
		return true
	}
	return rbac.Decide(grants, rbac.Request{
		UserID:   user.ID,
		Action:   rbac.ActionAuditView,
		HostID:   hostID,
		DomainID: domainID,
		Tags:     tags,
	}).Allowed
}
