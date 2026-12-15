// 文件名: grant.go
// 描述: 授权管理模型、查询与撤销服务（关联主体名与角色名，供平台管理员审计与查看）
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/rbac"
)

// AdminGrant 管理接口返回的原始授权记录，包含主体名称与引用角色名称
type AdminGrant struct {
	ID           uuid.UUID         `json:"id"`
	SubjectType  string            `json:"subject_type"`
	SubjectID    uuid.UUID         `json:"subject_id"`
	SubjectName  string            `json:"subject_name"`
	Actions      []rbac.Action     `json:"actions"`
	RoleID       *uuid.UUID        `json:"role_id"`
	RoleName     string            `json:"role_name"`
	ScopeType    string            `json:"scope_type"`
	ScopeIDs     []uuid.UUID       `json:"scope_ids"`
	ScopeTags    map[string]string `json:"scope_tags"`
	AccountAlias string            `json:"account_alias"`
	Effect       string            `json:"effect"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ListGrants 按可选主体类型与主体 ID 列出原始授权记录，按创建时间排序
func (s *Service) ListGrants(ctx context.Context, subjectType string, subjectID *uuid.UUID) ([]AdminGrant, error) {
	grants, err := s.store.listGrants(ctx, subjectType, subjectID)
	if err != nil {
		return nil, fmt.Errorf("查询授权: %w", err)
	}
	return grants, nil
}

// GetGrant 按主键查询单条原始授权记录，不存在返回 ErrNotFound
func (s *Service) GetGrant(ctx context.Context, id uuid.UUID) (AdminGrant, error) {
	grant, err := s.store.getGrant(ctx, id)
	if err != nil {
		return AdminGrant{}, fmt.Errorf("查询授权: %w", err)
	}
	return grant, nil
}

// DeleteGrant 删除授权记录，不存在返回 ErrNotFound
func (s *Service) DeleteGrant(ctx context.Context, id uuid.UUID) error {
	if err := s.store.deleteGrant(ctx, id); err != nil {
		return fmt.Errorf("删除授权: %w", err)
	}
	return nil
}

// adminGrantSelect 原始授权联查主体名称与角色名称的基础语句
const adminGrantSelect = `select g.id, g.subject_type, g.subject_id,
	coalesce(u.username, ug.name, '') as subject_name,
	g.actions, g.role_id, coalesce(r.name, '') as role_name,
	g.scope_type, g.scope_ids, g.scope_tags, g.account_alias, g.effect, g.created_at
	from grants g
	left join users u on g.subject_type = 'user' and u.id = g.subject_id
	left join user_groups ug on g.subject_type = 'group' and ug.id = g.subject_id
	left join roles r on r.id = g.role_id`

// scanAdminGrant 按固定列序扫描授权记录并转换动作与范围标签
func scanAdminGrant(row rowScanner) (AdminGrant, error) {
	var (
		g         AdminGrant
		actions   []string
		scopeTags []byte
	)
	if err := row.Scan(&g.ID, &g.SubjectType, &g.SubjectID, &g.SubjectName,
		&actions, &g.RoleID, &g.RoleName, &g.ScopeType, &g.ScopeIDs,
		&scopeTags, &g.AccountAlias, &g.Effect, &g.CreatedAt); err != nil {
		return AdminGrant{}, err
	}
	g.Actions = make([]rbac.Action, 0, len(actions))
	for _, a := range actions {
		g.Actions = append(g.Actions, rbac.Action(a))
	}
	if g.ScopeIDs == nil {
		g.ScopeIDs = []uuid.UUID{}
	}
	g.ScopeTags = map[string]string{}
	if len(scopeTags) > 0 {
		if err := json.Unmarshal(scopeTags, &g.ScopeTags); err != nil {
			return AdminGrant{}, fmt.Errorf("解析授权范围标签: %w", err)
		}
	}
	return g, nil
}

// listGrants 查询原始授权记录，支持按主体类型与主体 ID 过滤
func (s *PGStore) listGrants(ctx context.Context, subjectType string, subjectID *uuid.UUID) ([]AdminGrant, error) {
	where := make([]string, 0, 2)
	args := make([]any, 0, 2)
	if subjectType != "" {
		args = append(args, subjectType)
		where = append(where, fmt.Sprintf("g.subject_type = $%d", len(args)))
	}
	if subjectID != nil {
		args = append(args, *subjectID)
		where = append(where, fmt.Sprintf("g.subject_id = $%d", len(args)))
	}
	query := adminGrantSelect
	if len(where) > 0 {
		query += " where " + strings.Join(where, " and ")
	}
	query += " order by g.created_at, g.id"

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	grants := make([]AdminGrant, 0)
	for rows.Next() {
		grant, err := scanAdminGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描授权: %w", err)
		}
		grants = append(grants, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return grants, nil
}

// getGrant 按主键查询授权记录，不存在返回 ErrNotFound
func (s *PGStore) getGrant(ctx context.Context, id uuid.UUID) (AdminGrant, error) {
	grant, err := scanAdminGrant(s.pool.QueryRow(ctx, adminGrantSelect+` where g.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return AdminGrant{}, ErrNotFound
	}
	if err != nil {
		return AdminGrant{}, fmt.Errorf("扫描授权: %w", err)
	}
	return grant, nil
}

// deleteGrant 删除授权记录，不存在返回 ErrNotFound
func (s *PGStore) deleteGrant(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `delete from grants where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
