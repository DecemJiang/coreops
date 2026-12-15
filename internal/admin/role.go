// 文件名: role.go
// 描述: 角色管理模型、动作规范化校验与服务方法（创建、更新、列表、删除及引用检查）
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/rbac"
)

// Role 管理接口返回的角色信息
type Role struct {
	ID          uuid.UUID     `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Actions     []rbac.Action `json:"actions"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// NormalizeActions 校验动作列表非空、全部可分配并去重，保留原有顺序
func NormalizeActions(actions []rbac.Action) ([]rbac.Action, error) {
	if len(actions) == 0 {
		return nil, fmt.Errorf("%w: 至少需要一个动作", ErrInvalid)
	}
	seen := make(map[rbac.Action]struct{}, len(actions))
	out := make([]rbac.Action, 0, len(actions))
	for _, action := range actions {
		if !rbac.IsAssignableAction(action) {
			return nil, fmt.Errorf("%w: 非法动作 %s", ErrInvalid, action)
		}
		if _, ok := seen[action]; ok {
			continue
		}
		seen[action] = struct{}{}
		out = append(out, action)
	}
	return out, nil
}

// validateRoleInput 校验角色名称、描述与动作列表
func validateRoleInput(name, description string, actions []rbac.Action) (string, string, []rbac.Action, error) {
	name, description, err := validateNameAndDescription(name, description)
	if err != nil {
		return "", "", nil, err
	}
	normalized, err := NormalizeActions(actions)
	if err != nil {
		return "", "", nil, err
	}
	return name, description, normalized, nil
}

// ListRoles 列出全部角色，按名称排序
func (s *Service) ListRoles(ctx context.Context) ([]Role, error) {
	return s.store.listRoles(ctx)
}

// CheckCreateRole 在写审计前预检入参合法且角色名称未被占用
func (s *Service) CheckCreateRole(ctx context.Context, name, description string, actions []rbac.Action) error {
	name, _, _, err := validateRoleInput(name, description, actions)
	if err != nil {
		return err
	}
	exists, err := s.store.roleNameExists(ctx, name, uuid.Nil)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: 角色名称已存在", ErrConflict)
	}
	return nil
}

// CheckUpdateRole 在写审计前预检角色存在、入参合法且名称不冲突
func (s *Service) CheckUpdateRole(ctx context.Context, id uuid.UUID, name, description string, actions []rbac.Action) error {
	name, _, _, err := validateRoleInput(name, description, actions)
	if err != nil {
		return err
	}
	exists, err := s.store.roleExists(ctx, id)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	conflict, err := s.store.roleNameExists(ctx, name, id)
	if err != nil {
		return err
	}
	if conflict {
		return fmt.Errorf("%w: 角色名称已存在", ErrConflict)
	}
	return nil
}

// CheckDeleteRole 在写审计前预检角色存在且未被授权引用
func (s *Service) CheckDeleteRole(ctx context.Context, id uuid.UUID) error {
	exists, err := s.store.roleExists(ctx, id)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	referenced, err := s.store.roleReferenced(ctx, id)
	if err != nil {
		return err
	}
	if referenced {
		return fmt.Errorf("%w: 角色仍被授权引用", ErrConflict)
	}
	return nil
}

// CreateRole 校验入参后创建角色
func (s *Service) CreateRole(ctx context.Context, name, description string, actions []rbac.Action) (Role, error) {
	name, description, normalized, err := validateRoleInput(name, description, actions)
	if err != nil {
		return Role{}, err
	}
	return s.store.createRole(ctx, name, description, normalized)
}

// UpdateRole 校验入参后更新角色并刷新 updated_at
func (s *Service) UpdateRole(ctx context.Context, id uuid.UUID, name, description string, actions []rbac.Action) (Role, error) {
	name, description, normalized, err := validateRoleInput(name, description, actions)
	if err != nil {
		return Role{}, err
	}
	return s.store.updateRole(ctx, id, name, description, normalized)
}

// DeleteRole 删除未被授权引用的角色
func (s *Service) DeleteRole(ctx context.Context, id uuid.UUID) error {
	return s.store.deleteRole(ctx, id)
}

// scanRole 按固定列序扫描角色并把 text[] 转为动作类型
func scanRole(row rowScanner) (Role, error) {
	var (
		r       Role
		actions []string
	)
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &actions, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return Role{}, err
	}
	r.Actions = make([]rbac.Action, 0, len(actions))
	for _, action := range actions {
		r.Actions = append(r.Actions, rbac.Action(action))
	}
	return r, nil
}

// actionsToStrings 把动作列表转为数据库 text[] 参数
func actionsToStrings(actions []rbac.Action) []string {
	out := make([]string, 0, len(actions))
	for _, action := range actions {
		out = append(out, string(action))
	}
	return out
}

// listRoles 查询全部角色
func (s *PGStore) listRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.pool.Query(ctx,
		`select id, name, description, actions, created_at, updated_at from roles order by name`)
	if err != nil {
		return nil, fmt.Errorf("查询角色: %w", err)
	}
	defer rows.Close()

	roles := make([]Role, 0)
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描角色: %w", err)
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取角色: %w", err)
	}
	return roles, nil
}

// roleExists 判断角色是否存在
func (s *PGStore) roleExists(ctx context.Context, id uuid.UUID) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`select exists(select 1 from roles where id = $1)`, id,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询角色: %w", err)
	}
	return exists, nil
}

// roleNameExists 判断名称是否被占用，excludeID 非空时忽略该角色自身
func (s *PGStore) roleNameExists(ctx context.Context, name string, excludeID uuid.UUID) (bool, error) {
	var exists bool
	var err error
	if excludeID == uuid.Nil {
		err = s.pool.QueryRow(ctx,
			`select exists(select 1 from roles where name = $1)`, name,
		).Scan(&exists)
	} else {
		err = s.pool.QueryRow(ctx,
			`select exists(select 1 from roles where name = $1 and id <> $2)`, name, excludeID,
		).Scan(&exists)
	}
	if err != nil {
		return false, fmt.Errorf("查询角色名称: %w", err)
	}
	return exists, nil
}

// roleReferenced 判断角色是否仍被授权记录引用
func (s *PGStore) roleReferenced(ctx context.Context, id uuid.UUID) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`select exists(select 1 from grants where role_id = $1)`, id,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询角色引用: %w", err)
	}
	return exists, nil
}

// createRole 写入角色并返回管理视图
func (s *PGStore) createRole(ctx context.Context, name, description string, actions []rbac.Action) (Role, error) {
	role, err := scanRole(s.pool.QueryRow(ctx,
		`insert into roles (name, description, actions) values ($1, $2, $3)
		 returning id, name, description, actions, created_at, updated_at`,
		name, description, actionsToStrings(actions)))
	if err != nil {
		return Role{}, mapErr("创建角色", err)
	}
	return role, nil
}

// updateRole 更新角色并刷新 updated_at，不存在返回 ErrNotFound
func (s *PGStore) updateRole(ctx context.Context, id uuid.UUID, name, description string, actions []rbac.Action) (Role, error) {
	role, err := scanRole(s.pool.QueryRow(ctx,
		`update roles set name = $2, description = $3, actions = $4, updated_at = now()
		 where id = $1
		 returning id, name, description, actions, created_at, updated_at`,
		id, name, description, actionsToStrings(actions)))
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, ErrNotFound
	}
	if err != nil {
		return Role{}, mapErr("更新角色", err)
	}
	return role, nil
}

// deleteRole 事务内检查角色引用后删除角色，被引用返回 ErrConflict
func (s *PGStore) deleteRole(ctx context.Context, id uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启角色删除事务: %w", err)
	}
	defer tx.Rollback(ctx)

	var lockedID uuid.UUID
	err = tx.QueryRow(ctx,
		`select id from roles where id = $1 for update`, id,
	).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("查询角色: %w", err)
	}

	var count int
	if err := tx.QueryRow(ctx,
		`select count(*) from grants where role_id = $1`, id,
	).Scan(&count); err != nil {
		return fmt.Errorf("查询角色引用: %w", err)
	}
	if count > 0 {
		return fmt.Errorf("%w: 角色仍被授权引用", ErrConflict)
	}
	if _, err := tx.Exec(ctx, `delete from roles where id = $1`, id); err != nil {
		return mapErr("删除角色", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交角色删除: %w", err)
	}
	return nil
}
