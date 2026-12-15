// 文件名: group.go
// 描述: 用户组管理模型、入参校验与服务方法（创建、更新、删除、成员替换与组授权清理）
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Group 管理接口返回的用户组信息，含成员列表
type Group struct {
	ID          uuid.UUID     `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Members     []GroupMember `json:"members"`
}

// GroupMember 用户组成员摘要信息
type GroupMember struct {
	ID          uuid.UUID `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
}

// validateNameAndDescription 去除首尾空白并校验名称非空不超过 100 字符、描述不超过 500 字符
func validateNameAndDescription(name, description string) (string, string, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if name == "" {
		return "", "", fmt.Errorf("%w: 名称不能为空", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > 100 {
		return "", "", fmt.Errorf("%w: 名称不能超过 100 个字符", ErrInvalid)
	}
	if utf8.RuneCountInString(description) > 500 {
		return "", "", fmt.Errorf("%w: 描述不能超过 500 个字符", ErrInvalid)
	}
	return name, description, nil
}

// normalizeMemberIDs 去重成员 ID 并保持原有顺序
func normalizeMemberIDs(ids []uuid.UUID) []uuid.UUID {
	seen := make(map[uuid.UUID]struct{}, len(ids))
	out := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// validateGroupInput 校验组名称、描述并规范化成员 ID 列表
func validateGroupInput(name, description string, memberIDs []uuid.UUID) (string, string, []uuid.UUID, error) {
	name, description, err := validateNameAndDescription(name, description)
	if err != nil {
		return "", "", nil, err
	}
	return name, description, normalizeMemberIDs(memberIDs), nil
}

// ListGroups 列出全部用户组及其成员，按组名与用户名排序
func (s *Service) ListGroups(ctx context.Context) ([]Group, error) {
	return s.store.listGroups(ctx)
}

// CheckCreateGroup 在写审计前预检组名称未被占用且成员用户全部存在
func (s *Service) CheckCreateGroup(ctx context.Context, name, description string, memberIDs []uuid.UUID) error {
	name, _, ids, err := validateGroupInput(name, description, memberIDs)
	if err != nil {
		return err
	}
	exists, err := s.store.groupNameExists(ctx, name, uuid.Nil)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("%w: 用户组名称已存在", ErrConflict)
	}
	return s.store.checkMembersExist(ctx, ids)
}

// CheckUpdateGroup 在写审计前预检组存在、名称不冲突且成员用户全部存在
func (s *Service) CheckUpdateGroup(ctx context.Context, id uuid.UUID, name, description string, memberIDs []uuid.UUID) error {
	name, _, ids, err := validateGroupInput(name, description, memberIDs)
	if err != nil {
		return err
	}
	exists, err := s.store.groupExists(ctx, id)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	conflict, err := s.store.groupNameExists(ctx, name, id)
	if err != nil {
		return err
	}
	if conflict {
		return fmt.Errorf("%w: 用户组名称已存在", ErrConflict)
	}
	return s.store.checkMembersExist(ctx, ids)
}

// CheckDeleteGroup 在写审计前预检用户组存在
func (s *Service) CheckDeleteGroup(ctx context.Context, id uuid.UUID) error {
	exists, err := s.store.groupExists(ctx, id)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

// CreateGroup 校验入参后创建用户组并写入成员
func (s *Service) CreateGroup(ctx context.Context, name, description string, memberIDs []uuid.UUID) (Group, error) {
	name, description, ids, err := validateGroupInput(name, description, memberIDs)
	if err != nil {
		return Group{}, err
	}
	return s.store.createGroup(ctx, name, description, ids)
}

// UpdateGroup 校验入参后更新用户组并整体替换成员
func (s *Service) UpdateGroup(ctx context.Context, id uuid.UUID, name, description string, memberIDs []uuid.UUID) (Group, error) {
	name, description, ids, err := validateGroupInput(name, description, memberIDs)
	if err != nil {
		return Group{}, err
	}
	return s.store.updateGroup(ctx, id, name, description, ids)
}

// DeleteGroup 删除用户组及其组授权，成员关系随外键级联清理
func (s *Service) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	return s.store.deleteGroup(ctx, id)
}

// groupSelect 用户组与成员联查基础语句
const groupSelect = `select g.id, g.name, g.description, u.id, u.username, u.display_name
	from user_groups g
	left join user_group_members m on m.group_id = g.id
	left join users u on u.id = m.user_id`

// rowsQuerier pgxpool.Pool 与 pgx.Tx 共用的查询接口
type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// scanGroups 按联查结果聚合用户组与成员
func scanGroups(rows pgx.Rows) ([]Group, error) {
	groups := make([]Group, 0)
	index := make(map[uuid.UUID]int)
	for rows.Next() {
		var (
			g                     Group
			memberID              *uuid.UUID
			username, displayName *string
		)
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &memberID, &username, &displayName); err != nil {
			return nil, fmt.Errorf("扫描用户组: %w", err)
		}
		idx, ok := index[g.ID]
		if !ok {
			g.Members = make([]GroupMember, 0)
			groups = append(groups, g)
			idx = len(groups) - 1
			index[g.ID] = idx
		}
		if memberID != nil && username != nil && displayName != nil {
			groups[idx].Members = append(groups[idx].Members, GroupMember{
				ID:          *memberID,
				Username:    *username,
				DisplayName: *displayName,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取用户组: %w", err)
	}
	return groups, nil
}

// listGroups 查询全部用户组及其成员
func (s *PGStore) listGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.pool.Query(ctx, groupSelect+` order by g.name, u.username`)
	if err != nil {
		return nil, fmt.Errorf("查询用户组: %w", err)
	}
	defer rows.Close()
	return scanGroups(rows)
}

// loadGroup 按主键加载用户组及成员，不存在返回 ErrNotFound
func loadGroup(ctx context.Context, q rowsQuerier, id uuid.UUID) (Group, error) {
	rows, err := q.Query(ctx, groupSelect+` where g.id = $1 order by u.username`, id)
	if err != nil {
		return Group{}, fmt.Errorf("查询用户组: %w", err)
	}
	defer rows.Close()
	groups, err := scanGroups(rows)
	if err != nil {
		return Group{}, err
	}
	if len(groups) == 0 {
		return Group{}, ErrNotFound
	}
	return groups[0], nil
}

// groupExists 判断用户组是否存在
func (s *PGStore) groupExists(ctx context.Context, id uuid.UUID) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`select exists(select 1 from user_groups where id = $1)`, id,
	).Scan(&exists); err != nil {
		return false, fmt.Errorf("查询用户组: %w", err)
	}
	return exists, nil
}

// groupNameExists 判断名称是否被占用，excludeID 非空时忽略该组自身
func (s *PGStore) groupNameExists(ctx context.Context, name string, excludeID uuid.UUID) (bool, error) {
	var exists bool
	var err error
	if excludeID == uuid.Nil {
		err = s.pool.QueryRow(ctx,
			`select exists(select 1 from user_groups where name = $1)`, name,
		).Scan(&exists)
	} else {
		err = s.pool.QueryRow(ctx,
			`select exists(select 1 from user_groups where name = $1 and id <> $2)`, name, excludeID,
		).Scan(&exists)
	}
	if err != nil {
		return false, fmt.Errorf("查询用户组名称: %w", err)
	}
	return exists, nil
}

// checkMembersExist 校验成员用户全部存在，缺失返回 ErrInvalid
func (s *PGStore) checkMembersExist(ctx context.Context, memberIDs []uuid.UUID) error {
	if len(memberIDs) == 0 {
		return nil
	}
	var count int
	if err := s.pool.QueryRow(ctx,
		`select count(*) from users where id = any($1)`, memberIDs,
	).Scan(&count); err != nil {
		return fmt.Errorf("查询组成员: %w", err)
	}
	if count != len(memberIDs) {
		return fmt.Errorf("%w: 成员用户不存在", ErrInvalid)
	}
	return nil
}

// replaceGroupMembers 在事务内清空并批量写入组成员
func replaceGroupMembers(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, memberIDs []uuid.UUID) error {
	if _, err := tx.Exec(ctx,
		`delete from user_group_members where group_id = $1`, groupID,
	); err != nil {
		return fmt.Errorf("清空组成员: %w", err)
	}
	if len(memberIDs) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx,
		`insert into user_group_members (group_id, user_id)
		 select $1::uuid, unnest($2::uuid[])`, groupID, memberIDs,
	); err != nil {
		return mapErr("写入组成员", err)
	}
	return nil
}

// createGroup 事务内创建用户组并写入成员
func (s *PGStore) createGroup(ctx context.Context, name, description string, memberIDs []uuid.UUID) (Group, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Group{}, fmt.Errorf("开启用户组创建事务: %w", err)
	}
	defer tx.Rollback(ctx)

	var id uuid.UUID
	if err := tx.QueryRow(ctx,
		`insert into user_groups (name, description) values ($1, $2) returning id`,
		name, description,
	).Scan(&id); err != nil {
		return Group{}, mapErr("创建用户组", err)
	}
	if err := replaceGroupMembers(ctx, tx, id, memberIDs); err != nil {
		return Group{}, err
	}
	group, err := loadGroup(ctx, tx, id)
	if err != nil {
		return Group{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Group{}, fmt.Errorf("提交用户组创建: %w", err)
	}
	return group, nil
}

// updateGroup 事务内更新用户组并整体替换成员，不存在返回 ErrNotFound
func (s *PGStore) updateGroup(ctx context.Context, id uuid.UUID, name, description string, memberIDs []uuid.UUID) (Group, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Group{}, fmt.Errorf("开启用户组更新事务: %w", err)
	}
	defer tx.Rollback(ctx)

	var updatedID uuid.UUID
	err = tx.QueryRow(ctx,
		`update user_groups set name = $2, description = $3 where id = $1 returning id`,
		id, name, description,
	).Scan(&updatedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, mapErr("更新用户组", err)
	}
	if err := replaceGroupMembers(ctx, tx, id, memberIDs); err != nil {
		return Group{}, err
	}
	group, err := loadGroup(ctx, tx, id)
	if err != nil {
		return Group{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Group{}, fmt.Errorf("提交用户组更新: %w", err)
	}
	return group, nil
}

// deleteGroup 事务内先删除组授权再删除用户组，不存在返回 ErrNotFound
func (s *PGStore) deleteGroup(ctx context.Context, id uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启用户组删除事务: %w", err)
	}
	defer tx.Rollback(ctx)

	var lockedID uuid.UUID
	err = tx.QueryRow(ctx,
		`select id from user_groups where id = $1 for update`, id,
	).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("查询用户组: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`delete from grants where subject_type = 'group' and subject_id = $1`, id,
	); err != nil {
		return fmt.Errorf("删除组授权: %w", err)
	}
	if _, err := tx.Exec(ctx, `delete from user_groups where id = $1`, id); err != nil {
		return mapErr("删除用户组", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交用户组删除: %w", err)
	}
	return nil
}
