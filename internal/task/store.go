// 文件名: store.go
// 描述: 批量任务与逐台目标的领域模型及 PostgreSQL 存储实现
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 任务存储相关错误
var (
	// ErrNotFound 任务不存在
	ErrNotFound = errors.New("任务不存在")
	// ErrStatusConflict 乐观更新时状态不匹配或目标不处于可流转状态
	ErrStatusConflict = errors.New("任务状态冲突")
)

// Strategy 任务执行策略
type Strategy struct {
	BatchSize      int    `json:"batch_size"`
	Concurrency    int    `json:"concurrency"`
	OnFailure      string `json:"on_failure"` // continue | stop
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// Task 批量任务
type Task struct {
	ID         uuid.UUID
	Kind       string
	CreatedBy  uuid.UUID
	ParentID   *uuid.UUID
	Status     string
	Content    []byte
	Strategy   Strategy
	CreatedAt  time.Time
	StartedAt  *time.Time
	FinishedAt *time.Time
}

// Target 任务的单台目标执行记录
type Target struct {
	TaskID          uuid.UUID
	TargetID        uuid.UUID
	NodeID          uuid.UUID
	TargetType      string
	AccountAlias    string
	Status          string
	ExitCode        *int
	Stdout          string
	Stderr          string
	OutputTruncated bool
	DurationMS      int64
	ErrorMessage    string
	Backup          []byte
	StartedAt       *time.Time
	FinishedAt      *time.Time
}

// Store 任务存储
type Store struct {
	pool *pgxpool.Pool
}

// NewStore 构造任务存储
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// taskColumns 任务查询列，顺序与 scanTask 一致
const taskColumns = `id, kind, created_by, parent_task_id, status, content, strategy, created_at, started_at, finished_at`

// targetColumns 目标查询列，顺序与 scanTarget 一致
const targetColumns = `task_id, target_type, target_id, node_id, account_alias, status, exit_code,
	stdout, stderr, output_truncated, duration_ms, error_message, backup, started_at, finished_at`

// rowScanner pgx.Row 与 pgx.Rows 共用的扫描接口
type rowScanner interface {
	Scan(dest ...any) error
}

// jsonbValue 把 JSON 字节转为 jsonb 参数，空切片存 NULL
func jsonbValue(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

// scanTask 扫描任务列并解码策略 JSON
func scanTask(row rowScanner) (Task, error) {
	var (
		t        Task
		strategy []byte
	)
	if err := row.Scan(&t.ID, &t.Kind, &t.CreatedBy, &t.ParentID, &t.Status,
		&t.Content, &strategy, &t.CreatedAt, &t.StartedAt, &t.FinishedAt); err != nil {
		return Task{}, err
	}
	if err := json.Unmarshal(strategy, &t.Strategy); err != nil {
		return Task{}, fmt.Errorf("解码任务策略: %w", err)
	}
	return t, nil
}

// scanTarget 扫描目标列
func scanTarget(row rowScanner) (Target, error) {
	var t Target
	if err := row.Scan(&t.TaskID, &t.TargetType, &t.TargetID, &t.NodeID, &t.AccountAlias,
		&t.Status, &t.ExitCode, &t.Stdout, &t.Stderr, &t.OutputTruncated,
		&t.DurationMS, &t.ErrorMessage, &t.Backup, &t.StartedAt, &t.FinishedAt); err != nil {
		return Target{}, err
	}
	return t, nil
}

// Create 在单事务中写入任务及其全部目标；t.ID 为空时自动生成
func (s *Store) Create(ctx context.Context, t Task, targets []Target) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	strategy, err := json.Marshal(t.Strategy)
	if err != nil {
		return fmt.Errorf("编码任务策略: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启创建任务事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	if _, err := tx.Exec(ctx,
		`insert into tasks (id, kind, created_by, parent_task_id, status, content, strategy, created_at)
		 values ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8)`,
		t.ID, t.Kind, t.CreatedBy, t.ParentID, t.Status, string(t.Content), string(strategy), t.CreatedAt,
	); err != nil {
		return fmt.Errorf("写入任务: %w", err)
	}
	for _, target := range targets {
		if _, err := tx.Exec(ctx,
			`insert into task_targets (task_id, target_type, target_id, node_id, account_alias, status,
			  exit_code, stdout, stderr, output_truncated, duration_ms, error_message, backup, started_at, finished_at)
			 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15)`,
			t.ID, target.TargetType, target.TargetID, target.NodeID, target.AccountAlias, target.Status,
			target.ExitCode, target.Stdout, target.Stderr, target.OutputTruncated, target.DurationMS,
			target.ErrorMessage, jsonbValue(target.Backup), target.StartedAt, target.FinishedAt,
		); err != nil {
			return fmt.Errorf("写入任务目标: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交创建任务事务: %w", err)
	}
	return nil
}

// Get 按 ID 查询任务，不存在返回 ErrNotFound
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Task, error) {
	t, err := scanTask(s.pool.QueryRow(ctx, `select `+taskColumns+` from tasks where id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	if err != nil {
		return Task{}, fmt.Errorf("查询任务: %w", err)
	}
	return t, nil
}

// List 按创建时间倒序列出任务，支持 limit/offset 分页
func (s *Store) List(ctx context.Context, limit, offset int) ([]Task, error) {
	rows, err := s.pool.Query(ctx,
		`select `+taskColumns+` from tasks order by created_at desc, id desc limit $1 offset $2`,
		limit, offset,
	)
	if err != nil {
		return nil, fmt.Errorf("查询任务列表: %w", err)
	}
	defer rows.Close()

	tasks := make([]Task, 0)
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描任务: %w", err)
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

// VisibleTaskFilter 可见任务查询条件；Global 为 true 时返回全部，否则匹配创建者或主机目标可见集合
type VisibleTaskFilter struct {
	UserID uuid.UUID
	Global bool
	// HostIDs 用户有权 audit:view 的主机集合（已按 deny 优先判定）
	HostIDs []uuid.UUID
	Limit   int
	Offset  int
}

// ListVisible 在 SQL 中先按可见性过滤再分页，避免先全局分页再内存过滤导致漏项与偏移错位
func (s *Store) ListVisible(ctx context.Context, f VisibleTaskFilter) ([]Task, error) {
	hostIDs := f.HostIDs
	if hostIDs == nil {
		hostIDs = []uuid.UUID{}
	}
	rows, err := s.pool.Query(ctx,
		`select `+taskColumns+` from tasks t
		 where t.created_by = $1
		    or $2::bool
		    or exists (
		        select 1 from task_targets tt
		        where tt.task_id = t.id and tt.target_type = 'host' and tt.target_id = any($3::uuid[])
		    )
		 order by t.created_at desc, t.id desc limit $4 offset $5`,
		f.UserID, f.Global, hostIDs, f.Limit, f.Offset,
	)
	if err != nil {
		return nil, fmt.Errorf("查询可见任务列表: %w", err)
	}
	defer rows.Close()

	tasks := make([]Task, 0)
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描任务: %w", err)
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

// Targets 列出任务的逐台目标
func (s *Store) Targets(ctx context.Context, taskID uuid.UUID) ([]Target, error) {
	rows, err := s.pool.Query(ctx,
		`select `+targetColumns+` from task_targets where task_id = $1 order by target_id`,
		taskID,
	)
	if err != nil {
		return nil, fmt.Errorf("查询任务目标: %w", err)
	}
	defer rows.Close()

	targets := make([]Target, 0)
	for rows.Next() {
		target, err := scanTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描任务目标: %w", err)
		}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}

// SetStatus 乐观更新任务状态：仅当当前状态为 from 时改为 to，不匹配返回 ErrStatusConflict
func (s *Store) SetStatus(ctx context.Context, id uuid.UUID, from, to string) error {
	tag, err := s.pool.Exec(ctx,
		`update tasks set status = $3,
		        started_at = case when $3 = 'running' and started_at is null then now() else started_at end,
		        finished_at = case when $3 in ('succeeded','failed','partial','interrupted','canceled') then now() else finished_at end
		 where id = $1 and status = $2`,
		id, from, to,
	)
	if err != nil {
		return fmt.Errorf("更新任务状态: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("更新任务状态 %s->%s: %w", from, to, ErrStatusConflict)
	}
	return nil
}

// SetTargetRunning 将 pending 目标置为 running 并记录开始时间，非 pending 返回 ErrStatusConflict
func (s *Store) SetTargetRunning(ctx context.Context, taskID, targetID uuid.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`update task_targets set status = 'running', started_at = now()
		 where task_id = $1 and target_id = $2 and status = 'pending'`,
		taskID, targetID,
	)
	if err != nil {
		return fmt.Errorf("更新目标为运行中: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("目标 %s 非 pending: %w", targetID, ErrStatusConflict)
	}
	return nil
}

// SetTargetResult 写入目标执行结果，仅允许 running -> succeeded|failed
func (s *Store) SetTargetResult(ctx context.Context, t Target) error {
	if t.Status != "succeeded" && t.Status != "failed" {
		return fmt.Errorf("目标结果状态 %q 不合法", t.Status)
	}
	tag, err := s.pool.Exec(ctx,
		`update task_targets set status = $3, exit_code = $4, stdout = $5, stderr = $6,
		        output_truncated = $7, duration_ms = $8, error_message = $9, backup = $10::jsonb,
		        finished_at = now()
		 where task_id = $1 and target_id = $2 and status = 'running'`,
		t.TaskID, t.TargetID, t.Status, t.ExitCode, t.Stdout, t.Stderr,
		t.OutputTruncated, t.DurationMS, t.ErrorMessage, jsonbValue(t.Backup),
	)
	if err != nil {
		return fmt.Errorf("写入目标结果: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("目标 %s 非 running: %w", t.TargetID, ErrStatusConflict)
	}
	return nil
}

// SkipPendingTargets 把任务中剩余的 pending 目标置为 skipped（失败停止或中断收尾）
func (s *Store) SkipPendingTargets(ctx context.Context, taskID uuid.UUID) error {
	if _, err := s.pool.Exec(ctx,
		`update task_targets set status = 'skipped', finished_at = now()
		 where task_id = $1 and status = 'pending'`,
		taskID,
	); err != nil {
		return fmt.Errorf("标记跳过目标: %w", err)
	}
	return nil
}

// MarkInterrupted 在同一事务中把 running 任务的 pending/running 目标与其自身置为 interrupted，
// 返回受影响的任务数；pending 目标一并置中断以便重试覆盖，不留下任务终态后仍 pending 的目标
func (s *Store) MarkInterrupted(ctx context.Context) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("开启中断恢复事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	// 先按 running 任务集合处理目标，再更新任务状态，避免更新后无法筛选
	if _, err := tx.Exec(ctx,
		`update task_targets set status = 'interrupted', finished_at = now()
		 where status in ('pending', 'running')
		   and task_id in (select id from tasks where status = 'running')`); err != nil {
		return 0, fmt.Errorf("中断运行中目标: %w", err)
	}
	taskTag, err := tx.Exec(ctx,
		`update tasks set status = 'interrupted', finished_at = now() where status = 'running'`)
	if err != nil {
		return 0, fmt.Errorf("中断运行中任务: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("提交中断恢复事务: %w", err)
	}
	return taskTag.RowsAffected(), nil
}

// DeleteExpired 删除已终态且过期的任务（task_targets 随外键级联删除），返回删除的任务数
func (s *Store) DeleteExpired(ctx context.Context, olderThan time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("开启清理过期任务事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	// 先解除新任务对过期父任务的引用，避免 parent_task_id 外键阻断删除
	const expiredFilter = `status in ('succeeded','failed','partial','interrupted','canceled')
		and coalesce(finished_at, created_at) < $1`
	if _, err := tx.Exec(ctx,
		`update tasks set parent_task_id = null
		 where parent_task_id in (select id from tasks where `+expiredFilter+`)`,
		olderThan,
	); err != nil {
		return 0, fmt.Errorf("解除过期任务父引用: %w", err)
	}
	tag, err := tx.Exec(ctx, `delete from tasks where `+expiredFilter, olderThan)
	if err != nil {
		return 0, fmt.Errorf("清理过期任务: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("提交清理过期任务事务: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PendingTasks 列出待调度的 pending 任务，按创建时间升序
func (s *Store) PendingTasks(ctx context.Context) ([]Task, error) {
	rows, err := s.pool.Query(ctx,
		`select `+taskColumns+` from tasks where status = 'pending' order by created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("查询待执行任务: %w", err)
	}
	defer rows.Close()

	tasks := make([]Task, 0)
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描待执行任务: %w", err)
		}
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

// FailedTargets 列出任务中 failed 或 interrupted 的目标，供重试使用
func (s *Store) FailedTargets(ctx context.Context, taskID uuid.UUID) ([]Target, error) {
	rows, err := s.pool.Query(ctx,
		`select `+targetColumns+` from task_targets
		 where task_id = $1 and status in ('failed','interrupted') order by target_id`,
		taskID,
	)
	if err != nil {
		return nil, fmt.Errorf("查询失败目标: %w", err)
	}
	defer rows.Close()

	targets := make([]Target, 0)
	for rows.Next() {
		target, err := scanTarget(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描失败目标: %w", err)
		}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}
