// 文件名: store.go
// 描述: CMDB 资产持久化：固定字段、自定义字段定义与变更历史
// 作者: 江超欢
// 创建日期: 2026-12-15
package cmdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// cmdb 相关哨兵错误，供 HTTP 层映射状态码
var (
	// ErrHostNotFound 主机不存在
	ErrHostNotFound = errors.New("主机不存在")
	// ErrFieldNotFound 自定义字段定义不存在
	ErrFieldNotFound = errors.New("自定义字段不存在")
	// ErrDuplicateField 自定义字段 key 重复
	ErrDuplicateField = errors.New("自定义字段 key 已存在")
	// ErrInvalidKey 自定义字段 key 非法
	ErrInvalidKey = errors.New("自定义字段 key 不合法")
	// ErrInvalidKind 自定义字段 kind 非法
	ErrInvalidKind = errors.New("自定义字段类型不合法")
)

// Asset 主机资产信息；数值字段为 nil 表示未设置
type Asset struct {
	HostID   uuid.UUID      `json:"host_id"`
	IDC      string         `json:"idc"`
	Rack     string         `json:"rack"`
	Purpose  string         `json:"purpose"`
	Owner    string         `json:"owner"`
	Env      string         `json:"env"`
	AssetNo  string         `json:"asset_no"`
	CPUCores *int           `json:"cpu_cores"`
	MemMB    *int           `json:"mem_mb"`
	DiskGB   *int           `json:"disk_gb"`
	Custom   map[string]any `json:"custom"`
}

// Field 自定义资产字段定义
type Field struct {
	ID    uuid.UUID `json:"id"`
	Key   string    `json:"key"`
	Label string    `json:"label"`
	Kind  string    `json:"kind"`
}

// AssetPatch 一次资产更新提交的字段补丁；仅包含请求中提交的字段，空 map 表示未提交该类字段
type AssetPatch struct {
	Text   map[string]string
	Int    map[string]*int
	Custom map[string]any
}

// AssetAuditFunc 在资产更新事务内写审计的回调；返回错误时调用方回滚整笔资产变更
type AssetAuditFunc func(ctx context.Context, tx pgx.Tx, changed []string) error

// History 一条资产变更历史；Changes 为 {field: {old, new}}
type History struct {
	ActorID   *uuid.UUID     `json:"actor_id"`
	ChangedAt time.Time      `json:"changed_at"`
	Changes   map[string]any `json:"changes"`
}

// Store CMDB 存储
type Store struct {
	pool *pgxpool.Pool
}

// NewStore 创建 CMDB 存储
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Asset 读取主机资产信息，主机不存在返回 ErrHostNotFound
func (s *Store) Asset(ctx context.Context, hostID uuid.UUID) (Asset, error) {
	a := Asset{HostID: hostID, Custom: map[string]any{}}
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT h.idc, h.rack, h.purpose, h.owner, h.env, h.asset_no,
		       h.cpu_cores, h.mem_mb, h.disk_gb, coalesce(ha.data, '{}'::jsonb)
		FROM hosts h
		LEFT JOIN host_assets ha ON ha.host_id = h.id
		WHERE h.id = $1`, hostID,
	).Scan(&a.IDC, &a.Rack, &a.Purpose, &a.Owner, &a.Env, &a.AssetNo,
		&a.CPUCores, &a.MemMB, &a.DiskGB, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Asset{}, ErrHostNotFound
	}
	if err != nil {
		return Asset{}, fmt.Errorf("读取主机资产: %w", err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a.Custom); err != nil {
			return Asset{}, fmt.Errorf("解析自定义资产: %w", err)
		}
		if a.Custom == nil {
			a.Custom = map[string]any{}
		}
	}
	return a, nil
}

// SaveAsset 在单事务中只写入差异字段并记录 asset_history；
// 自定义字段与旧值合并，未提交的键保留；无差异时不写历史。
func (s *Store) SaveAsset(ctx context.Context, hostID uuid.UUID, a Asset, actor *uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启资产事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// 锁定主机行，串行化同一主机的并发资产更新
	var old Asset
	old.HostID = hostID
	var oldRaw []byte
	err = tx.QueryRow(ctx, `
		SELECT idc, rack, purpose, owner, env, asset_no, cpu_cores, mem_mb, disk_gb
		FROM hosts WHERE id = $1 FOR UPDATE`, hostID,
	).Scan(&old.IDC, &old.Rack, &old.Purpose, &old.Owner, &old.Env, &old.AssetNo,
		&old.CPUCores, &old.MemMB, &old.DiskGB)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrHostNotFound
	}
	if err != nil {
		return fmt.Errorf("锁定主机资产: %w", err)
	}
	err = tx.QueryRow(ctx, `SELECT data FROM host_assets WHERE host_id = $1`, hostID).Scan(&oldRaw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("读取主机自定义资产: %w", err)
	}
	old.Custom = map[string]any{}
	if len(oldRaw) > 0 {
		if err := json.Unmarshal(oldRaw, &old.Custom); err != nil {
			return fmt.Errorf("解析旧自定义资产: %w", err)
		}
		if old.Custom == nil {
			old.Custom = map[string]any{}
		}
	}

	changes := map[string]any{}
	fixedUpdates := map[string]any{}
	addText := func(name string, oldV, newV string) {
		if oldV != newV {
			changes[name] = map[string]any{"old": oldV, "new": newV}
			fixedUpdates[name] = newV
		}
	}
	addInt := func(name string, oldV, newV *int) {
		if !intPtrEqual(oldV, newV) {
			changes[name] = map[string]any{"old": oldV, "new": newV}
			fixedUpdates[name] = newV
		}
	}
	addText("idc", old.IDC, a.IDC)
	addText("rack", old.Rack, a.Rack)
	addText("purpose", old.Purpose, a.Purpose)
	addText("owner", old.Owner, a.Owner)
	addText("env", old.Env, a.Env)
	addText("asset_no", old.AssetNo, a.AssetNo)
	addInt("cpu_cores", old.CPUCores, a.CPUCores)
	addInt("mem_mb", old.MemMB, a.MemMB)
	addInt("disk_gb", old.DiskGB, a.DiskGB)

	// 自定义字段：先复制旧值，再覆盖提交的键，未提交的键保留
	merged := make(map[string]any, len(old.Custom)+len(a.Custom))
	for k, v := range old.Custom {
		merged[k] = v
	}
	for k, v := range a.Custom {
		if !jsonEqual(old.Custom[k], v) {
			changes["custom."+k] = map[string]any{"old": old.Custom[k], "new": v}
		}
		merged[k] = v
	}

	if len(changes) == 0 {
		return nil
	}

	changesJSON, err := json.Marshal(changes)
	if err != nil {
		return fmt.Errorf("序列化资产变更: %w", err)
	}
	// 设计约定：先写 asset_history 再更新
	if _, err := tx.Exec(ctx,
		`INSERT INTO asset_history (host_id, actor_id, changes) VALUES ($1, $2, $3)`,
		hostID, actor, changesJSON,
	); err != nil {
		return fmt.Errorf("写入资产历史: %w", err)
	}

	if len(fixedUpdates) > 0 {
		var sets []string
		var args []any
		// 固定列名来自白名单；按固定顺序拼装以保证 SQL 稳定
		for _, col := range []string{"idc", "rack", "purpose", "owner", "env", "asset_no", "cpu_cores", "mem_mb", "disk_gb"} {
			v, ok := fixedUpdates[col]
			if !ok {
				continue
			}
			args = append(args, v)
			sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
		}
		args = append(args, hostID)
		sets = append(sets, "updated_at = now()")
		query := fmt.Sprintf("UPDATE hosts SET %s WHERE id = $%d", strings.Join(sets, ", "), len(args))
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			return fmt.Errorf("更新主机资产: %w", err)
		}
	}

	mergedJSON, err := json.Marshal(merged)
	if err != nil {
		return fmt.Errorf("序列化自定义资产: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO host_assets (host_id, data, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (host_id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
		hostID, mergedJSON,
	); err != nil {
		return fmt.Errorf("更新主机自定义资产: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交资产事务: %w", err)
	}
	return nil
}

// ApplyAssetPatch 在单事务中锁定主机行、读取最新资产后仅应用提交的补丁，
// 写入差异历史与审计回调；并发编辑不同字段不会互相覆盖，审计字段名取自最新差异
func (s *Store) ApplyAssetPatch(ctx context.Context, hostID uuid.UUID, patch AssetPatch, actor *uuid.UUID, auditFn AssetAuditFunc) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启资产事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// 锁定主机行，串行化同一主机的并发资产更新
	var old Asset
	old.HostID = hostID
	var oldRaw []byte
	err = tx.QueryRow(ctx, `
		SELECT idc, rack, purpose, owner, env, asset_no, cpu_cores, mem_mb, disk_gb
		FROM hosts WHERE id = $1 FOR UPDATE`, hostID,
	).Scan(&old.IDC, &old.Rack, &old.Purpose, &old.Owner, &old.Env, &old.AssetNo,
		&old.CPUCores, &old.MemMB, &old.DiskGB)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrHostNotFound
	}
	if err != nil {
		return fmt.Errorf("锁定主机资产: %w", err)
	}
	err = tx.QueryRow(ctx, `SELECT data FROM host_assets WHERE host_id = $1`, hostID).Scan(&oldRaw)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("读取主机自定义资产: %w", err)
	}
	old.Custom = map[string]any{}
	if len(oldRaw) > 0 {
		if err := json.Unmarshal(oldRaw, &old.Custom); err != nil {
			return fmt.Errorf("解析旧自定义资产: %w", err)
		}
		if old.Custom == nil {
			old.Custom = map[string]any{}
		}
	}

	// 在最新资产上仅覆盖补丁提交的字段，未提交字段保留
	updated := old
	if v, ok := patch.Text["idc"]; ok {
		updated.IDC = v
	}
	if v, ok := patch.Text["rack"]; ok {
		updated.Rack = v
	}
	if v, ok := patch.Text["purpose"]; ok {
		updated.Purpose = v
	}
	if v, ok := patch.Text["owner"]; ok {
		updated.Owner = v
	}
	if v, ok := patch.Text["env"]; ok {
		updated.Env = v
	}
	if v, ok := patch.Text["asset_no"]; ok {
		updated.AssetNo = v
	}
	if v, ok := patch.Int["cpu_cores"]; ok {
		updated.CPUCores = v
	}
	if v, ok := patch.Int["mem_mb"]; ok {
		updated.MemMB = v
	}
	if v, ok := patch.Int["disk_gb"]; ok {
		updated.DiskGB = v
	}
	merged := make(map[string]any, len(old.Custom)+len(patch.Custom))
	for k, v := range old.Custom {
		merged[k] = v
	}
	for k, v := range patch.Custom {
		merged[k] = v
	}
	updated.Custom = merged

	changes := map[string]any{}
	fixedUpdates := map[string]any{}
	addText := func(name string, oldV, newV string) {
		if oldV != newV {
			changes[name] = map[string]any{"old": oldV, "new": newV}
			fixedUpdates[name] = newV
		}
	}
	addInt := func(name string, oldV, newV *int) {
		if !intPtrEqual(oldV, newV) {
			changes[name] = map[string]any{"old": oldV, "new": newV}
			fixedUpdates[name] = newV
		}
	}
	addText("idc", old.IDC, updated.IDC)
	addText("rack", old.Rack, updated.Rack)
	addText("purpose", old.Purpose, updated.Purpose)
	addText("owner", old.Owner, updated.Owner)
	addText("env", old.Env, updated.Env)
	addText("asset_no", old.AssetNo, updated.AssetNo)
	addInt("cpu_cores", old.CPUCores, updated.CPUCores)
	addInt("mem_mb", old.MemMB, updated.MemMB)
	addInt("disk_gb", old.DiskGB, updated.DiskGB)
	customKeys := make([]string, 0, len(patch.Custom))
	for k := range patch.Custom {
		customKeys = append(customKeys, k)
	}
	sort.Strings(customKeys)
	for _, k := range customKeys {
		v := updated.Custom[k]
		if !jsonEqual(old.Custom[k], v) {
			changes["custom."+k] = map[string]any{"old": old.Custom[k], "new": v}
		}
	}

	changed := make([]string, 0, len(changes))
	for name := range changes {
		changed = append(changed, name)
	}
	sort.Strings(changed)

	if len(changes) > 0 {
		changesJSON, err := json.Marshal(changes)
		if err != nil {
			return fmt.Errorf("序列化资产变更: %w", err)
		}
		// 设计约定：先写 asset_history 再更新
		if _, err := tx.Exec(ctx,
			`INSERT INTO asset_history (host_id, actor_id, changes) VALUES ($1, $2, $3)`,
			hostID, actor, changesJSON,
		); err != nil {
			return fmt.Errorf("写入资产历史: %w", err)
		}
		if len(fixedUpdates) > 0 {
			var sets []string
			var args []any
			for _, col := range []string{"idc", "rack", "purpose", "owner", "env", "asset_no", "cpu_cores", "mem_mb", "disk_gb"} {
				v, ok := fixedUpdates[col]
				if !ok {
					continue
				}
				args = append(args, v)
				sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
			}
			args = append(args, hostID)
			sets = append(sets, "updated_at = now()")
			query := fmt.Sprintf("UPDATE hosts SET %s WHERE id = $%d", strings.Join(sets, ", "), len(args))
			if _, err := tx.Exec(ctx, query, args...); err != nil {
				return fmt.Errorf("更新主机资产: %w", err)
			}
		}
		mergedJSON, err := json.Marshal(merged)
		if err != nil {
			return fmt.Errorf("序列化自定义资产: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO host_assets (host_id, data, updated_at) VALUES ($1, $2, now())
			ON CONFLICT (host_id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`,
			hostID, mergedJSON,
		); err != nil {
			return fmt.Errorf("更新主机自定义资产: %w", err)
		}
	}

	// 审计与资产写入同一事务，回调失败则回滚，保证 fail-closed
	if auditFn != nil {
		if err := auditFn(ctx, tx, changed); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交资产事务: %w", err)
	}
	return nil
}

// History 返回主机的资产变更历史，最新优先，应用 limit
func (s *Store) History(ctx context.Context, hostID uuid.UUID, limit int) ([]History, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT actor_id, changed_at, changes FROM asset_history
		WHERE host_id = $1 ORDER BY id DESC LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, fmt.Errorf("查询资产历史: %w", err)
	}
	defer rows.Close()

	var out []History
	for rows.Next() {
		var h History
		var raw []byte
		if err := rows.Scan(&h.ActorID, &h.ChangedAt, &raw); err != nil {
			return nil, fmt.Errorf("扫描资产历史: %w", err)
		}
		if err := json.Unmarshal(raw, &h.Changes); err != nil {
			return nil, fmt.Errorf("解析资产历史: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取资产历史: %w", err)
	}
	return out, nil
}

// Fields 列出全部自定义字段定义，按 key 升序
func (s *Store) Fields(ctx context.Context) ([]Field, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, key, label, kind FROM asset_fields ORDER BY key ASC`)
	if err != nil {
		return nil, fmt.Errorf("查询自定义字段: %w", err)
	}
	defer rows.Close()
	var out []Field
	for rows.Next() {
		var f Field
		if err := rows.Scan(&f.ID, &f.Key, &f.Label, &f.Kind); err != nil {
			return nil, fmt.Errorf("扫描自定义字段: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取自定义字段: %w", err)
	}
	return out, nil
}

// CreateField 创建自定义字段定义，校验 key/kind 并拒绝重复 key
func (s *Store) CreateField(ctx context.Context, f Field) error {
	if strings.TrimSpace(f.Key) == "" {
		return ErrInvalidKey
	}
	switch f.Kind {
	case "text", "number", "date":
	default:
		return ErrInvalidKind
	}
	var id any
	if f.ID != uuid.Nil {
		id = f.ID
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO asset_fields (id, key, label, kind) VALUES (coalesce($1, gen_random_uuid()), $2, $3, $4)`,
		id, f.Key, f.Label, f.Kind,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrDuplicateField
		}
		return fmt.Errorf("创建自定义字段: %w", err)
	}
	return nil
}

// DeleteField 删除自定义字段定义；host_assets.data 中已有数据保留
func (s *Store) DeleteField(ctx context.Context, key string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM asset_fields WHERE key = $1`, key)
	if err != nil {
		return fmt.Errorf("删除自定义字段: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrFieldNotFound
	}
	return nil
}

// intPtrEqual 比较两个可空整数指针
func intPtrEqual(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// jsonEqual 以 JSON 序列化结果比较两个值，兼容 int/float64 等表示差异
func jsonEqual(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ab) == string(bb)
}
