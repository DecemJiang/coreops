// 文件名: store.go
// 描述: 监控源持久化：源 CRUD、主机映射查询与手工映射事务
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 监控源相关哨兵错误，供 HTTP 层映射状态码
var (
	// ErrInvalid 参数不合法
	ErrInvalid = errors.New("参数不合法")
	// ErrNotFound 资源不存在
	ErrNotFound = errors.New("资源不存在")
	// ErrConflict 资源已存在
	ErrConflict = errors.New("资源已存在")
	// ErrForbidden 无权访问
	ErrForbidden = errors.New("无权访问")
	// ErrHostNotFound 绑定的 CoreOps 主机不存在
	ErrHostNotFound = errors.New("主机不存在")
	// ErrHostArchived 绑定的 CoreOps 主机已归档
	ErrHostArchived = errors.New("主机已归档")
)

// SourceView 监控源管理视图，显式组装字段以确保不含 Token 密文
type SourceView struct {
	ID                  uuid.UUID         `json:"id"`
	Name                string            `json:"name"`
	APIURL              string            `json:"api_url"`
	WebURL              string            `json:"web_url"`
	SyncIntervalSeconds int               `json:"sync_interval_seconds"`
	MetricKeys          map[string]string `json:"metric_keys"`
	TokenSet            bool              `json:"token_set"`
	Status              string            `json:"status"`
	LastAttemptAt       *time.Time        `json:"last_attempt_at"`
	LastSuccessAt       *time.Time        `json:"last_success_at"`
	LastError           string            `json:"last_error"`
	HostCount           int               `json:"host_count"`
	MappedCount         int               `json:"mapped_count"`
}

// SourceHost 监控源下 Zabbix 主机与映射信息视图
type SourceHost struct {
	SourceID      uuid.UUID  `json:"source_id"`
	ZabbixHostID  string     `json:"zabbix_hostid"`
	Name          string     `json:"name"`
	TechnicalName string     `json:"technical_name"`
	IP            string     `json:"ip"`
	Monitored     bool       `json:"monitored"`
	Mapping       string     `json:"mapping"`
	HostID        *uuid.UUID `json:"host_id"`
	HostName      string     `json:"host_name"`
	HostAddress   string     `json:"host_address"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
}

// SourceHostFilter Zabbix 主机列表筛选与分页条件
type SourceHostFilter struct {
	Mapping string
	Query   string
	Limit   int
	Offset  int
}

// SourceHostPage 分页返回的 Zabbix 主机列表
type SourceHostPage struct {
	Items []SourceHost `json:"items"`
	Total int          `json:"total"`
}

// MappingRequest 手工映射请求：mode 为 manual 时按 HostID 绑定或解绑，auto 时恢复自动匹配
type MappingRequest struct {
	Mode   string     `json:"mode"`
	HostID *uuid.UUID `json:"host_id"`
}

// SourceOption 告警页来源筛选下拉选项，仅包含 id 与名称，不泄露源配置与错误信息
type SourceOption struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// Store 监控源 PostgreSQL 存储
type Store struct {
	pool *pgxpool.Pool
}

// NewStore 构造监控源存储
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// sourceColumns monitor_sources 查询公共列，顺序与 scanSource 一致
const sourceColumns = `id, name, api_url, web_url, token_ciphertext,
	sync_interval_seconds, metric_keys, created_at, updated_at,
	last_attempt_at, last_success_at, last_error, next_sync_at`

// rowScanner pgx.Row 与 pgx.Rows 共用的扫描接口
type rowScanner interface {
	Scan(dest ...any) error
}

// scanSource 扫描监控源基础列并解码指标 key
func scanSource(row rowScanner) (Source, error) {
	var (
		s   Source
		raw []byte
	)
	if err := row.Scan(&s.ID, &s.Name, &s.APIURL, &s.WebURL, &s.TokenCiphertext,
		&s.SyncIntervalSeconds, &raw, &s.CreatedAt, &s.UpdatedAt,
		&s.LastAttemptAt, &s.LastSuccessAt, &s.LastError, &s.NextSyncAt); err != nil {
		return Source{}, err
	}
	if err := decodeMetricKeys(raw, &s.MetricKeys); err != nil {
		return Source{}, err
	}
	return s, nil
}

// scanSourceWithStats 扫描监控源基础列与主机/已映射统计列
func scanSourceWithStats(row rowScanner) (Source, error) {
	var (
		s   Source
		raw []byte
	)
	if err := row.Scan(&s.ID, &s.Name, &s.APIURL, &s.WebURL, &s.TokenCiphertext,
		&s.SyncIntervalSeconds, &raw, &s.CreatedAt, &s.UpdatedAt,
		&s.LastAttemptAt, &s.LastSuccessAt, &s.LastError, &s.NextSyncAt,
		&s.HostCount, &s.MappedCount); err != nil {
		return Source{}, err
	}
	if err := decodeMetricKeys(raw, &s.MetricKeys); err != nil {
		return Source{}, err
	}
	return s, nil
}

// encodeMetricKeys 把指标覆盖 map 编码为 jsonb 文本，nil 视为空对象
func encodeMetricKeys(keys map[string]string) (string, error) {
	if len(keys) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(keys)
	if err != nil {
		return "", fmt.Errorf("编码指标 key: %w", err)
	}
	return string(raw), nil
}

// decodeMetricKeys 解码 jsonb 指标覆盖 map，保证返回非 nil
func decodeMetricKeys(raw []byte, dst *map[string]string) error {
	if len(raw) == 0 {
		*dst = map[string]string{}
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("解码指标 key: %w", err)
	}
	if *dst == nil {
		*dst = map[string]string{}
	}
	return nil
}

// nullableUUID 把可空 UUID 指针转换为 SQL 参数
func nullableUUID(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return *id
}

// mapSourceErr 把数据库约束错误映射为领域错误
func mapSourceErr(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // 唯一约束冲突
			return fmt.Errorf("%s: %w", op, ErrConflict)
		case "23503", "23514", "22P02": // 外键、检查约束、非法文本表示
			return fmt.Errorf("%s: %w", op, ErrInvalid)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

// CreateSource 在事务中创建监控源并写 next_sync_at=now()，可选审计回调失败则回滚
func (s *Store) CreateSource(ctx context.Context, src Source, auditFn func(context.Context, pgx.Tx, Source) error) (Source, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Source{}, fmt.Errorf("开启监控源事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	metrics, err := encodeMetricKeys(src.MetricKeys)
	if err != nil {
		return Source{}, err
	}
	var id any
	if src.ID != uuid.Nil {
		id = src.ID
	}
	row := tx.QueryRow(ctx, `
		INSERT INTO monitor_sources
			(id, name, api_url, web_url, token_ciphertext, sync_interval_seconds, metric_keys, next_sync_at)
		VALUES (coalesce($1, gen_random_uuid()), $2, $3, $4, $5, $6, $7::jsonb, now())
		RETURNING `+sourceColumns,
		id, src.Name, src.APIURL, src.WebURL, src.TokenCiphertext,
		src.SyncIntervalSeconds, metrics,
	)
	created, err := scanSource(row)
	if err != nil {
		return Source{}, mapSourceErr("创建监控源", err)
	}
	if auditFn != nil {
		if err := auditFn(ctx, tx, created); err != nil {
			return Source{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Source{}, fmt.Errorf("提交监控源事务: %w", err)
	}
	return created, nil
}

// UpdateSource 在事务内锁定源行后全量更新可编辑字段并刷新 next_sync_at，保留最近同步状态；
// src.TokenCiphertext 为 nil 表示保留当前库内密文，避免并发更新用旧密文覆盖新 Token；审计失败则回滚
func (s *Store) UpdateSource(ctx context.Context, src Source, auditFn func(context.Context, pgx.Tx, Source, Source) error) (Source, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Source{}, fmt.Errorf("开启监控源事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	row := tx.QueryRow(ctx,
		`SELECT `+sourceColumns+` FROM monitor_sources WHERE id = $1 FOR UPDATE`, src.ID)
	old, err := scanSource(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	if err != nil {
		return Source{}, fmt.Errorf("锁定监控源: %w", err)
	}

	cipher := src.TokenCiphertext
	if cipher == nil {
		cipher = old.TokenCiphertext
	}
	metrics, err := encodeMetricKeys(src.MetricKeys)
	if err != nil {
		return Source{}, err
	}
	row = tx.QueryRow(ctx, `
		UPDATE monitor_sources
		SET name = $2, api_url = $3, web_url = $4, token_ciphertext = $5,
		    sync_interval_seconds = $6, metric_keys = $7::jsonb,
		    updated_at = now(), next_sync_at = now()
		WHERE id = $1
		RETURNING `+sourceColumns,
		src.ID, src.Name, src.APIURL, src.WebURL, cipher,
		src.SyncIntervalSeconds, metrics,
	)
	updated, err := scanSource(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	if err != nil {
		return Source{}, mapSourceErr("更新监控源", err)
	}
	if auditFn != nil {
		if err := auditFn(ctx, tx, old, updated); err != nil {
			return Source{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Source{}, fmt.Errorf("提交监控源事务: %w", err)
	}
	return updated, nil
}

// DeleteSource 在事务中删除监控源并级联快照，审计回调失败则回滚
func (s *Store) DeleteSource(ctx context.Context, id uuid.UUID, auditFn func(context.Context, pgx.Tx, Source) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启监控源事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	row := tx.QueryRow(ctx,
		`SELECT `+sourceColumns+` FROM monitor_sources WHERE id = $1 FOR UPDATE`, id)
	old, err := scanSource(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("锁定监控源: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM monitor_sources WHERE id = $1`, id); err != nil {
		return fmt.Errorf("删除监控源: %w", err)
	}
	if auditFn != nil {
		if err := auditFn(ctx, tx, old); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交监控源事务: %w", err)
	}
	return nil
}

// GetSource 按 ID 读取监控源，不存在返回 ErrNotFound
func (s *Store) GetSource(ctx context.Context, id uuid.UUID) (Source, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+sourceColumns+` FROM monitor_sources WHERE id = $1`, id)
	src, err := scanSource(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	if err != nil {
		return Source{}, fmt.Errorf("读取监控源: %w", err)
	}
	return src, nil
}

// ListSourceOptions 列出告警页来源筛选选项，仅返回 id 与名称，按名称排序
func (s *Store) ListSourceOptions(ctx context.Context) ([]SourceOption, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name FROM monitor_sources ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("查询监控源选项: %w", err)
	}
	defer rows.Close()

	out := make([]SourceOption, 0)
	for rows.Next() {
		var o SourceOption
		if err := rows.Scan(&o.ID, &o.Name); err != nil {
			return nil, fmt.Errorf("扫描监控源选项: %w", err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取监控源选项: %w", err)
	}
	return out, nil
}

// ListSources 列出全部监控源，含主机总数与已映射主机数，按名称排序
func (s *Store) ListSources(ctx context.Context) ([]Source, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+sourceColumns+`,
			(SELECT count(*) FROM monitor_hosts mh WHERE mh.source_id = monitor_sources.id),
			(SELECT count(*) FROM monitor_hosts mh WHERE mh.source_id = monitor_sources.id AND mh.host_id IS NOT NULL)
		FROM monitor_sources
		ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("查询监控源: %w", err)
	}
	defer rows.Close()

	out := make([]Source, 0)
	for rows.Next() {
		src, err := scanSourceWithStats(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描监控源: %w", err)
		}
		out = append(out, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取监控源: %w", err)
	}
	return out, nil
}

// RequestSync 将监控源 next_sync_at 置为 now() 触发立即同步，不存在返回 ErrNotFound
func (s *Store) RequestSync(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE monitor_sources SET next_sync_at = now() WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("触发立即同步: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// sourceHostSelect 主机映射查询的公共 SELECT 与 JOIN
const sourceHostSelect = `SELECT mh.source_id, mh.zabbix_hostid, mh.name, mh.technical_name, mh.ip,
	mh.monitored, mh.mapping, mh.host_id, coalesce(h.name, ''), coalesce(h.address, ''), mh.last_seen_at
	FROM monitor_hosts mh LEFT JOIN hosts h ON h.id = mh.host_id`

// scanSourceHost 扫描主机映射查询的一行
func scanSourceHost(row rowScanner) (SourceHost, error) {
	var h SourceHost
	if err := row.Scan(&h.SourceID, &h.ZabbixHostID, &h.Name, &h.TechnicalName, &h.IP,
		&h.Monitored, &h.Mapping, &h.HostID, &h.HostName, &h.HostAddress, &h.LastSeenAt); err != nil {
		return SourceHost{}, err
	}
	return h, nil
}

// sourceExists 检查监控源是否存在
func sourceExists(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id uuid.UUID) error {
	var one int
	err := q.QueryRow(ctx, `SELECT 1 FROM monitor_sources WHERE id = $1`, id).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("检查监控源: %w", err)
	}
	return nil
}

// ListSourceHosts 列出监控源下的 Zabbix 主机，支持映射状态过滤、模糊搜索与分页
func (s *Store) ListSourceHosts(ctx context.Context, sourceID uuid.UUID, f SourceHostFilter) (SourceHostPage, error) {
	if err := sourceExists(ctx, s.pool, sourceID); err != nil {
		return SourceHostPage{}, err
	}

	where := []string{"mh.source_id = $1"}
	args := []any{sourceID}
	switch f.Mapping {
	case "mapped":
		where = append(where, "mh.host_id IS NOT NULL")
	case "unmapped":
		where = append(where, "mh.host_id IS NULL")
	}
	if f.Query != "" {
		args = append(args, "%"+escapeLike(f.Query)+"%")
		n := len(args)
		where = append(where, fmt.Sprintf(
			"(mh.name ILIKE $%d OR mh.technical_name ILIKE $%d OR mh.ip ILIKE $%d)", n, n, n))
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM monitor_hosts mh WHERE `+whereSQL, args...,
	).Scan(&total); err != nil {
		return SourceHostPage{}, fmt.Errorf("统计监控源主机: %w", err)
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	query := sourceHostSelect + ` WHERE ` + whereSQL +
		fmt.Sprintf(` ORDER BY mh.name, mh.zabbix_hostid LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2)
	rows, err := s.pool.Query(ctx, query, pageArgs...)
	if err != nil {
		return SourceHostPage{}, fmt.Errorf("查询监控源主机: %w", err)
	}
	defer rows.Close()

	items := make([]SourceHost, 0)
	for rows.Next() {
		item, err := scanSourceHost(rows)
		if err != nil {
			return SourceHostPage{}, fmt.Errorf("扫描监控源主机: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return SourceHostPage{}, fmt.Errorf("读取监控源主机: %w", err)
	}
	return SourceHostPage{Items: items, Total: total}, nil
}

// GetSourceHost 读取单条 Zabbix 主机映射，不存在返回 ErrNotFound
func (s *Store) GetSourceHost(ctx context.Context, sourceID uuid.UUID, zhostID string) (SourceHost, error) {
	row := s.pool.QueryRow(ctx,
		sourceHostSelect+` WHERE mh.source_id = $1 AND mh.zabbix_hostid = $2`,
		sourceID, zhostID)
	h, err := scanSourceHost(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return SourceHost{}, ErrNotFound
	}
	if err != nil {
		return SourceHost{}, fmt.Errorf("读取 Zabbix 主机映射: %w", err)
	}
	return h, nil
}

// getSourceHostTx 在事务中读取单条映射，forUpdate 为 true 时锁定 monitor_hosts 行
func getSourceHostTx(ctx context.Context, tx pgx.Tx, sourceID uuid.UUID, zhostID string, forUpdate bool) (SourceHost, error) {
	query := sourceHostSelect + ` WHERE mh.source_id = $1 AND mh.zabbix_hostid = $2`
	if forUpdate {
		query += ` FOR UPDATE OF mh`
	}
	row := tx.QueryRow(ctx, query, sourceID, zhostID)
	h, err := scanSourceHost(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return SourceHost{}, ErrNotFound
	}
	if err != nil {
		return SourceHost{}, fmt.Errorf("读取 Zabbix 主机映射: %w", err)
	}
	return h, nil
}

// SetMapping 在事务内锁行后设置单台 Zabbix 主机的映射，并刷新源 next_sync_at；
// manual 绑定校验目标主机存在且未归档，auto 用全部未归档主机重算自动匹配，审计失败则回滚
func (s *Store) SetMapping(ctx context.Context, sourceID uuid.UUID, zhostID string, req MappingRequest, auditFn func(context.Context, pgx.Tx, SourceHost, SourceHost) error) (SourceHost, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return SourceHost{}, fmt.Errorf("开启映射事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// 锁定源行，串行化同源映射变更
	var lockedID uuid.UUID
	err = tx.QueryRow(ctx,
		`SELECT id FROM monitor_sources WHERE id = $1 FOR UPDATE`, sourceID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return SourceHost{}, ErrNotFound
	}
	if err != nil {
		return SourceHost{}, fmt.Errorf("锁定监控源: %w", err)
	}

	// 锁定目标 Zabbix 主机映射行并取旧值
	old, err := getSourceHostTx(ctx, tx, sourceID, zhostID, true)
	if err != nil {
		return SourceHost{}, err
	}

	switch req.Mode {
	case "auto":
		// 全部未归档 CoreOps 主机作为自动匹配候选
		rows, err := tx.Query(ctx,
			`SELECT id, name, address FROM hosts WHERE archived_at IS NULL`)
		if err != nil {
			return SourceHost{}, fmt.Errorf("查询自动映射候选主机: %w", err)
		}
		var candidates []HostCandidate
		for rows.Next() {
			var c HostCandidate
			if err := rows.Scan(&c.ID, &c.Name, &c.Address); err != nil {
				rows.Close()
				return SourceHost{}, fmt.Errorf("扫描自动映射候选主机: %w", err)
			}
			candidates = append(candidates, c)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return SourceHost{}, fmt.Errorf("读取自动映射候选主机: %w", err)
		}
		rows.Close()
		matched := AutoMatch(ZabbixHost{
			ZabbixHostID:  old.ZabbixHostID,
			Name:          old.Name,
			TechnicalName: old.TechnicalName,
			IP:            old.IP,
		}, candidates)
		if _, err := tx.Exec(ctx, `
			UPDATE monitor_hosts SET mapping = 'auto', host_id = $3
			WHERE source_id = $1 AND zabbix_hostid = $2`,
			sourceID, zhostID, nullableUUID(matched)); err != nil {
			return SourceHost{}, fmt.Errorf("写入自动映射: %w", err)
		}
	case "manual":
		if req.HostID != nil {
			var archivedAt *time.Time
			err := tx.QueryRow(ctx,
				`SELECT archived_at FROM hosts WHERE id = $1`, *req.HostID).Scan(&archivedAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return SourceHost{}, ErrHostNotFound
			}
			if err != nil {
				return SourceHost{}, fmt.Errorf("校验绑定主机: %w", err)
			}
			if archivedAt != nil {
				return SourceHost{}, ErrHostArchived
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE monitor_hosts SET mapping = 'manual', host_id = $3
			WHERE source_id = $1 AND zabbix_hostid = $2`,
			sourceID, zhostID, nullableUUID(req.HostID)); err != nil {
			return SourceHost{}, fmt.Errorf("写入手工映射: %w", err)
		}
	default:
		return SourceHost{}, ErrInvalid
	}

	if _, err := tx.Exec(ctx,
		`UPDATE monitor_sources SET next_sync_at = now() WHERE id = $1`, sourceID); err != nil {
		return SourceHost{}, fmt.Errorf("刷新监控源同步时间: %w", err)
	}

	updated, err := getSourceHostTx(ctx, tx, sourceID, zhostID, false)
	if err != nil {
		return SourceHost{}, err
	}
	if auditFn != nil {
		if err := auditFn(ctx, tx, old, updated); err != nil {
			return SourceHost{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return SourceHost{}, fmt.Errorf("提交映射事务: %w", err)
	}
	return updated, nil
}

// DueSources 读取 next_sync_at <= now 的监控源，按 next_sync_at 升序（含 Token 密文供轮询解密）
func (s *Store) DueSources(ctx context.Context, now time.Time) ([]Source, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+sourceColumns+` FROM monitor_sources
		 WHERE next_sync_at <= $1 ORDER BY next_sync_at`, now)
	if err != nil {
		return nil, fmt.Errorf("查询到期监控源: %w", err)
	}
	defer rows.Close()

	out := make([]Source, 0)
	for rows.Next() {
		src, err := scanSource(rows)
		if err != nil {
			return nil, fmt.Errorf("扫描到期监控源: %w", err)
		}
		out = append(out, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取到期监控源: %w", err)
	}
	return out, nil
}

// loadHostCandidatesTx 在同一事务内读取全部未归档 CoreOps 主机作为自动映射候选
func loadHostCandidatesTx(ctx context.Context, tx pgx.Tx) ([]HostCandidate, error) {
	rows, err := tx.Query(ctx,
		`SELECT id, name, address FROM hosts WHERE archived_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("查询自动映射候选主机: %w", err)
	}
	defer rows.Close()

	var candidates []HostCandidate
	for rows.Next() {
		var c HostCandidate
		if err := rows.Scan(&c.ID, &c.Name, &c.Address); err != nil {
			return nil, fmt.Errorf("扫描自动映射候选主机: %w", err)
		}
		candidates = append(candidates, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取自动映射候选主机: %w", err)
	}
	return candidates, nil
}

// loadExistingMappingsTx 读取源下已有主机映射（含手工绑定/解绑）
func loadExistingMappingsTx(ctx context.Context, tx pgx.Tx, sourceID uuid.UUID) (map[string]Mapping, error) {
	rows, err := tx.Query(ctx,
		`SELECT zabbix_hostid, host_id, mapping FROM monitor_hosts WHERE source_id = $1`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("查询已有主机映射: %w", err)
	}
	defer rows.Close()

	out := make(map[string]Mapping)
	for rows.Next() {
		var (
			m      Mapping
			hostID *uuid.UUID
		)
		if err := rows.Scan(&m.ZabbixHostID, &hostID, &m.Mode); err != nil {
			return nil, fmt.Errorf("扫描已有主机映射: %w", err)
		}
		m.HostID = hostID
		out[m.ZabbixHostID] = m
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取已有主机映射: %w", err)
	}
	return out, nil
}

// MappedHostIDsFor 在只读快照内按手工优先 + 自动匹配计算本轮将映射到 CoreOps 主机的 zhostid 列表，不写库
func (s *Store) MappedHostIDsFor(ctx context.Context, sourceID uuid.UUID, zHosts []ZabbixHost) ([]string, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return nil, fmt.Errorf("开启映射预读事务: %w", err)
	}
	defer tx.Rollback(ctx) // 只读事务结束时回滚

	existing, err := loadExistingMappingsTx(ctx, tx, sourceID)
	if err != nil {
		return nil, err
	}
	candidates, err := loadHostCandidatesTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	resolved := ResolveMappings(zHosts, existing, candidates)
	ids := make([]string, 0, len(zHosts))
	for _, z := range zHosts {
		if resolved[z.ZabbixHostID].HostID != nil {
			ids = append(ids, z.ZabbixHostID)
		}
	}
	return ids, nil
}

// escapeLike 转义 ILIKE 模式中的通配符与转义符，使搜索词按字面匹配
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// ApplySnapshot 在单事务内应用一次成功拉取的 Zabbix 快照（设计 §8.1 第 1–7 步）；
// baselineNextSync 为拉取开始前读到的 next_sync_at（库时钟），若期间管理员把它改成立即同步请求则保留之
func (s *Store) ApplySnapshot(ctx context.Context, sourceID uuid.UUID, snap RemoteSnapshot, baselineNextSync, now, nextSync time.Time, retentionDays int) error {
	if retentionDays < 1 {
		retentionDays = 7
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启快照事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时为空操作

	// 锁定源行，保证存在性并串行化同源快照与映射变更
	var lockedID uuid.UUID
	err = tx.QueryRow(ctx,
		`SELECT id FROM monitor_sources WHERE id = $1 FOR UPDATE`, sourceID).Scan(&lockedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("锁定监控源: %w", err)
	}

	// 第 1–2 步：候选主机、已有映射与手工优先的映射结果
	candidates, err := loadHostCandidatesTx(ctx, tx)
	if err != nil {
		return err
	}
	existing, err := loadExistingMappingsTx(ctx, tx, sourceID)
	if err != nil {
		return err
	}
	resolved := ResolveMappings(snap.Hosts, existing, candidates)

	// 第 3 步：upsert 主机，删除响应中消失的主机及其指标与告警关联
	hostIDs := make([]string, 0, len(snap.Hosts))
	knownHosts := make(map[string]bool, len(snap.Hosts))
	for _, z := range snap.Hosts {
		hostIDs = append(hostIDs, z.ZabbixHostID)
		knownHosts[z.ZabbixHostID] = true
		m := resolved[z.ZabbixHostID]
		if _, err := tx.Exec(ctx, `
			INSERT INTO monitor_hosts
				(source_id, zabbix_hostid, name, technical_name, ip, monitored, mapping, host_id, last_seen_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (source_id, zabbix_hostid) DO UPDATE SET
				name = EXCLUDED.name,
				technical_name = EXCLUDED.technical_name,
				ip = EXCLUDED.ip,
				monitored = EXCLUDED.monitored,
				mapping = EXCLUDED.mapping,
				host_id = EXCLUDED.host_id,
				last_seen_at = EXCLUDED.last_seen_at`,
			sourceID, z.ZabbixHostID, z.Name, z.TechnicalName, z.IP, z.Monitored,
			m.Mode, nullableUUID(m.HostID), now,
		); err != nil {
			return fmt.Errorf("写入监控主机快照: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM monitor_hosts
		WHERE source_id = $1 AND zabbix_hostid <> ALL($2::text[])`,
		sourceID, hostIDs); err != nil {
		return fmt.Errorf("删除消失的监控主机: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM monitor_problem_hosts
		WHERE source_id = $1 AND zabbix_hostid <> ALL($2::text[])`,
		sourceID, hostIDs); err != nil {
		return fmt.Errorf("删除消失主机的问题关联: %w", err)
	}

	// 第 4 步：upsert 告警；本轮响应缺失的未恢复告警置 resolved 并保留旧关联
	eventIDs := make([]string, 0, len(snap.Problems))
	for _, p := range snap.Problems {
		eventIDs = append(eventIDs, p.EventID)
		status := "problem"
		var resolvedArg any
		// API 已恢复但未返回 r_clock 时用本轮时间兜底；若之前已记录恢复时间则保留原值避免每轮后移
		fallbackResolved := false
		if p.Resolved {
			status = "resolved"
			if p.ResolvedAt != nil {
				resolvedArg = *p.ResolvedAt
			} else {
				resolvedArg = now
				fallbackResolved = true
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO monitor_problems
				(source_id, eventid, triggerid, name, severity, status, started_at, resolved_at, acknowledged)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (source_id, eventid) DO UPDATE SET
				triggerid = EXCLUDED.triggerid,
				name = EXCLUDED.name,
				severity = EXCLUDED.severity,
				status = EXCLUDED.status,
				started_at = EXCLUDED.started_at,
				resolved_at = CASE
					WHEN $10 AND monitor_problems.status = 'resolved' AND monitor_problems.resolved_at IS NOT NULL
						THEN monitor_problems.resolved_at
					ELSE EXCLUDED.resolved_at
				END,
				acknowledged = EXCLUDED.acknowledged`,
			sourceID, p.EventID, p.TriggerID, p.Name, p.Severity, status,
			p.Clock, resolvedArg, p.Acknowledged, fallbackResolved,
		); err != nil {
			return fmt.Errorf("写入监控告警快照: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE monitor_problems SET status = 'resolved', resolved_at = $2
		WHERE source_id = $1 AND status = 'problem' AND eventid <> ALL($3::text[])`,
		sourceID, now, eventIDs); err != nil {
		return fmt.Errorf("对账缺失告警为已恢复: %w", err)
	}

	// 第 5 步：对响应中的告警按 triggerid -> hostid 替换主机关联
	for _, p := range snap.Problems {
		if _, err := tx.Exec(ctx, `
			DELETE FROM monitor_problem_hosts WHERE source_id = $1 AND eventid = $2`,
			sourceID, p.EventID); err != nil {
			return fmt.Errorf("清理告警旧关联: %w", err)
		}
		for _, zhostID := range snap.TriggerHosts[p.TriggerID] {
			// 仅关联本轮已知 Zabbix 主机，避免产生指向已消失主机的悬空关联
			if !knownHosts[zhostID] {
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO monitor_problem_hosts (source_id, eventid, zabbix_hostid)
				VALUES ($1, $2, $3)
				ON CONFLICT DO NOTHING`,
				sourceID, p.EventID, zhostID); err != nil {
				return fmt.Errorf("写入告警主机关联: %w", err)
			}
		}
	}

	// 第 6 步：替换该源全部指标（先删后插）
	if _, err := tx.Exec(ctx,
		`DELETE FROM monitor_metrics WHERE source_id = $1`, sourceID); err != nil {
		return fmt.Errorf("清理旧指标快照: %w", err)
	}
	for zhostID, byMetric := range snap.Metrics {
		for metric, rm := range byMetric {
			var clockArg any
			if rm.Clock != nil {
				clockArg = *rm.Clock
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO monitor_metrics (source_id, zabbix_hostid, metric, value, units, clock)
				VALUES ($1, $2, $3, $4, $5, $6)`,
				sourceID, zhostID, metric, rm.Value, rm.Units, clockArg); err != nil {
				return fmt.Errorf("写入指标快照: %w", err)
			}
		}
	}

	// 第 7 步：清理超过保留期的已恢复告警并更新源成功状态
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	if _, err := tx.Exec(ctx, `
		DELETE FROM monitor_problems
		WHERE source_id = $1 AND status = 'resolved' AND resolved_at < $2`,
		sourceID, cutoff); err != nil {
		return fmt.Errorf("清理过期已恢复告警: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE monitor_sources
		SET last_attempt_at = $2, last_success_at = $2, last_error = '',
		    next_sync_at = CASE WHEN next_sync_at IS DISTINCT FROM $4 THEN next_sync_at ELSE $3 END
		WHERE id = $1`,
		sourceID, now, nextSync, baselineNextSync); err != nil {
		return fmt.Errorf("更新监控源成功状态: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交快照事务: %w", err)
	}
	return nil
}

// HostMonitorRows 查询映射到指定 CoreOps 主机的全部监控源快照，组装源状态、4 项指标与最近 50 条告警；
// 告警 link 由服务层根据源 web_url 生成
func (s *Store) HostMonitorRows(ctx context.Context, hostID uuid.UUID) ([]HostMonitorSource, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ms.id, ms.name, ms.web_url, ms.last_error, ms.last_success_at,
		       mh.zabbix_hostid, mh.name
		FROM monitor_hosts mh
		JOIN monitor_sources ms ON ms.id = mh.source_id
		WHERE mh.host_id = $1
		ORDER BY ms.name, mh.zabbix_hostid`, hostID)
	if err != nil {
		return nil, fmt.Errorf("查询主机监控源映射: %w", err)
	}
	sources := make([]HostMonitorSource, 0)
	for rows.Next() {
		var (
			src         HostMonitorSource
			webURL      string
			lastError   string
			lastSuccess *time.Time
		)
		if err := rows.Scan(&src.SourceID, &src.SourceName, &webURL, &lastError, &lastSuccess,
			&src.ZabbixHostID, &src.ZabbixHostName); err != nil {
			rows.Close()
			return nil, fmt.Errorf("扫描主机监控源映射: %w", err)
		}
		src.webURL = webURL
		src.LastSuccessAt = lastSuccess
		switch {
		case lastError != "":
			src.Status = "degraded"
		case lastSuccess == nil:
			src.Status = "pending"
		default:
			src.Status = "ok"
		}
		sources = append(sources, src)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取主机监控源映射: %w", err)
	}

	for i := range sources {
		src := &sources[i]
		metricMap := map[string]RemoteMetric{}
		mrows, err := s.pool.Query(ctx, `
			SELECT metric, value, units, clock
			FROM monitor_metrics
			WHERE source_id = $1 AND zabbix_hostid = $2`,
			src.SourceID, src.ZabbixHostID)
		if err != nil {
			return nil, fmt.Errorf("查询主机指标快照: %w", err)
		}
		for mrows.Next() {
			var (
				metric string
				rm     RemoteMetric
			)
			if err := mrows.Scan(&metric, &rm.Value, &rm.Units, &rm.Clock); err != nil {
				mrows.Close()
				return nil, fmt.Errorf("扫描主机指标快照: %w", err)
			}
			metricMap[metric] = rm
		}
		mrows.Close()
		if err := mrows.Err(); err != nil {
			return nil, fmt.Errorf("读取主机指标快照: %w", err)
		}
		src.Metrics = make([]MetricValue, 0, len(OrderedMetrics))
		for _, metric := range OrderedMetrics {
			rm := metricMap[metric]
			src.Metrics = append(src.Metrics, MetricValue{
				Key:   metric,
				Label: MetricLabels[metric],
				Value: rm.Value,
				Units: rm.Units,
				Clock: rm.Clock,
			})
		}

		prows, err := s.pool.Query(ctx, `
			SELECT p.eventid, p.triggerid, p.name, p.severity, p.status,
			       p.started_at, p.resolved_at, p.acknowledged
			FROM monitor_problems p
			JOIN monitor_problem_hosts mph
			  ON mph.source_id = p.source_id AND mph.eventid = p.eventid
			WHERE mph.source_id = $1 AND mph.zabbix_hostid = $2
			ORDER BY (p.status = 'problem') DESC, p.started_at DESC, p.eventid DESC
			LIMIT 50`,
			src.SourceID, src.ZabbixHostID)
		if err != nil {
			return nil, fmt.Errorf("查询主机告警快照: %w", err)
		}
		src.Problems = make([]HostMonitorProblem, 0)
		for prows.Next() {
			var p HostMonitorProblem
			if err := prows.Scan(&p.EventID, &p.TriggerID, &p.Name, &p.Severity, &p.Status,
				&p.StartedAt, &p.ResolvedAt, &p.Acknowledged); err != nil {
				prows.Close()
				return nil, fmt.Errorf("扫描主机告警快照: %w", err)
			}
			src.Problems = append(src.Problems, p)
		}
		prows.Close()
		if err := prows.Err(); err != nil {
			return nil, fmt.Errorf("读取主机告警快照: %w", err)
		}
	}
	return sources, nil
}

// ListProblems 在 SQL 中按可见性与筛选条件预过滤后再 count/limit/offset，并组装每条告警的主机条目
func (s *Store) ListProblems(ctx context.Context, f ProblemQuery) (ProblemPage, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	visible := f.VisibleHostIDs
	if visible == nil {
		visible = []uuid.UUID{}
	}

	where := []string{"TRUE"}
	args := []any{}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if f.Status == "problem" || f.Status == "resolved" {
		where = append(where, "p.status = "+addArg(f.Status))
	}
	if f.Severity != nil {
		where = append(where, "p.severity = "+addArg(*f.Severity))
	}
	if f.SourceID != nil {
		where = append(where, "p.source_id = "+addArg(*f.SourceID))
	}
	if f.Query != "" {
		where = append(where, "p.name ILIKE "+addArg("%"+escapeLike(f.Query)+"%"))
	}
	// 非全局用户：告警必须至少关联一台可见已映射主机，作为 WHERE 先于分页过滤
	if !f.Global {
		where = append(where, `EXISTS (
			SELECT 1 FROM monitor_problem_hosts mph
			JOIN monitor_hosts mh ON mh.source_id = mph.source_id AND mh.zabbix_hostid = mph.zabbix_hostid
			WHERE mph.source_id = p.source_id AND mph.eventid = p.eventid
			  AND mh.host_id = ANY(`+addArg(visible)+`::uuid[]))`)
	}
	if f.HostID != nil {
		cond := `EXISTS (
			SELECT 1 FROM monitor_problem_hosts mph
			JOIN monitor_hosts mh ON mh.source_id = mph.source_id AND mh.zabbix_hostid = mph.zabbix_hostid
			WHERE mph.source_id = p.source_id AND mph.eventid = p.eventid
			  AND mh.host_id = ` + addArg(*f.HostID)
		if !f.Global {
			cond += ` AND mh.host_id = ANY(` + addArg(visible) + `::uuid[])`
		}
		where = append(where, cond+`)`)
	}
	if f.DomainID != nil {
		cond := `EXISTS (
			SELECT 1 FROM monitor_problem_hosts mph
			JOIN monitor_hosts mh ON mh.source_id = mph.source_id AND mh.zabbix_hostid = mph.zabbix_hostid
			JOIN hosts h ON h.id = mh.host_id
			WHERE mph.source_id = p.source_id AND mph.eventid = p.eventid
			  AND h.domain_id = ` + addArg(*f.DomainID)
		if !f.Global {
			cond += ` AND mh.host_id = ANY(` + addArg(visible) + `::uuid[])`
		}
		where = append(where, cond+`)`)
	}
	whereSQL := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM monitor_problems p WHERE `+whereSQL, args...,
	).Scan(&total); err != nil {
		return ProblemPage{}, fmt.Errorf("统计告警列表: %w", err)
	}

	pageArgs := append(append([]any{}, args...), limit, offset)
	query := `SELECT p.source_id, s.name, p.eventid, p.triggerid, p.name, p.severity, p.status,
	                 p.started_at, p.resolved_at, p.acknowledged, s.web_url
	          FROM monitor_problems p
	          JOIN monitor_sources s ON s.id = p.source_id
	          WHERE ` + whereSQL + `
	          ORDER BY (p.status = 'problem') DESC, p.severity DESC, p.started_at DESC, p.source_id, p.eventid` +
		fmt.Sprintf(` LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2)
	rows, err := s.pool.Query(ctx, query, pageArgs...)
	if err != nil {
		return ProblemPage{}, fmt.Errorf("查询告警列表: %w", err)
	}
	items := make([]SourceProblem, 0)
	for rows.Next() {
		var (
			item   SourceProblem
			webURL string
		)
		if err := rows.Scan(&item.SourceID, &item.SourceName, &item.EventID, &item.TriggerID,
			&item.Name, &item.Severity, &item.Status, &item.StartedAt, &item.ResolvedAt,
			&item.Acknowledged, &webURL); err != nil {
			rows.Close()
			return ProblemPage{}, fmt.Errorf("扫描告警列表: %w", err)
		}
		item.Link = ProblemLink(webURL, item.TriggerID, item.EventID)
		items = append(items, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return ProblemPage{}, fmt.Errorf("读取告警列表: %w", err)
	}

	// 为当前页告警组装主机条目；非全局用户只保留可见已映射主机，全局用户保留含未映射的全部关联
	for i := range items {
		hostQuery := `
			SELECT mh.host_id, COALESCE(h.name, ''), h.domain_id, mph.zabbix_hostid, COALESCE(mh.name, '')
			FROM monitor_problem_hosts mph
			LEFT JOIN monitor_hosts mh
			  ON mh.source_id = mph.source_id AND mh.zabbix_hostid = mph.zabbix_hostid
			LEFT JOIN hosts h ON h.id = mh.host_id
			WHERE mph.source_id = $1 AND mph.eventid = $2`
		hostArgs := []any{items[i].SourceID, items[i].EventID}
		if !f.Global {
			hostArgs = append(hostArgs, visible)
			hostQuery += ` AND mh.host_id IS NOT NULL AND mh.host_id = ANY($3::uuid[])`
		}
		hostQuery += ` ORDER BY COALESCE(mh.name, ''), mph.zabbix_hostid`
		hrows, err := s.pool.Query(ctx, hostQuery, hostArgs...)
		if err != nil {
			return ProblemPage{}, fmt.Errorf("查询告警关联主机: %w", err)
		}
		hosts := make([]SourceProblemHost, 0)
		for hrows.Next() {
			var h SourceProblemHost
			if err := hrows.Scan(&h.HostID, &h.HostName, &h.DomainID, &h.ZabbixHostID, &h.ZabbixHostName); err != nil {
				hrows.Close()
				return ProblemPage{}, fmt.Errorf("扫描告警关联主机: %w", err)
			}
			hosts = append(hosts, h)
		}
		hrows.Close()
		if err := hrows.Err(); err != nil {
			return ProblemPage{}, fmt.Errorf("读取告警关联主机: %w", err)
		}
		items[i].Hosts = hosts
	}

	return ProblemPage{Items: items, Total: total, DegradedSources: []DegradedSource{}}, nil
}

// DegradedSources 列出全部降级监控源的提示信息，按源名排序，不返回 last_error
func (s *Store) DegradedSources(ctx context.Context) ([]DegradedSource, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, last_success_at
		FROM monitor_sources
		WHERE last_error <> ''
		ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("查询降级监控源: %w", err)
	}
	defer rows.Close()

	out := make([]DegradedSource, 0)
	for rows.Next() {
		var d DegradedSource
		if err := rows.Scan(&d.ID, &d.Name, &d.LastSuccessAt); err != nil {
			return nil, fmt.Errorf("扫描降级监控源: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取降级监控源: %w", err)
	}
	return out, nil
}

// PruneResolvedProblems 删除超过保留期的已恢复告警（关联级联删除），retentionDays<1 按 7 天处理
func (s *Store) PruneResolvedProblems(ctx context.Context, retentionDays int, now time.Time) (int64, error) {
	if retentionDays < 1 {
		retentionDays = 7
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM monitor_problems
		WHERE status = 'resolved' AND resolved_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("清理过期已恢复告警: %w", err)
	}
	return tag.RowsAffected(), nil
}

// MarkSyncFailure 记录一次拉取失败：仅更新尝试时间、脱敏截断的错误和下次同步时间，保留旧快照与成功时间；
// 与 ApplySnapshot 相同，若拉取期间管理员请求了立即同步（next_sync_at 已变化）则保留其值
func (s *Store) MarkSyncFailure(ctx context.Context, sourceID uuid.UUID, errMsg string, baselineNextSync, now, nextSync time.Time) error {
	msg := sanitize(errMsg, "")
	tag, err := s.pool.Exec(ctx, `
		UPDATE monitor_sources
		SET last_attempt_at = $2, last_error = $3,
		    next_sync_at = CASE WHEN next_sync_at IS DISTINCT FROM $5 THEN next_sync_at ELSE $4 END
		WHERE id = $1`,
		sourceID, now, msg, nextSync, baselineNextSync)
	if err != nil {
		return fmt.Errorf("记录监控源同步失败: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
