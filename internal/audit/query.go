// 文件名: query.go
// 描述: 审计日志筛选查询与快照流式导出（JSONL/CSV）服务
// 作者: 江超欢
// 创建日期: 2026-12-15
package audit

import (
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// QueryFilter 审计日志查询过滤条件；时间区间为半开 [From, To)
type QueryFilter struct {
	From       *time.Time
	To         *time.Time
	Action     string
	Actor      string
	HostID     *uuid.UUID
	TargetType string
	TargetID   string
	Limit      int
	Offset     int
}

// LogView 审计日志对外展示结构
type LogView struct {
	ID            int64           `json:"id"`
	TS            time.Time       `json:"ts"`
	ActorID       *uuid.UUID      `json:"actor_id"`
	ActorUsername string          `json:"actor_username"`
	Action        string          `json:"action"`
	TargetType    string          `json:"target_type"`
	TargetID      string          `json:"target_id"`
	Detail        json.RawMessage `json:"detail"`
	PrevHash      string          `json:"prev_hash"`
	Hash          string          `json:"hash"`
}

// LogPage 审计日志分页结果
type LogPage struct {
	Items []LogView `json:"items"`
	Total int       `json:"total"`
}

// buildFilterSQL 根据过滤条件拼接参数化 WHERE 子句，args 占位符从 1 递增
func buildFilterSQL(f QueryFilter) (string, []any) {
	conds := make([]string, 0, 8)
	args := make([]any, 0, 8)
	add := func(cond string, arg any) {
		args = append(args, arg)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.From != nil {
		add("a.ts >= $%d", *f.From)
	}
	if f.To != nil {
		add("a.ts < $%d", *f.To)
	}
	if f.Action != "" {
		add("a.action = $%d", f.Action)
	}
	if f.Actor != "" {
		add("u.username = $%d", f.Actor)
	}
	if f.HostID != nil {
		id := f.HostID.String()
		args = append(args, id)
		n := len(args)
		conds = append(conds, fmt.Sprintf(
			"((a.target_type = 'host' AND a.target_id = $%d::text) OR a.detail->>'host_id' = $%d::text)", n, n))
	}
	if f.TargetType != "" {
		add("a.target_type = $%d", f.TargetType)
	}
	if f.TargetID != "" {
		add("a.target_id = $%d", f.TargetID)
	}
	if len(conds) == 0 {
		return "", args
	}
	where := " WHERE "
	for i, c := range conds {
		if i > 0 {
			where += " AND "
		}
		where += c
	}
	return where, args
}

// validExportFormat 校验导出格式是否受支持
func validExportFormat(format string) bool {
	return format == "jsonl" || format == "csv"
}

// Query 按过滤条件分页查询审计日志，按 id DESC 排序并返回同条件总数
func (s *Service) Query(ctx context.Context, f QueryFilter) (LogPage, error) {
	if s == nil || s.pool == nil {
		return LogPage{}, fmt.Errorf("审计服务不可用")
	}

	where, args := buildFilterSQL(f)
	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_id`+where,
		args...).Scan(&total); err != nil {
		return LogPage{}, fmt.Errorf("统计审计记录: %w", err)
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	args = append(args, limit, offset)
	limitIdx := len(args) - 1
	offsetIdx := len(args)
	query := fmt.Sprintf(
		`SELECT a.id, a.ts, a.actor_id, COALESCE(u.username, ''), a.action, a.target_type, a.target_id,
		        a.detail, a.prev_hash, a.hash
		 FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_id%s
		 ORDER BY a.id DESC LIMIT $%d OFFSET $%d`, where, limitIdx, offsetIdx)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return LogPage{}, fmt.Errorf("查询审计记录: %w", err)
	}
	defer rows.Close()

	items := make([]LogView, 0)
	for rows.Next() {
		v, err := scanLogView(rows)
		if err != nil {
			return LogPage{}, err
		}
		items = append(items, v)
	}
	if err := rows.Err(); err != nil {
		return LogPage{}, fmt.Errorf("读取审计记录: %w", err)
	}
	return LogPage{Items: items, Total: total}, nil
}

// scanLogView 从查询行扫描一条审计展示记录
func scanLogView(rows pgx.Rows) (LogView, error) {
	var (
		v      LogView
		detail []byte
		prev   []byte
		hash   []byte
	)
	if err := rows.Scan(&v.ID, &v.TS, &v.ActorID, &v.ActorUsername, &v.Action,
		&v.TargetType, &v.TargetID, &detail, &prev, &hash); err != nil {
		return LogView{}, fmt.Errorf("扫描审计记录: %w", err)
	}
	if len(detail) == 0 {
		v.Detail = json.RawMessage("{}")
	} else {
		v.Detail = json.RawMessage(detail)
	}
	v.PrevHash = hex.EncodeToString(prev)
	v.Hash = hex.EncodeToString(hash)
	return v, nil
}

// StartExport 记录导出快照上界并写入 audit.export 审计；审计写入失败返回错误
func (s *Service) StartExport(ctx context.Context, actor *uuid.UUID, f QueryFilter, format string) (upToID int64, err error) {
	if s == nil || s.pool == nil {
		return 0, fmt.Errorf("审计服务不可用")
	}
	if !validExportFormat(format) {
		return 0, fmt.Errorf("不支持的导出格式: %s", format)
	}
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(id), 0) FROM audit_logs`).Scan(&upToID); err != nil {
		return 0, fmt.Errorf("查询审计快照上界: %w", err)
	}

	detail := map[string]any{"format": format, "up_to_id": upToID}
	if f.From != nil {
		detail["from"] = f.From.UTC().Format(time.RFC3339Nano)
	}
	if f.To != nil {
		detail["to"] = f.To.UTC().Format(time.RFC3339Nano)
	}
	if f.Actor != "" {
		detail["actor"] = f.Actor
	}
	if f.HostID != nil {
		detail["host_id"] = f.HostID.String()
	}
	if f.Action != "" {
		detail["action"] = f.Action
	}
	if f.TargetType != "" {
		detail["target_type"] = f.TargetType
	}
	if f.TargetID != "" {
		detail["target_id"] = f.TargetID
	}
	if err := s.Log(ctx, Entry{
		ActorID:    actor,
		Action:     "audit.export",
		TargetType: "audit",
		TargetID:   "",
		Detail:     detail,
	}); err != nil {
		return 0, err
	}
	return upToID, nil
}

// WriteExport 仅导出 id <= upToID 且满足过滤条件的审计记录，按 id ASC 流式写出
func (s *Service) WriteExport(ctx context.Context, f QueryFilter, format string, upToID int64, w io.Writer) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("审计服务不可用")
	}
	if !validExportFormat(format) {
		return fmt.Errorf("不支持的导出格式: %s", format)
	}

	where, args := buildFilterSQL(f)
	if where == "" {
		where = " WHERE "
	} else {
		where += " AND "
	}
	args = append(args, upToID)
	where += fmt.Sprintf("a.id <= $%d", len(args))

	rows, err := s.pool.Query(ctx,
		`SELECT a.id, a.ts, a.actor_id, COALESCE(u.username, ''), a.action, a.target_type, a.target_id,
		        a.detail, a.prev_hash, a.hash
		 FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_id`+where+` ORDER BY a.id ASC`,
		args...)
	if err != nil {
		return fmt.Errorf("查询导出审计记录: %w", err)
	}
	defer rows.Close()

	if format == "csv" {
		cw := csv.NewWriter(w)
		if err := cw.Write([]string{"id", "ts", "actor_id", "actor_username", "action",
			"target_type", "target_id", "detail", "prev_hash", "hash"}); err != nil {
			return fmt.Errorf("写入 CSV 表头: %w", err)
		}
		for rows.Next() {
			v, err := scanLogView(rows)
			if err != nil {
				return err
			}
			if err := cw.Write(logViewCSVRow(v)); err != nil {
				return fmt.Errorf("写入 CSV 行: %w", err)
			}
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("读取导出审计记录: %w", err)
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			return fmt.Errorf("刷新 CSV 输出: %w", err)
		}
		return nil
	}

	// JSONL：每行一个 LogView JSON
	for rows.Next() {
		v, err := scanLogView(rows)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("序列化导出记录: %w", err)
		}
		raw = append(raw, '\n')
		if _, err := w.Write(raw); err != nil {
			return fmt.Errorf("写入 JSONL 行: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("读取导出审计记录: %w", err)
	}
	return nil
}

// logViewCSVRow 把一条审计记录转换为 CSV 字段序列
func logViewCSVRow(v LogView) []string {
	actorID := ""
	if v.ActorID != nil {
		actorID = v.ActorID.String()
	}
	return []string{
		fmt.Sprintf("%d", v.ID),
		v.TS.UTC().Format(time.RFC3339Nano),
		actorID,
		v.ActorUsername,
		v.Action,
		v.TargetType,
		v.TargetID,
		string(v.Detail),
		v.PrevHash,
		v.Hash,
	}
}
