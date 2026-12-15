// 文件名: repo.go
// 描述: inventory 的 PostgreSQL 仓储实现，Host.Tags 以 jsonb 存取
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/rbac"
)

// PGStore 基于 PostgreSQL 的 inventory 存储
type PGStore struct {
	pool *pgxpool.Pool
}

// NewPGStore 构造 PostgreSQL 存储
func NewPGStore(pool *pgxpool.Pool) *PGStore {
	return &PGStore{pool: pool}
}

// ListSites 按名称列出全部站点
func (s *PGStore) ListSites(ctx context.Context) ([]Site, error) {
	rows, err := s.pool.Query(ctx, `select id, name, description from sites order by name`)
	if err != nil {
		return nil, fmt.Errorf("查询站点: %w", err)
	}
	defer rows.Close()

	sites := make([]Site, 0)
	for rows.Next() {
		var site Site
		if err := rows.Scan(&site.ID, &site.Name, &site.Description); err != nil {
			return nil, fmt.Errorf("扫描站点: %w", err)
		}
		sites = append(sites, site)
	}
	return sites, rows.Err()
}

// CreateSite 创建站点
func (s *PGStore) CreateSite(ctx context.Context, name, desc string) (Site, error) {
	site := Site{Name: name, Description: desc}
	err := s.pool.QueryRow(ctx,
		`insert into sites (name, description) values ($1, $2) returning id`, name, desc,
	).Scan(&site.ID)
	if err != nil {
		return Site{}, mapErr("创建站点", err)
	}
	return site, nil
}

// ListNodes 列出节点，siteID 为 uuid.Nil 时不过滤
func (s *PGStore) ListNodes(ctx context.Context, siteID uuid.UUID) ([]Node, error) {
	query := `select id, site_id, name, status, version, last_seen_at from nodes`
	args := []any{}
	if siteID != uuid.Nil {
		query += ` where site_id = $1`
		args = append(args, siteID)
	}
	query += ` order by name`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("查询节点: %w", err)
	}
	defer rows.Close()

	nodes := make([]Node, 0)
	for rows.Next() {
		var node Node
		if err := rows.Scan(&node.ID, &node.SiteID, &node.Name, &node.Status, &node.Version, &node.LastSeenAt); err != nil {
			return nil, fmt.Errorf("扫描节点: %w", err)
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

// NodePublicKey 读取节点的凭据加密公钥 PEM，原样返回库中保存的文本
func (s *PGStore) NodePublicKey(ctx context.Context, nodeID uuid.UUID) (string, error) {
	var pem string
	err := s.pool.QueryRow(ctx, `select enc_public_key from nodes where id = $1`, nodeID).Scan(&pem)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("查询节点公钥: %w", err)
	}
	return pem, nil
}

// CreateNode 在站点下创建节点
func (s *PGStore) CreateNode(ctx context.Context, siteID uuid.UUID, name string) (Node, error) {
	node := Node{SiteID: siteID, Name: name, Status: "pending"}
	err := s.pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, name,
	).Scan(&node.ID)
	if err != nil {
		return Node{}, mapErr("创建节点", err)
	}
	return node, nil
}

// hostColumns 主机查询的公共列，顺序与 scanHost 一致
const hostColumns = `id, node_id, name, address, port, os, domain_id, tags, ssh_host_key, archived_at, created_at, updated_at`

// ListHosts 按节点、业务域、标签与模糊查询筛选主机
func (s *PGStore) ListHosts(ctx context.Context, f HostFilter) ([]Host, error) {
	var where []string
	var args []any
	if f.NodeID != uuid.Nil {
		args = append(args, f.NodeID)
		where = append(where, fmt.Sprintf("node_id = $%d", len(args)))
	}
	if f.DomainID != uuid.Nil {
		args = append(args, f.DomainID)
		where = append(where, fmt.Sprintf("domain_id = $%d", len(args)))
	}
	if f.Tag != "" {
		k, v, _ := splitTag(f.Tag) // 服务层已校验格式
		args = append(args, k, v)
		where = append(where, fmt.Sprintf("tags @> jsonb_build_object($%d::text, $%d::text)", len(args)-1, len(args)))
	}
	if f.Query != "" {
		args = append(args, "%"+f.Query+"%")
		where = append(where, fmt.Sprintf("(name ilike $%d or address ilike $%d)", len(args), len(args)))
	}
	// 默认排除已归档主机，include_archived 时返回全部
	args = append(args, f.IncludeArchived)
	where = append(where, fmt.Sprintf("($%d::bool or archived_at is null)", len(args)))

	query := `select ` + hostColumns + ` from hosts`
	if len(where) > 0 {
		query += ` where ` + strings.Join(where, " and ")
	}
	query += ` order by name`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("查询主机: %w", err)
	}
	defer rows.Close()

	hosts := make([]Host, 0)
	for rows.Next() {
		host, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

// GetHost 按 ID 查询主机
func (s *PGStore) GetHost(ctx context.Context, id uuid.UUID) (Host, error) {
	row := s.pool.QueryRow(ctx, `select `+hostColumns+` from hosts where id = $1`, id)
	host, err := scanHost(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	return host, err
}

// GetHostByEndpoint 按 (node_id, address, port) 查询主机
func (s *PGStore) GetHostByEndpoint(ctx context.Context, nodeID uuid.UUID, address string, port int) (Host, error) {
	row := s.pool.QueryRow(ctx,
		`select `+hostColumns+` from hosts where node_id = $1 and address = $2 and port = $3`,
		nodeID, address, port,
	)
	host, err := scanHost(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	return host, err
}

// CreateHost 创建主机，标签以 jsonb 落库；h.ID 为空时由数据库生成
func (s *PGStore) CreateHost(ctx context.Context, h Host) (Host, error) {
	tags, err := encodeTags(h.Tags)
	if err != nil {
		return Host{}, err
	}
	id := h.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	row := s.pool.QueryRow(ctx,
		`insert into hosts (id, node_id, name, address, port, os, domain_id, tags)
		 values ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
		 returning `+hostColumns,
		id, h.NodeID, h.Name, h.Address, h.Port, h.OS, h.DomainID, tags,
	)
	host, err := scanHost(row)
	if err != nil {
		return Host{}, mapErr("创建主机", err)
	}
	return host, nil
}

// UpdateHost 更新主机元信息
func (s *PGStore) UpdateHost(ctx context.Context, h Host) (Host, error) {
	tags, err := encodeTags(h.Tags)
	if err != nil {
		return Host{}, err
	}
	row := s.pool.QueryRow(ctx,
		`update hosts set node_id = $2, name = $3, address = $4, port = $5, os = $6,
		        domain_id = $7, tags = $8::jsonb, updated_at = now()
		 where id = $1
		 returning `+hostColumns,
		h.ID, h.NodeID, h.Name, h.Address, h.Port, h.OS, h.DomainID, tags,
	)
	host, err := scanHost(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	if err != nil {
		return Host{}, mapErr("更新主机", err)
	}
	return host, nil
}

// UpsertHost 按 (node_id, address, port) 幂等写入主机，冲突时覆盖名称、系统、业务域与标签
func (s *PGStore) UpsertHost(ctx context.Context, h Host) (Host, error) {
	tags, err := encodeTags(h.Tags)
	if err != nil {
		return Host{}, err
	}
	row := s.pool.QueryRow(ctx,
		`insert into hosts (node_id, name, address, port, os, domain_id, tags)
		 values ($1, $2, $3, $4, $5, $6, $7::jsonb)
		 on conflict (node_id, address, port) do update
		 set name = excluded.name, os = excluded.os, domain_id = excluded.domain_id,
		     tags = excluded.tags, updated_at = now()
		 returning `+hostColumns,
		h.NodeID, h.Name, h.Address, h.Port, h.OS, h.DomainID, tags,
	)
	host, err := scanHost(row)
	if err != nil {
		return Host{}, mapErr("导入主机", err)
	}
	return host, nil
}

// ArchiveHost 归档主机（写 archived_at），不存在时返回 ErrNotFound
func (s *PGStore) ArchiveHost(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `update hosts set archived_at = now(), updated_at = now() where id = $1`, id)
	if err != nil {
		return fmt.Errorf("归档主机: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RestoreHost 恢复已归档主机（清空 archived_at），不存在时返回 ErrNotFound
func (s *PGStore) RestoreHost(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `update hosts set archived_at = null, updated_at = now() where id = $1`, id)
	if err != nil {
		return fmt.Errorf("恢复主机: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetHostKey 设置或清除主机 SSH 主机密钥指纹，不存在时返回 ErrNotFound
func (s *PGStore) SetHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error {
	tag, err := s.pool.Exec(ctx,
		`update hosts set ssh_host_key = $2, updated_at = now() where id = $1`, id, fingerprint)
	if err != nil {
		return fmt.Errorf("设置主机密钥指纹: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PinHostKey 仅在 ssh_host_key 为空时写入指纹（TOFU）；已有值或主机不存在均返回 nil
func (s *PGStore) PinHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error {
	if _, err := s.pool.Exec(ctx,
		`update hosts set ssh_host_key = $2, updated_at = now() where id = $1 and ssh_host_key = ''`,
		id, fingerprint,
	); err != nil {
		return fmt.Errorf("固定主机密钥指纹: %w", err)
	}
	return nil
}

// UpsertHostAccount 写入或覆盖主机账户，凭据只保存密文
func (s *PGStore) UpsertHostAccount(ctx context.Context, a HostAccount) error {
	_, err := s.pool.Exec(ctx,
		`insert into host_accounts (host_id, alias, username, auth_type, credential_ciphertext)
		 values ($1, $2, $3, $4, $5)
		 on conflict (host_id, alias) do update
		 set username = excluded.username, auth_type = excluded.auth_type,
		     credential_ciphertext = excluded.credential_ciphertext, updated_at = now()`,
		a.HostID, a.Alias, a.Username, a.AuthType, a.CredentialCiphertext,
	)
	if err != nil {
		return mapErr("写入主机账户", err)
	}
	return nil
}

// GetHostAccount 按别名查询主机账户，返回凭据密文供节点解密；调用方不得记录密文
func (s *PGStore) GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (HostAccount, error) {
	var a HostAccount
	err := s.pool.QueryRow(ctx,
		`select host_id, alias, username, auth_type, credential_ciphertext, updated_at
		 from host_accounts where host_id = $1 and alias = $2`, hostID, alias,
	).Scan(&a.HostID, &a.Alias, &a.Username, &a.AuthType, &a.CredentialCiphertext, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostAccount{}, ErrNotFound
	}
	if err != nil {
		return HostAccount{}, fmt.Errorf("查询主机账户: %w", err)
	}
	return a, nil
}

// ListHostAccounts 列出主机账户
func (s *PGStore) ListHostAccounts(ctx context.Context, hostID uuid.UUID) ([]HostAccount, error) {
	rows, err := s.pool.Query(ctx,
		`select host_id, alias, username, auth_type, updated_at
		 from host_accounts where host_id = $1 order by alias`, hostID,
	)
	if err != nil {
		return nil, fmt.Errorf("查询主机账户: %w", err)
	}
	defer rows.Close()

	accounts := make([]HostAccount, 0)
	for rows.Next() {
		var a HostAccount
		if err := rows.Scan(&a.HostID, &a.Alias, &a.Username, &a.AuthType, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("扫描主机账户: %w", err)
		}
		accounts = append(accounts, a)
	}
	return accounts, rows.Err()
}

// ListDomains 按名称列出全部业务域
func (s *PGStore) ListDomains(ctx context.Context) ([]Domain, error) {
	rows, err := s.pool.Query(ctx, `select id, name, site_id from business_domains order by name`)
	if err != nil {
		return nil, fmt.Errorf("查询业务域: %w", err)
	}
	defer rows.Close()

	domains := make([]Domain, 0)
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.Name, &d.SiteID); err != nil {
			return nil, fmt.Errorf("扫描业务域: %w", err)
		}
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

// CreateDomain 创建业务域
func (s *PGStore) CreateDomain(ctx context.Context, name string, siteID *uuid.UUID) (Domain, error) {
	d := Domain{Name: name, SiteID: siteID}
	err := s.pool.QueryRow(ctx,
		`insert into business_domains (name, site_id) values ($1, $2) returning id`, name, siteID,
	).Scan(&d.ID)
	if err != nil {
		return Domain{}, mapErr("创建业务域", err)
	}
	return d, nil
}

// ListGrantsForUser 列出用户的授权记录
func (s *PGStore) ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error) {
	rows, err := s.pool.Query(ctx,
		`select id, subject_id, actions, scope_type, scope_ids, scope_tags, account_alias, effect
		 from grants where subject_id = $1 order by created_at`, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("查询授权: %w", err)
	}
	defer rows.Close()

	grants := make([]rbac.Grant, 0)
	for rows.Next() {
		var (
			g         rbac.Grant
			actions   []string
			scopeTags []byte
		)
		if err := rows.Scan(&g.ID, &g.SubjectID, &actions, &g.ScopeType,
			&g.ScopeIDs, &scopeTags, &g.AccountAlias, &g.Effect); err != nil {
			return nil, fmt.Errorf("扫描授权: %w", err)
		}
		g.Actions = make([]rbac.Action, 0, len(actions))
		for _, a := range actions {
			g.Actions = append(g.Actions, rbac.Action(a))
		}
		if err := decodeTags(scopeTags, &g.ScopeTags); err != nil {
			return nil, err
		}
		grants = append(grants, g)
	}
	return grants, rows.Err()
}

// CreateGrant 创建授权记录
func (s *PGStore) CreateGrant(ctx context.Context, g rbac.Grant) (rbac.Grant, error) {
	actions := make([]string, 0, len(g.Actions))
	for _, a := range g.Actions {
		actions = append(actions, string(a))
	}
	scopeIDs := g.ScopeIDs
	if scopeIDs == nil {
		scopeIDs = []uuid.UUID{}
	}
	tags, err := encodeTags(g.ScopeTags)
	if err != nil {
		return rbac.Grant{}, err
	}
	id := g.ID
	if id == uuid.Nil {
		id = uuid.New()
	}

	created := g
	err = s.pool.QueryRow(ctx,
		`insert into grants (id, subject_id, actions, scope_type, scope_ids, scope_tags, account_alias, effect)
		 values ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
		 returning id`,
		id, g.SubjectID, actions, g.ScopeType, scopeIDs, tags, g.AccountAlias, g.Effect,
	).Scan(&created.ID)
	if err != nil {
		return rbac.Grant{}, mapErr("创建授权", err)
	}
	return created, nil
}

// rowScanner pgx.Row 与 pgx.Rows 共用的扫描接口
type rowScanner interface {
	Scan(dest ...any) error
}

// scanHost 扫描主机列并把 jsonb 标签解码为 map
func scanHost(row rowScanner) (Host, error) {
	var (
		h    Host
		tags []byte
	)
	if err := row.Scan(&h.ID, &h.NodeID, &h.Name, &h.Address, &h.Port, &h.OS,
		&h.DomainID, &tags, &h.SSHHostKey, &h.ArchivedAt, &h.CreatedAt, &h.UpdatedAt); err != nil {
		return Host{}, err
	}
	if err := decodeTags(tags, &h.Tags); err != nil {
		return Host{}, err
	}
	return h, nil
}

// encodeTags 把标签编码为 jsonb 文本，nil 视为空对象
func encodeTags(tags map[string]string) (string, error) {
	if tags == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(tags)
	if err != nil {
		return "", fmt.Errorf("%w: 标签编码失败", ErrInvalid)
	}
	return string(raw), nil
}

// decodeTags 把 jsonb 标签解码为 map，保证返回非 nil
func decodeTags(raw []byte, dst *map[string]string) error {
	if len(raw) == 0 {
		*dst = map[string]string{}
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("解码标签: %w", err)
	}
	if *dst == nil {
		*dst = map[string]string{}
	}
	return nil
}

// mapErr 把数据库约束错误映射为领域错误
func mapErr(op string, err error) error {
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
