// 文件名: service.go
// 描述: 监控源服务：参数校验、Token 加解密、审计与手工映射编排
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
)

// SourceInput 监控源管理接口的创建/更新输入；更新时 Token 留空表示保留原密文
type SourceInput struct {
	Name                string
	APIURL              string
	WebURL              string
	Token               string
	SyncIntervalSeconds int
	MetricKeys          map[string]string
}

// Service 监控源管理服务
type Service struct {
	store   *Store
	inv     inventory.Store
	auditor *audit.Service
	key     []byte
}

// NewService 构造监控源服务；key 为空时写操作无法加解密新 Token
func NewService(store *Store, inv inventory.Store, auditor *audit.Service, key []byte) *Service {
	return &Service{store: store, inv: inv, auditor: auditor, key: key}
}

// validateSourceInput 校验并归一化创建/更新输入（不含 Token 是否必填的创建期检查）
func validateSourceInput(in SourceInput) (SourceInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	if out.Name == "" || utf8.RuneCountInString(out.Name) > 100 {
		return SourceInput{}, fmt.Errorf("%w: 名称不能为空且不超过 100 个字符", ErrInvalid)
	}
	out.APIURL = strings.TrimSpace(in.APIURL)
	if err := validateHTTPURL(out.APIURL); err != nil {
		return SourceInput{}, err
	}
	out.WebURL = strings.TrimSpace(in.WebURL)
	if out.WebURL != "" {
		if err := validateHTTPURL(out.WebURL); err != nil {
			return SourceInput{}, err
		}
	}
	if out.SyncIntervalSeconds == 0 {
		out.SyncIntervalSeconds = 60
	}
	if out.SyncIntervalSeconds < 15 || out.SyncIntervalSeconds > 3600 {
		return SourceInput{}, fmt.Errorf("%w: 同步间隔必须在 15 到 3600 秒之间", ErrInvalid)
	}
	out.MetricKeys = make(map[string]string, len(in.MetricKeys))
	for k, v := range in.MetricKeys {
		if !validMetricKey(k) {
			return SourceInput{}, fmt.Errorf("%w: 未知指标 %s", ErrInvalid, k)
		}
		tv := strings.TrimSpace(v)
		if tv == "" || utf8.RuneCountInString(tv) > 200 {
			return SourceInput{}, fmt.Errorf("%w: 指标 %s 的 item key 不能为空且不超过 200 个字符", ErrInvalid, k)
		}
		out.MetricKeys[k] = tv
	}
	return out, nil
}

// validateHTTPURL 校验绝对 http/https URL 且带 host，长度不超过 2000 字符
func validateHTTPURL(raw string) error {
	if utf8.RuneCountInString(raw) > 2000 {
		return fmt.Errorf("%w: URL 不超过 2000 个字符", ErrInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: URL 必须为带 host 的 http/https 绝对地址", ErrInvalid)
	}
	return nil
}

// validMetricKey 判断指标 key 是否属于 OrderedMetrics 白名单
func validMetricKey(key string) bool {
	for _, m := range OrderedMetrics {
		if key == m {
			return true
		}
	}
	return false
}

// metricKeysEqual 比较两份指标覆盖 map，nil 与空 map 视为相等
func metricKeysEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// toSourceView 显式组装管理视图，确保不携带 Token 密文
func toSourceView(s Source) SourceView {
	keys := s.MetricKeys
	if keys == nil {
		keys = map[string]string{}
	}
	return SourceView{
		ID:                  s.ID,
		Name:                s.Name,
		APIURL:              s.APIURL,
		WebURL:              s.WebURL,
		SyncIntervalSeconds: s.SyncIntervalSeconds,
		MetricKeys:          keys,
		TokenSet:            len(s.TokenCiphertext) > 0,
		Status:              s.Status(),
		LastAttemptAt:       s.LastAttemptAt,
		LastSuccessAt:       s.LastSuccessAt,
		LastError:           s.LastError,
		HostCount:           s.HostCount,
		MappedCount:         s.MappedCount,
	}
}

// CreateSource 校验输入、加密 Token 并在同一事务中落库与写 monitor.source.create 审计
func (s *Service) CreateSource(ctx context.Context, actor *uuid.UUID, in SourceInput) (SourceView, error) {
	norm, err := validateSourceInput(in)
	if err != nil {
		return SourceView{}, err
	}
	if strings.TrimSpace(in.Token) == "" {
		return SourceView{}, fmt.Errorf("%w: Token 不能为空", ErrInvalid)
	}
	if len(s.key) == 0 {
		return SourceView{}, ErrNoSecretKey
	}
	cipher, err := SealToken(s.key, in.Token)
	if err != nil {
		return SourceView{}, err
	}
	src := Source{
		Name:                norm.Name,
		APIURL:              norm.APIURL,
		WebURL:              norm.WebURL,
		TokenCiphertext:     cipher,
		SyncIntervalSeconds: norm.SyncIntervalSeconds,
		MetricKeys:          norm.MetricKeys,
	}
	created, err := s.store.CreateSource(ctx, src, func(ctx context.Context, tx pgx.Tx, out Source) error {
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "monitor.source.create",
			TargetType: "monitor_source",
			TargetID:   out.ID.String(),
			Detail: map[string]any{
				"id":      out.ID.String(),
				"name":    out.Name,
				"api_url": out.APIURL,
			},
		})
	})
	if err != nil {
		return SourceView{}, err
	}
	return toSourceView(created), nil
}

// UpdateSource 全量替换源可编辑字段（Token 留空保留旧密文），刷新同步时间并写变更字段名审计；
// Token 密文合并与变更字段计算都在存储层事务内完成，避免并发更新覆盖新 Token
func (s *Service) UpdateSource(ctx context.Context, actor *uuid.UUID, id uuid.UUID, in SourceInput) (SourceView, error) {
	norm, err := validateSourceInput(in)
	if err != nil {
		return SourceView{}, err
	}

	tokenChanged := strings.TrimSpace(in.Token) != ""
	var cipher []byte
	if tokenChanged {
		if len(s.key) == 0 {
			return SourceView{}, ErrNoSecretKey
		}
		cipher, err = SealToken(s.key, in.Token)
		if err != nil {
			return SourceView{}, err
		}
	}
	src := Source{
		ID:                  id,
		Name:                norm.Name,
		APIURL:              norm.APIURL,
		WebURL:              norm.WebURL,
		TokenCiphertext:     cipher, // nil 表示保留事务内锁定的当前密文
		SyncIntervalSeconds: norm.SyncIntervalSeconds,
		MetricKeys:          norm.MetricKeys,
	}

	updated, err := s.store.UpdateSource(ctx, src, func(ctx context.Context, tx pgx.Tx, old, out Source) error {
		changed := make([]string, 0, 6)
		if old.Name != out.Name {
			changed = append(changed, "name")
		}
		if old.APIURL != out.APIURL {
			changed = append(changed, "api_url")
		}
		if old.WebURL != out.WebURL {
			changed = append(changed, "web_url")
		}
		if old.SyncIntervalSeconds != out.SyncIntervalSeconds {
			changed = append(changed, "sync_interval_seconds")
		}
		if !metricKeysEqual(old.MetricKeys, out.MetricKeys) {
			changed = append(changed, "metric_keys")
		}
		if tokenChanged {
			changed = append(changed, "token")
		}
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "monitor.source.update",
			TargetType: "monitor_source",
			TargetID:   out.ID.String(),
			Detail:     map[string]any{"changed": changed},
		})
	})
	if err != nil {
		return SourceView{}, err
	}
	return toSourceView(updated), nil
}

// DeleteSource 删除监控源并级联快照，写 monitor.source.delete 审计（失败即回滚）
func (s *Service) DeleteSource(ctx context.Context, actor *uuid.UUID, id uuid.UUID) error {
	return s.store.DeleteSource(ctx, id, func(ctx context.Context, tx pgx.Tx, old Source) error {
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "monitor.source.delete",
			TargetType: "monitor_source",
			TargetID:   old.ID.String(),
			Detail: map[string]any{
				"id":      old.ID.String(),
				"name":    old.Name,
				"api_url": old.APIURL,
			},
		})
	})
}

// ListSources 列出全部监控源管理视图，不含 Token 密文
func (s *Service) ListSources(ctx context.Context) ([]SourceView, error) {
	sources, err := s.store.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SourceView, 0, len(sources))
	for _, src := range sources {
		out = append(out, toSourceView(src))
	}
	return out, nil
}

// RequestSync 置源 next_sync_at=now() 触发下一轮立即拉取，不写审计
func (s *Service) RequestSync(ctx context.Context, id uuid.UUID) error {
	return s.store.RequestSync(ctx, id)
}

// ListSourceOptions 列出告警页来源筛选选项；要求平台管理员或持有 monitor:view allow 授权
func (s *Service) ListSourceOptions(ctx context.Context, user auth.User) ([]SourceOption, error) {
	if !user.IsPlatformAdmin {
		if s.inv == nil {
			return nil, ErrForbidden
		}
		grants, err := s.inv.ListGrantsForUser(ctx, user.ID)
		if err != nil {
			return nil, fmt.Errorf("查询用户授权: %w", err)
		}
		if !rbac.HasGrantAction(grants, rbac.ActionMonitorView) {
			return nil, ErrForbidden
		}
	}
	opts, err := s.store.ListSourceOptions(ctx)
	if err != nil {
		return nil, err
	}
	if opts == nil {
		opts = make([]SourceOption, 0)
	}
	return opts, nil
}

// ListSourceHosts 列出监控源下的 Zabbix 主机与映射信息，q 长度不超过 200 字符
func (s *Service) ListSourceHosts(ctx context.Context, sourceID uuid.UUID, f SourceHostFilter) (SourceHostPage, error) {
	if utf8.RuneCountInString(f.Query) > 200 {
		return SourceHostPage{}, fmt.Errorf("%w: q 不超过 200 个字符", ErrInvalid)
	}
	return s.store.ListSourceHosts(ctx, sourceID, f)
}

// mappingHostID 把可空主机 ID 转为审计 detail 中的字符串或 null
func mappingHostID(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}

// SetMapping 设置单台 Zabbix 主机映射并写 monitor.mapping.update 审计（失败即回滚）
func (s *Service) SetMapping(ctx context.Context, actor *uuid.UUID, sourceID uuid.UUID, zhostID string, req MappingRequest) (SourceHost, error) {
	return s.store.SetMapping(ctx, sourceID, zhostID, req,
		func(ctx context.Context, tx pgx.Tx, old, updated SourceHost) error {
			return s.auditor.LogTx(ctx, tx, audit.Entry{
				ActorID:    actor,
				Action:     "monitor.mapping.update",
				TargetType: "monitor_source",
				TargetID:   sourceID.String(),
				Detail: map[string]any{
					"source_id":     sourceID.String(),
					"zabbix_hostid": zhostID,
					"zabbix_name":   updated.Name,
					"old_host_id":   mappingHostID(old.HostID),
					"new_host_id":   mappingHostID(updated.HostID),
					"mode":          req.Mode,
				},
			})
		})
}

// hasMonitorViewDeny 判断授权集合中是否存在任意带 monitor:view 的 deny（不限范围）
func hasMonitorViewDeny(grants []rbac.Grant) bool {
	for _, g := range grants {
		if g.Effect != "deny" {
			continue
		}
		for _, action := range g.Actions {
			if action == rbac.ActionMonitorView {
				return true
			}
		}
	}
	return false
}

// monitorVisibility 计算当前用户对监控视图的可见范围：
// 平台管理员或全局 monitor:view allow 且无任何 monitor:view deny 时返回 global=true；
// 否则逐台判定全部主机（含已归档）返回可见主机 ID 集合
func (s *Service) monitorVisibility(ctx context.Context, user auth.User) (global bool, hostIDs []uuid.UUID, err error) {
	if user.IsPlatformAdmin {
		return true, nil, nil
	}
	grants, err := s.inv.ListGrantsForUser(ctx, user.ID)
	if err != nil {
		return false, nil, fmt.Errorf("查询用户授权: %w", err)
	}
	if rbac.Decide(grants, rbac.Request{UserID: user.ID, Action: rbac.ActionMonitorView}).Allowed &&
		!hasMonitorViewDeny(grants) {
		return true, nil, nil
	}
	hosts, err := s.inv.ListHosts(ctx, inventory.HostFilter{IncludeArchived: true, Limit: -1})
	if err != nil {
		return false, nil, fmt.Errorf("查询主机列表: %w", err)
	}
	ids := make([]uuid.UUID, 0)
	for _, host := range hosts {
		req := rbac.Request{
			UserID: user.ID,
			Action: rbac.ActionMonitorView,
			HostID: host.ID,
			Tags:   host.Tags,
		}
		if host.DomainID != nil {
			req.DomainID = *host.DomainID
		}
		if rbac.Decide(grants, req).Allowed {
			ids = append(ids, host.ID)
		}
	}
	return false, ids, nil
}

// GetHostMonitor 返回主机在各映射监控源上的指标与最近告警视图；
// 主机不存在返回 ErrHostNotFound，无权返回 ErrForbidden，降级源保留旧数据且不暴露 last_error
func (s *Service) GetHostMonitor(ctx context.Context, user auth.User, hostID uuid.UUID) (HostMonitorView, error) {
	host, err := s.inv.GetHost(ctx, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return HostMonitorView{}, ErrHostNotFound
	}
	if err != nil {
		return HostMonitorView{}, fmt.Errorf("查询主机: %w", err)
	}
	if !user.IsPlatformAdmin {
		grants, err := s.inv.ListGrantsForUser(ctx, user.ID)
		if err != nil {
			return HostMonitorView{}, fmt.Errorf("查询用户授权: %w", err)
		}
		req := rbac.Request{
			UserID: user.ID,
			Action: rbac.ActionMonitorView,
			HostID: host.ID,
			Tags:   host.Tags,
		}
		if host.DomainID != nil {
			req.DomainID = *host.DomainID
		}
		if !rbac.Decide(grants, req).Allowed {
			return HostMonitorView{}, ErrForbidden
		}
	}
	sources, err := s.store.HostMonitorRows(ctx, hostID)
	if err != nil {
		return HostMonitorView{}, err
	}
	if sources == nil {
		sources = make([]HostMonitorSource, 0)
	}
	// 告警跳转链接由服务层按源 web_url 生成
	for i := range sources {
		for j := range sources[i].Problems {
			p := &sources[i].Problems[j]
			p.Link = ProblemLink(sources[i].webURL, p.TriggerID, p.EventID)
		}
	}
	return HostMonitorView{Sources: sources}, nil
}

// ListProblems 校验筛选条件并分页查询当前用户可见的全局告警列表；
// 可见性在存储层 SQL 中先于分页过滤，降级源提示不含 last_error
func (s *Service) ListProblems(ctx context.Context, user auth.User, f ProblemFilter) (ProblemPage, error) {
	status := f.Status
	if status == "" {
		status = "problem"
	}
	switch status {
	case "problem", "resolved", "all":
	default:
		return ProblemPage{}, fmt.Errorf("%w: status 仅支持 problem/resolved/all", ErrInvalid)
	}
	if f.Severity != nil && (*f.Severity < 0 || *f.Severity > 5) {
		return ProblemPage{}, fmt.Errorf("%w: severity 必须在 0 到 5 之间", ErrInvalid)
	}
	if utf8.RuneCountInString(f.Query) > 200 {
		return ProblemPage{}, fmt.Errorf("%w: q 不超过 200 个字符", ErrInvalid)
	}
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

	global, hostIDs, err := s.monitorVisibility(ctx, user)
	if err != nil {
		return ProblemPage{}, err
	}
	page, err := s.store.ListProblems(ctx, ProblemQuery{
		Status:         status,
		Severity:       f.Severity,
		SourceID:       f.SourceID,
		DomainID:       f.DomainID,
		HostID:         f.HostID,
		Query:          f.Query,
		Limit:          limit,
		Offset:         offset,
		VisibleHostIDs: hostIDs,
		Global:         global,
	})
	if err != nil {
		return ProblemPage{}, err
	}
	degraded, err := s.store.DegradedSources(ctx)
	if err != nil {
		return ProblemPage{}, err
	}
	page.DegradedSources = degraded
	if page.Items == nil {
		page.Items = make([]SourceProblem, 0)
	}
	return page, nil
}
