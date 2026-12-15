// 文件名: service.go
// 描述: 批量任务创建服务：请求校验、目标展开、逐台账户解析授权与审计
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/nodepkg"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// ErrInvalid 任务创建入参校验失败
var ErrInvalid = errors.New("参数不合法")

// ErrForbidden 用户无权查看任务
var ErrForbidden = errors.New("无权查看任务")

// 任务创建相关限制
const (
	maxFileBytes               = 200 << 20
	maxCommandBytes            = 64 << 10
	defaultTimeoutSeconds      = 300
	defaultBatchSize           = 10
	defaultConcurrency         = 10
	maxConcurrency             = 50
	auditSummaryRunes          = 120
	defaultBackupRetentionDays = 7
)

// PeerSource 节点隧道连接查询，保留给调度执行阶段使用
type PeerSource interface {
	Peer(nodeID uuid.UUID) (*tunnel.Peer, bool)
}

// TargetSpec 目标选择，host_ids/domain_id/tag/node_id 四选一
type TargetSpec struct {
	HostIDs  []uuid.UUID `json:"host_ids"`
	DomainID string      `json:"domain_id"`
	Tag      string      `json:"tag"`
	NodeID   string      `json:"node_id"`
}

// CreateRequest 创建任务请求体
type CreateRequest struct {
	Kind         string            `json:"kind"` // command | deploy
	Target       TargetSpec        `json:"target"`
	Command      string            `json:"command"`
	ScriptB64    string            `json:"script_b64"`
	Files        []tunnel.FileSpec `json:"files"`
	Backup       bool              `json:"backup"`
	AccountAlias string            `json:"account_alias"`
	Strategy     Strategy          `json:"strategy"`
}

// NodePackageLookup 升级包元信息查询接口，*nodepkg.Store 满足
type NodePackageLookup interface {
	Get(ctx context.Context, id uuid.UUID) (nodepkg.Package, error)
}

// Service 任务创建服务
type Service struct {
	store    *Store
	inv      inventory.Store
	peers    PeerSource
	packages NodePackageLookup
	auditor  *audit.Service
	// BackupRetentionDays 节点备份保留天数，中心据此拒绝过期回滚；零值按 7 天
	BackupRetentionDays int
}

// backupRetentionDays 返回生效的备份保留天数
func (s *Service) backupRetentionDays() int {
	if s.BackupRetentionDays <= 0 {
		return defaultBackupRetentionDays
	}
	return s.BackupRetentionDays
}

// NewService 构造任务创建服务；auditor 用于 fail-closed 写入 task.create
func NewService(store *Store, inv inventory.Store, peers PeerSource, packages NodePackageLookup, auditor *audit.Service) *Service {
	return &Service{store: store, inv: inv, peers: peers, packages: packages, auditor: auditor}
}

// upgradeTaskContent 节点升级任务 content 的存储结构，与调度器解析一致
type upgradeTaskContent struct {
	PackageID    string `json:"package_id"`
	Version      string `json:"version"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	DownloadPath string `json:"download_path"`
}

// CreateNodeUpgrade 创建节点升级任务：仅平台管理员，校验升级包与目标节点后写审计并落库
func (s *Service) CreateNodeUpgrade(ctx context.Context, user auth.User, packageID uuid.UUID, nodeIDs []uuid.UUID) (Task, error) {
	if !user.IsPlatformAdmin {
		return Task{}, ErrForbidden
	}
	if len(nodeIDs) == 0 {
		return Task{}, fmt.Errorf("%w: 至少选择一个节点", ErrInvalid)
	}
	// 去重并保持输入顺序
	seen := make(map[uuid.UUID]bool, len(nodeIDs))
	unique := make([]uuid.UUID, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	if s.packages == nil {
		return Task{}, fmt.Errorf("升级包存储未配置")
	}
	pkg, err := s.packages.Get(ctx, packageID)
	if errors.Is(err, nodepkg.ErrNotFound) {
		return Task{}, fmt.Errorf("%w: 升级包不存在", ErrInvalid)
	}
	if err != nil {
		return Task{}, fmt.Errorf("查询升级包: %w", err)
	}
	nodes, err := s.inv.ListNodes(ctx, uuid.Nil)
	if err != nil {
		return Task{}, fmt.Errorf("查询节点列表: %w", err)
	}
	byID := make(map[uuid.UUID]inventory.Node, len(nodes))
	for _, node := range nodes {
		byID[node.ID] = node
	}
	for _, id := range unique {
		node, ok := byID[id]
		if !ok {
			return Task{}, fmt.Errorf("%w: 节点不存在: %s", ErrInvalid, id)
		}
		if node.Status == "disabled" {
			return Task{}, fmt.Errorf("%w: 节点已禁用: %s", ErrInvalid, id)
		}
	}

	taskID := uuid.New()
	targets := make([]Target, 0, len(unique))
	for _, id := range unique {
		targets = append(targets, Target{
			TaskID:     taskID,
			TargetID:   id,
			NodeID:     id,
			TargetType: "node",
			Status:     "pending",
		})
	}
	content, err := json.Marshal(upgradeTaskContent{
		PackageID:    pkg.ID.String(),
		Version:      pkg.Version,
		SHA256:       pkg.SHA256,
		Size:         pkg.Size,
		DownloadPath: "/api/node/packages/" + pkg.ID.String() + "/file",
	})
	if err != nil {
		return Task{}, fmt.Errorf("编码升级任务内容: %w", err)
	}
	t := Task{
		ID:        taskID,
		Kind:      "node_upgrade",
		CreatedBy: user.ID,
		Status:    "pending",
		Content:   content,
		Strategy: Strategy{
			BatchSize:      1,
			Concurrency:    1,
			OnFailure:      "stop",
			TimeoutSeconds: 120,
		},
		CreatedAt: time.Now().UTC(),
	}

	// 审计先于落库并 fail-closed：审计失败直接返回，不创建升级任务
	actorID := user.ID
	if err := s.auditor.Log(ctx, audit.Entry{
		ActorID:    &actorID,
		Action:     "task.create",
		TargetType: "task",
		TargetID:   taskID.String(),
		Detail: map[string]any{
			"kind":    "node_upgrade",
			"targets": len(targets),
			"version": pkg.Version,
		},
	}); err != nil {
		return Task{}, fmt.Errorf("写入任务创建审计: %w", err)
	}
	if err := s.store.Create(ctx, t, targets); err != nil {
		return Task{}, fmt.Errorf("创建升级任务: %w", err)
	}
	return t, nil
}

// Create 校验请求、展开目标并逐台授权，写审计后在同一事务落任务与目标
func (s *Service) Create(ctx context.Context, user auth.User, req CreateRequest) (Task, error) {
	if err := validateCreateRequest(&req); err != nil {
		return Task{}, err
	}
	hosts, err := s.expandTargets(ctx, req.Target)
	if err != nil {
		return Task{}, err
	}

	// 平台管理员短路放行，其余一次性读取授权供逐台判定
	var grants []rbac.Grant
	if !user.IsPlatformAdmin {
		grants, err = s.inv.ListGrantsForUser(ctx, user.ID)
		if err != nil {
			return Task{}, fmt.Errorf("查询用户授权: %w", err)
		}
	}

	taskID := uuid.New()
	targets := make([]Target, 0, len(hosts))
	authorized := 0
	aliasSet := make(map[string]struct{})
	for _, host := range hosts {
		alias, err := s.resolveAccount(ctx, host.ID, req.AccountAlias)
		if err != nil {
			return Task{}, err
		}
		target := Target{
			TaskID:       taskID,
			TargetID:     host.ID,
			NodeID:       host.NodeID,
			TargetType:   "host",
			AccountAlias: alias,
			Status:       "pending",
		}
		if !user.IsPlatformAdmin && !allowed(grants, user.ID, actionForKind(req.Kind), host, alias) {
			target.Status = "unauthorized"
			target.ErrorMessage = "unauthorized"
		} else {
			authorized++
			aliasSet[alias] = struct{}{}
		}
		targets = append(targets, target)
	}

	content, err := encodeContent(req)
	if err != nil {
		return Task{}, fmt.Errorf("编码任务内容: %w", err)
	}
	t := Task{
		ID:        taskID,
		Kind:      req.Kind,
		CreatedBy: user.ID,
		Status:    "pending",
		Content:   content,
		Strategy:  req.Strategy,
		CreatedAt: time.Now().UTC(),
	}

	// 审计先于落库并 fail-closed：审计失败直接返回，不创建任务
	aliases := make([]string, 0, len(aliasSet))
	for alias := range aliasSet {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)
	actorID := user.ID
	if err := s.auditor.Log(ctx, audit.Entry{
		ActorID:    &actorID,
		Action:     "task.create",
		TargetType: "task",
		TargetID:   taskID.String(),
		Detail: map[string]any{
			"kind":            req.Kind,
			"targets":         len(targets),
			"authorized":      authorized,
			"accounts":        aliases,
			"command_summary": commandSummary(req),
		},
	}); err != nil {
		return Task{}, fmt.Errorf("写入任务创建审计: %w", err)
	}

	if err := s.store.Create(ctx, t, targets); err != nil {
		return Task{}, fmt.Errorf("创建任务: %w", err)
	}
	return t, nil
}

// Rollback 基于原 deploy 任务生成回滚子任务：复制有备份目标的清单并按当前授权逐台判定
func (s *Service) Rollback(ctx context.Context, user auth.User, taskID uuid.UUID) (Task, error) {
	orig, err := s.store.Get(ctx, taskID)
	if err != nil {
		return Task{}, err
	}
	origTargets, err := s.store.Targets(ctx, taskID)
	if err != nil {
		return Task{}, fmt.Errorf("查询原任务目标: %w", err)
	}
	canView, err := s.CanView(ctx, user, orig, origTargets)
	if err != nil {
		return Task{}, fmt.Errorf("校验任务可见性: %w", err)
	}
	if !canView {
		return Task{}, ErrForbidden
	}
	if orig.Kind != "deploy" {
		return Task{}, fmt.Errorf("%w: 仅文件分发任务支持回滚", ErrInvalid)
	}

	// 仅保留备份清单非空的目标
	backupTargets := make([]Target, 0, len(origTargets))
	for _, target := range origTargets {
		if len(target.Backup) == 0 {
			continue
		}
		var entries []tunnel.BackupEntry
		if err := json.Unmarshal(target.Backup, &entries); err != nil {
			return Task{}, fmt.Errorf("解析目标备份清单: %w", err)
		}
		if len(entries) > 0 {
			backupTargets = append(backupTargets, target)
		}
	}
	if len(backupTargets) == 0 {
		return Task{}, fmt.Errorf("%w: 没有可回滚的备份", ErrInvalid)
	}

	now := time.Now().UTC()
	retention := time.Duration(s.backupRetentionDays()) * 24 * time.Hour
	for _, target := range backupTargets {
		ref := target.FinishedAt
		if ref == nil {
			ref = orig.FinishedAt
		}
		if ref == nil {
			ref = &orig.CreatedAt
		}
		if now.Sub(*ref) > retention {
			return Task{}, fmt.Errorf("%w: 备份已过期", ErrInvalid)
		}
	}

	var grants []rbac.Grant
	if !user.IsPlatformAdmin {
		grants, err = s.inv.ListGrantsForUser(ctx, user.ID)
		if err != nil {
			return Task{}, fmt.Errorf("查询用户授权: %w", err)
		}
	}

	newTaskID := uuid.New()
	targets := make([]Target, 0, len(backupTargets))
	authorized := 0
	for _, origTarget := range backupTargets {
		host, err := s.inv.GetHost(ctx, origTarget.TargetID)
		if err != nil {
			return Task{}, fmt.Errorf("查询目标主机: %w", err)
		}
		if host.ArchivedAt != nil {
			return Task{}, fmt.Errorf("%w: 主机已归档: %s", ErrInvalid, host.ID)
		}
		target := Target{
			TaskID:       newTaskID,
			TargetID:     host.ID,
			NodeID:       origTarget.NodeID,
			TargetType:   "host",
			AccountAlias: origTarget.AccountAlias,
			Status:       "pending",
			Backup:       append([]byte(nil), origTarget.Backup...),
		}
		if !user.IsPlatformAdmin && !allowed(grants, user.ID, rbac.ActionDeployRun, host, target.AccountAlias) {
			target.Status = "unauthorized"
			target.ErrorMessage = "unauthorized"
		} else {
			authorized++
		}
		targets = append(targets, target)
	}

	content, err := json.Marshal(map[string]string{"task_id": orig.ID.String()})
	if err != nil {
		return Task{}, fmt.Errorf("编码回滚任务内容: %w", err)
	}
	parentID := orig.ID
	created := Task{
		ID:        newTaskID,
		Kind:      "rollback",
		CreatedBy: user.ID,
		ParentID:  &parentID,
		Status:    "pending",
		Content:   content,
		Strategy:  orig.Strategy,
		CreatedAt: now,
	}

	// 审计先于落库并 fail-closed：审计失败直接返回，不创建回滚任务
	actorID := user.ID
	if err := s.auditor.Log(ctx, audit.Entry{
		ActorID:    &actorID,
		Action:     "task.rollback",
		TargetType: "task",
		TargetID:   orig.ID.String(),
		Detail: map[string]any{
			"original_task_id": orig.ID.String(),
			"targets":          len(targets),
			"authorized":       authorized,
		},
	}); err != nil {
		return Task{}, fmt.Errorf("写入任务回滚审计: %w", err)
	}

	if err := s.store.Create(ctx, created, targets); err != nil {
		return Task{}, fmt.Errorf("创建回滚任务: %w", err)
	}
	return created, nil
}

// Retry 基于原任务生成重试子任务：仅复制 failed/interrupted 目标并按当前授权重新判定
func (s *Service) Retry(ctx context.Context, user auth.User, taskID uuid.UUID) (Task, error) {
	orig, err := s.store.Get(ctx, taskID)
	if err != nil {
		return Task{}, err
	}
	origTargets, err := s.store.Targets(ctx, taskID)
	if err != nil {
		return Task{}, fmt.Errorf("查询原任务目标: %w", err)
	}
	canView, err := s.CanView(ctx, user, orig, origTargets)
	if err != nil {
		return Task{}, fmt.Errorf("校验任务可见性: %w", err)
	}
	if !canView {
		return Task{}, ErrForbidden
	}
	// 原任务仍在执行时拒绝重试，避免与调度中的原任务重叠执行同一目标
	if orig.Status == "pending" || orig.Status == "running" {
		return Task{}, fmt.Errorf("%w: 任务尚未结束", ErrInvalid)
	}
	// 仅 command/deploy 支持重试；节点升级需专用编排，回滚任务不应再次重试
	if orig.Kind != "command" && orig.Kind != "deploy" {
		return Task{}, fmt.Errorf("%w: 仅 command/deploy 任务支持重试", ErrInvalid)
	}
	failedTargets, err := s.store.FailedTargets(ctx, taskID)
	if err != nil {
		return Task{}, fmt.Errorf("查询失败目标: %w", err)
	}
	if len(failedTargets) == 0 {
		return Task{}, fmt.Errorf("%w: 无可重试目标", ErrInvalid)
	}

	var grants []rbac.Grant
	if !user.IsPlatformAdmin {
		grants, err = s.inv.ListGrantsForUser(ctx, user.ID)
		if err != nil {
			return Task{}, fmt.Errorf("查询用户授权: %w", err)
		}
	}

	newTaskID := uuid.New()
	targets := make([]Target, 0, len(failedTargets))
	authorized := 0
	for _, origTarget := range failedTargets {
		host, err := s.inv.GetHost(ctx, origTarget.TargetID)
		if err != nil {
			return Task{}, fmt.Errorf("查询目标主机: %w", err)
		}
		if host.ArchivedAt != nil {
			return Task{}, fmt.Errorf("%w: 主机已归档: %s", ErrInvalid, host.ID)
		}
		// 与 Create 一致：账户别名不存在时拒绝整个请求，避免生成执行期必然失败的目标
		alias, err := s.resolveAccount(ctx, host.ID, origTarget.AccountAlias)
		if err != nil {
			return Task{}, err
		}
		target := Target{
			TaskID:       newTaskID,
			TargetID:     host.ID,
			NodeID:       origTarget.NodeID,
			TargetType:   "host",
			AccountAlias: alias,
			Status:       "pending",
		}
		if !user.IsPlatformAdmin && !allowed(grants, user.ID, actionForKind(orig.Kind), host, target.AccountAlias) {
			target.Status = "unauthorized"
			target.ErrorMessage = "unauthorized"
		} else {
			authorized++
		}
		targets = append(targets, target)
	}

	parentID := orig.ID
	created := Task{
		ID:        newTaskID,
		Kind:      orig.Kind,
		CreatedBy: user.ID,
		ParentID:  &parentID,
		Status:    "pending",
		Content:   append([]byte(nil), orig.Content...),
		Strategy:  orig.Strategy,
		CreatedAt: time.Now().UTC(),
	}

	// 审计先于落库并 fail-closed：审计失败直接返回，不创建重试任务
	actorID := user.ID
	if err := s.auditor.Log(ctx, audit.Entry{
		ActorID:    &actorID,
		Action:     "task.retry",
		TargetType: "task",
		TargetID:   orig.ID.String(),
		Detail: map[string]any{
			"original_task_id": orig.ID.String(),
			"targets":          len(targets),
			"authorized":       authorized,
		},
	}); err != nil {
		return Task{}, fmt.Errorf("写入任务重试审计: %w", err)
	}

	if err := s.store.Create(ctx, created, targets); err != nil {
		return Task{}, fmt.Errorf("创建重试任务: %w", err)
	}
	return created, nil
}

// Targets 查询任务目标列表
func (s *Service) Targets(ctx context.Context, taskID uuid.UUID) ([]Target, error) {
	return s.store.Targets(ctx, taskID)
}

// CanView 判断用户能否查看任务：创建者、平台管理员或对任一目标主机有 audit:view；
// 无主机目标的节点任务仅创建者、平台管理员或全局 audit:view 可见
func (s *Service) CanView(ctx context.Context, user auth.User, t Task, targets []Target) (bool, error) {
	if user.IsPlatformAdmin || t.CreatedBy == user.ID {
		return true, nil
	}
	var grants []rbac.Grant
	loaded := false
	hasHostTarget := false
	for _, target := range targets {
		if target.TargetType != "host" {
			continue
		}
		hasHostTarget = true
		host, err := s.inv.GetHost(ctx, target.TargetID)
		if errors.Is(err, inventory.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("查询目标主机: %w", err)
		}
		if !loaded {
			grants, err = s.inv.ListGrantsForUser(ctx, user.ID)
			if err != nil {
				return false, fmt.Errorf("查询用户授权: %w", err)
			}
			loaded = true
		}
		if auditAllowed(grants, user.ID, host) {
			return true, nil
		}
	}
	// 无主机目标时只有全局范围 audit:view 能匹配空资源请求
	if !hasHostTarget {
		if !loaded {
			var err error
			grants, err = s.inv.ListGrantsForUser(ctx, user.ID)
			if err != nil {
				return false, fmt.Errorf("查询用户授权: %w", err)
			}
		}
		return rbac.Decide(grants, rbac.Request{UserID: user.ID, Action: rbac.ActionAuditView}).Allowed, nil
	}
	return false, nil
}

// hasAuditViewDeny 判断授权集合中是否存在带 audit:view 的 deny；存在时不能走全局快捷放行，
// 需逐台用 auditAllowed 做 deny 优先判定
func hasAuditViewDeny(grants []rbac.Grant) bool {
	for _, g := range grants {
		if g.Effect != "deny" {
			continue
		}
		for _, action := range g.Actions {
			if action == rbac.ActionAuditView {
				return true
			}
		}
	}
	return false
}

// auditAllowed 判断授权集合中的 audit:view 是否覆盖指定主机
func auditAllowed(grants []rbac.Grant, userID uuid.UUID, host inventory.Host) bool {
	req := rbac.Request{
		UserID: userID,
		Action: rbac.ActionAuditView,
		HostID: host.ID,
		Tags:   host.Tags,
	}
	if host.DomainID != nil {
		req.DomainID = *host.DomainID
	}
	return rbac.Decide(grants, req).Allowed
}

// GetVisible 查询任务与目标并校验查看权限；不存在返回 ErrNotFound，无权返回 ErrForbidden
func (s *Service) GetVisible(ctx context.Context, user auth.User, taskID uuid.UUID) (Task, []Target, error) {
	t, err := s.store.Get(ctx, taskID)
	if err != nil {
		return Task{}, nil, err
	}
	targets, err := s.store.Targets(ctx, taskID)
	if err != nil {
		return Task{}, nil, err
	}
	ok, err := s.CanView(ctx, user, t, targets)
	if err != nil {
		return Task{}, nil, err
	}
	if !ok {
		return Task{}, nil, ErrForbidden
	}
	return t, targets, nil
}

// ListVisible 分页查询当前用户可见的任务：可见性在 SQL 中先于分页过滤
func (s *Service) ListVisible(ctx context.Context, user auth.User, limit, offset int) ([]Task, error) {
	filter := VisibleTaskFilter{UserID: user.ID, Limit: limit, Offset: offset}
	if user.IsPlatformAdmin {
		filter.Global = true
		return s.store.ListVisible(ctx, filter)
	}
	// 一次读取用户授权，先判定全局（平台级）audit:view，deny 优先
	grants, err := s.inv.ListGrantsForUser(ctx, user.ID)
	if err != nil {
		return nil, fmt.Errorf("查询用户授权: %w", err)
	}
	// 全局放行必须同时不存在任何 audit:view deny：不含资源信息的空请求匹配不到 scoped deny，
	// 若只看它会把被主机/域/标签 deny 的任务也当成全局可见
	filter.Global = rbac.Decide(grants, rbac.Request{
		UserID: user.ID,
		Action: rbac.ActionAuditView,
	}).Allowed && !hasAuditViewDeny(grants)
	if !filter.Global && rbac.HasGrantAction(grants, rbac.ActionAuditView) {
		// 范围授权：逐台复用 rbac.Decide 得到可见主机集合，归档主机也参与以便查看历史任务
		hosts, err := s.inv.ListHosts(ctx, inventory.HostFilter{IncludeArchived: true, Limit: -1})
		if err != nil {
			return nil, fmt.Errorf("查询主机列表: %w", err)
		}
		for _, host := range hosts {
			if auditAllowed(grants, user.ID, host) {
				filter.HostIDs = append(filter.HostIDs, host.ID)
			}
		}
	}
	return s.store.ListVisible(ctx, filter)
}

// Output 查询任务指定目标的输出；任务不存在返回 ErrNotFound，无权返回 ErrForbidden，目标不在任务内返回 ErrNotFound
func (s *Service) Output(ctx context.Context, user auth.User, taskID, targetID uuid.UUID) (Target, error) {
	_, targets, err := s.GetVisible(ctx, user, taskID)
	if err != nil {
		return Target{}, err
	}
	for _, target := range targets {
		if target.TargetID == targetID && target.TargetType == "host" {
			return target, nil
		}
	}
	return Target{}, ErrNotFound
}

// validateCreateRequest 校验请求并填充策略默认值
func validateCreateRequest(req *CreateRequest) error {
	if req.Kind != "command" && req.Kind != "deploy" {
		return fmt.Errorf("%w: kind 只支持 command 或 deploy", ErrInvalid)
	}
	if err := normalizeStrategy(&req.Strategy); err != nil {
		return err
	}
	switch req.Kind {
	case "command":
		hasCommand := req.Command != ""
		hasScript := req.ScriptB64 != ""
		if hasCommand == hasScript {
			return fmt.Errorf("%w: command 与 script_b64 必须恰好指定一个", ErrInvalid)
		}
		if len(req.Command) > maxCommandBytes {
			return fmt.Errorf("%w: command 超过 64 KiB", ErrInvalid)
		}
	case "deploy":
		if len(req.Files) == 0 {
			return fmt.Errorf("%w: deploy 需要至少一个文件", ErrInvalid)
		}
		total := 0
		dests := make(map[string]struct{}, len(req.Files))
		for i := range req.Files {
			f := &req.Files[i]
			// 同一目标路径只允许出现一次，避免备份覆盖顺序导致回滚恢复中间内容
			dest := path.Clean(f.Path)
			if _, dup := dests[dest]; dup {
				return fmt.Errorf("%w: 文件目标路径重复: %s", ErrInvalid, f.Path)
			}
			dests[dest] = struct{}{}
			data, err := base64.StdEncoding.DecodeString(f.DataB64)
			if err != nil {
				return fmt.Errorf("%w: 文件 %q 的 base64 不合法", ErrInvalid, f.Path)
			}
			size := len(data)
			if size > maxFileBytes {
				return fmt.Errorf("%w: 单文件超过 200 MiB", ErrInvalid)
			}
			total += size
			if total > maxFileBytes {
				return fmt.Errorf("%w: 文件总大小超过 200 MiB", ErrInvalid)
			}
			// 未提供 sha256 时按内容计算；提供时统一为小写 64 位十六进制
			sum := strings.ToLower(f.SHA256)
			if sum == "" {
				digest := sha256.Sum256(data)
				sum = hex.EncodeToString(digest[:])
			} else if len(sum) != 64 {
				return fmt.Errorf("%w: 文件 %q 的 sha256 不合法", ErrInvalid, f.Path)
			} else if _, err := hex.DecodeString(sum); err != nil {
				return fmt.Errorf("%w: 文件 %q 的 sha256 不合法", ErrInvalid, f.Path)
			}
			f.SHA256 = sum
		}
	}
	return nil
}

// normalizeStrategy 校验策略并填充默认值
func normalizeStrategy(st *Strategy) error {
	if st.OnFailure != "continue" && st.OnFailure != "stop" {
		return fmt.Errorf("%w: on_failure 只能是 continue 或 stop", ErrInvalid)
	}
	if st.TimeoutSeconds == 0 {
		st.TimeoutSeconds = defaultTimeoutSeconds
	}
	if st.TimeoutSeconds < 1 || st.TimeoutSeconds > 3600 {
		return fmt.Errorf("%w: timeout_seconds 需在 1-3600 之间", ErrInvalid)
	}
	if st.BatchSize == 0 {
		st.BatchSize = defaultBatchSize
	}
	if st.BatchSize < 1 {
		return fmt.Errorf("%w: batch_size 必须大于 0", ErrInvalid)
	}
	if st.Concurrency == 0 {
		st.Concurrency = defaultConcurrency
	}
	if st.Concurrency < 1 || st.Concurrency > maxConcurrency {
		return fmt.Errorf("%w: concurrency 需在 1-50 之间", ErrInvalid)
	}
	return nil
}

// expandTargets 按四选一条件展开目标主机并排除已归档主机
func (s *Service) expandTargets(ctx context.Context, spec TargetSpec) ([]inventory.Host, error) {
	conditions := 0
	if len(spec.HostIDs) > 0 {
		conditions++
	}
	if spec.DomainID != "" {
		conditions++
	}
	if spec.Tag != "" {
		conditions++
	}
	if spec.NodeID != "" {
		conditions++
	}
	if conditions != 1 {
		return nil, fmt.Errorf("%w: 目标条件 host_ids/domain_id/tag/node_id 必须四选一", ErrInvalid)
	}

	var hosts []inventory.Host
	if len(spec.HostIDs) > 0 {
		seen := make(map[uuid.UUID]bool, len(spec.HostIDs))
		for _, id := range spec.HostIDs {
			host, err := s.inv.GetHost(ctx, id)
			if errors.Is(err, inventory.ErrNotFound) {
				return nil, fmt.Errorf("%w: 主机不存在: %s", ErrInvalid, id)
			}
			if err != nil {
				return nil, fmt.Errorf("查询主机: %w", err)
			}
			if host.ArchivedAt != nil {
				return nil, fmt.Errorf("%w: 主机已归档: %s", ErrInvalid, id)
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			hosts = append(hosts, host)
		}
	} else {
		// 全量展开目标主机，不受列表接口默认 100 条分页限制
		filter := inventory.HostFilter{IncludeArchived: false, Limit: -1}
		if spec.DomainID != "" {
			id, err := uuid.Parse(spec.DomainID)
			if err != nil {
				return nil, fmt.Errorf("%w: domain_id 不合法", ErrInvalid)
			}
			filter.DomainID = id
		}
		if spec.NodeID != "" {
			id, err := uuid.Parse(spec.NodeID)
			if err != nil {
				return nil, fmt.Errorf("%w: node_id 不合法", ErrInvalid)
			}
			filter.NodeID = id
		}
		if spec.Tag != "" {
			k, v, ok := strings.Cut(spec.Tag, "=")
			if !ok || k == "" || v == "" {
				return nil, fmt.Errorf("%w: tag 需为 k=v", ErrInvalid)
			}
			filter.Tag = spec.Tag
		}
		listed, err := s.inv.ListHosts(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("展开目标主机: %w", err)
		}
		hosts = listed
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("%w: 目标主机为空", ErrInvalid)
	}
	return hosts, nil
}

// resolveAccount 解析目标账户：指定别名必须存在，未指定时主机必须恰好一个账户
func (s *Service) resolveAccount(ctx context.Context, hostID uuid.UUID, alias string) (string, error) {
	accounts, err := s.inv.ListHostAccounts(ctx, hostID)
	if err != nil {
		return "", fmt.Errorf("查询主机账户: %w", err)
	}
	if alias != "" {
		for _, a := range accounts {
			if a.Alias == alias {
				return alias, nil
			}
		}
		return "", fmt.Errorf("%w: 主机 %s 不存在账户别名 %q", ErrInvalid, hostID, alias)
	}
	if len(accounts) != 1 {
		return "", fmt.Errorf("%w: 主机 %s 需指定账户别名（现有账户数 %d）", ErrInvalid, hostID, len(accounts))
	}
	return accounts[0].Alias, nil
}

// actionForKind 按任务类型选择授权动作
func actionForKind(kind string) rbac.Action {
	if kind == "deploy" {
		return rbac.ActionDeployRun
	}
	return rbac.ActionHostExec
}

// allowed 以主机范围、标签与账户别名做 rbac 判定
func allowed(grants []rbac.Grant, userID uuid.UUID, action rbac.Action, host inventory.Host, alias string) bool {
	req := rbac.Request{
		UserID:       userID,
		Action:       action,
		HostID:       host.ID,
		Tags:         host.Tags,
		AccountAlias: alias,
	}
	if host.DomainID != nil {
		req.DomainID = *host.DomainID
	}
	return rbac.Decide(grants, req).Allowed
}

// encodeContent 按任务类型编码 content jsonb
func encodeContent(req CreateRequest) ([]byte, error) {
	if req.Kind == "command" {
		if req.ScriptB64 != "" {
			return json.Marshal(map[string]any{"script_b64": req.ScriptB64})
		}
		return json.Marshal(map[string]any{"command": req.Command})
	}
	return json.Marshal(map[string]any{"files": req.Files, "backup": req.Backup})
}

// decodedBase64Len 计算标准 base64 字符串解码后的字节数，非法长度返回 false
func decodedBase64Len(s string) (int, bool) {
	if len(s)%4 != 0 {
		return 0, false
	}
	if len(s) == 0 {
		return 0, true
	}
	n := len(s) / 4 * 3
	if strings.HasSuffix(s, "==") {
		n -= 2
	} else if strings.HasSuffix(s, "=") {
		n--
	}
	return n, true
}

// commandSummary 生成审计用摘要：command 前 120 字符，脚本只记 script
func commandSummary(req CreateRequest) string {
	if req.Kind == "command" {
		if req.ScriptB64 != "" {
			return "script"
		}
		return truncateRunes(req.Command, auditSummaryRunes)
	}
	paths := make([]string, 0, len(req.Files))
	for _, f := range req.Files {
		paths = append(paths, f.Path)
	}
	return truncateRunes(fmt.Sprintf("%d files: %s", len(req.Files), strings.Join(paths, ", ")), auditSummaryRunes)
}

// truncateRunes 按字符截断字符串
func truncateRunes(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
