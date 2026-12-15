// 文件名: service.go
// 描述: 批量任务创建服务：请求校验、目标展开、逐台账户解析授权与审计
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/auth"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/rbac"
	"github.com/coreops/coreops/internal/tunnel"
)

// ErrInvalid 任务创建入参校验失败
var ErrInvalid = errors.New("参数不合法")

// 任务创建相关限制
const (
	maxFileBytes          = 200 << 20
	maxCommandBytes       = 64 << 10
	defaultTimeoutSeconds = 300
	defaultBatchSize      = 10
	defaultConcurrency    = 10
	maxConcurrency        = 50
	auditSummaryRunes     = 120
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

// Service 任务创建服务
type Service struct {
	store   *Store
	inv     inventory.Store
	peers   PeerSource
	auditor *audit.Service
}

// NewService 构造任务创建服务；auditor 用于 fail-closed 写入 task.create
func NewService(store *Store, inv inventory.Store, peers PeerSource, auditor *audit.Service) *Service {
	return &Service{store: store, inv: inv, peers: peers, auditor: auditor}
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

// Targets 查询任务目标列表
func (s *Service) Targets(ctx context.Context, taskID uuid.UUID) ([]Target, error) {
	return s.store.Targets(ctx, taskID)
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
		for _, f := range req.Files {
			size, ok := decodedBase64Len(f.DataB64)
			if !ok {
				return fmt.Errorf("%w: 文件 %q 的 base64 不合法", ErrInvalid, f.Path)
			}
			if size > maxFileBytes {
				return fmt.Errorf("%w: 单文件超过 200 MiB", ErrInvalid)
			}
			total += size
			if total > maxFileBytes {
				return fmt.Errorf("%w: 文件总大小超过 200 MiB", ErrInvalid)
			}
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
		filter := inventory.HostFilter{IncludeArchived: false}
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
