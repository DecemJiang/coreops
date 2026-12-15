// 文件名: scheduler.go
// 描述: 批量任务调度器：轮询待执行任务，按节点分组分批并发下发并汇总终态
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/inventory"
	"github.com/coreops/coreops/internal/tunnel"
)

// 调度器默认配置
const (
	defaultPollInterval    = 2 * time.Second
	defaultMaxInflight     = 50
	defaultDispatchSlack   = 10 * time.Second
	defaultUpgradePoll     = 2 * time.Second
	defaultUpgradeTimeout  = 120 * time.Second
	upgradeDispatchTimeout = 120 * time.Second
	defaultTaskRetention   = 180
	taskCleanupInterval    = 24 * time.Hour
)

// upgradeTimeoutMessage 升级轮询超时错误文案
const upgradeTimeoutMessage = "节点未在新版本上线，可能需要人工回滚"

// SchedulerConfig 调度器配置；零值字段使用默认值
type SchedulerConfig struct {
	Poll           time.Duration // 轮询间隔，默认 2s
	MaxConcurrency int           // 全局在途下发上限，默认 50
	DispatchSlack  time.Duration // 加在单台超时上的等待余量，默认 10s
	UpgradePoll    time.Duration // 升级后轮询节点版本的间隔，默认 2s
	UpgradeTimeout time.Duration // 升级后等待节点以新版本上线的总超时，默认 120s
	// TaskRetentionDays 任务与输出保留天数，<=0 时按 180 处理
	TaskRetentionDays int
}

// NodeVersionSource 节点版本与状态查询接口，*nodes.Registry 满足
type NodeVersionSource interface {
	NodeVersion(ctx context.Context, id uuid.UUID) (version, status string, err error)
}

// SchedulerInventory 调度器需要的主机、账户查询与指纹写回能力
type SchedulerInventory interface {
	// GetHost 按 ID 查询主机
	GetHost(ctx context.Context, id uuid.UUID) (inventory.Host, error)
	// GetHostAccount 按别名查询主机账户（含凭据密文）
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (inventory.HostAccount, error)
	// PinHostKey 主机未固定指纹时写入观察值（TOFU）
	PinHostKey(ctx context.Context, hostID uuid.UUID, fingerprint string) error
}

// Scheduler 批量任务调度器
type Scheduler struct {
	store    *Store
	inv      SchedulerInventory
	peers    PeerSource
	versions NodeVersionSource
	auditor  *audit.Service
	cfg      SchedulerConfig

	// sem 全局并发上限信号量
	sem chan struct{}

	// mu 保护 active，避免轮询重复拉起同一任务
	mu     sync.Mutex
	active map[uuid.UUID]bool
}

// NewScheduler 构造调度器并填充默认配置
func NewScheduler(store *Store, inv SchedulerInventory, peers PeerSource, versions NodeVersionSource, auditor *audit.Service, cfg SchedulerConfig) *Scheduler {
	if cfg.Poll <= 0 {
		cfg.Poll = defaultPollInterval
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = defaultMaxInflight
	}
	if cfg.DispatchSlack <= 0 {
		cfg.DispatchSlack = defaultDispatchSlack
	}
	if cfg.UpgradePoll <= 0 {
		cfg.UpgradePoll = defaultUpgradePoll
	}
	if cfg.UpgradeTimeout <= 0 {
		cfg.UpgradeTimeout = defaultUpgradeTimeout
	}
	if cfg.TaskRetentionDays <= 0 {
		cfg.TaskRetentionDays = defaultTaskRetention
	}
	return &Scheduler{
		store:    store,
		inv:      inv,
		peers:    peers,
		versions: versions,
		auditor:  auditor,
		cfg:      cfg,
		sem:      make(chan struct{}, cfg.MaxConcurrency),
		active:   make(map[uuid.UUID]bool),
	}
}

// Run 阻塞运行调度循环：启动时恢复中断任务，之后按配置间隔扫描待执行任务，ctx 取消后退出
func (s *Scheduler) Run(ctx context.Context) {
	// 启动时把上次进程遗留的 running 任务与目标置 interrupted，不自动续跑
	if n, err := s.store.MarkInterrupted(ctx); err != nil {
		log.Printf("调度器启动中断恢复失败: %v", err)
	} else if n > 0 {
		log.Printf("调度器启动中断恢复: %d 个运行中任务置为 interrupted", n)
	}
	s.cleanupExpired(ctx)
	s.scan(ctx)

	ticker := time.NewTicker(s.cfg.Poll)
	defer ticker.Stop()
	cleanupTicker := time.NewTicker(taskCleanupInterval)
	defer cleanupTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.scan(ctx)
		case <-cleanupTicker.C:
			s.cleanupExpired(ctx)
		}
	}
}

// cleanupExpired 删除超过保留期的终态任务；属于系统维护不写审计，失败只记日志
func (s *Scheduler) cleanupExpired(ctx context.Context) {
	olderThan := time.Now().AddDate(0, 0, -s.cfg.TaskRetentionDays)
	n, err := s.store.DeleteExpired(ctx, olderThan)
	if err != nil {
		log.Printf("调度器清理过期任务失败: %v", err)
		return
	}
	if n > 0 {
		log.Printf("调度器清理过期任务: %d 个", n)
	}
}

// scan 查询待执行任务并为每个新任务启动一个执行协程
func (s *Scheduler) scan(ctx context.Context) {
	tasks, err := s.store.PendingTasks(ctx)
	if err != nil {
		log.Printf("调度器查询待执行任务失败: %v", err)
		return
	}
	for _, t := range tasks {
		s.mu.Lock()
		if s.active[t.ID] {
			s.mu.Unlock()
			continue
		}
		s.active[t.ID] = true
		s.mu.Unlock()

		go func(t Task) {
			defer func() {
				s.mu.Lock()
				delete(s.active, t.ID)
				s.mu.Unlock()
			}()
			s.executeTask(ctx, t)
		}(t)
	}
}

// executeTask 抢占任务、按节点分组分批执行、处理失败策略并写终态与审计
func (s *Scheduler) executeTask(ctx context.Context, t Task) {
	// 乐观抢占 pending -> running；被其他调度器抢先则跳过
	if err := s.store.SetStatus(ctx, t.ID, "pending", "running"); err != nil {
		if !errors.Is(err, ErrStatusConflict) {
			log.Printf("任务 %s 置为 running 失败: %v", t.ID, err)
		}
		return
	}

	targets, err := s.store.Targets(ctx, t.ID)
	if err != nil {
		log.Printf("任务 %s 读取目标失败: %v", t.ID, err)
		_ = s.store.SetStatus(ctx, t.ID, "running", "failed")
		s.auditFinish(ctx, t.ID, "failed", map[string]int{})
		return
	}

	// 仅调度 pending 目标（unauthorized 等已定态目标不参与下发）
	byNode := make(map[uuid.UUID][]Target)
	for _, target := range targets {
		if target.Status == "pending" {
			byNode[target.NodeID] = append(byNode[target.NodeID], target)
		}
	}
	nodeIDs := make([]uuid.UUID, 0, len(byNode))
	for nodeID := range byNode {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool {
		return nodeIDs[i].String() < nodeIDs[j].String()
	})

	batchSize := strategyBatchSize(t.Strategy)
	stop := false
	for _, nodeID := range nodeIDs {
		group := byNode[nodeID]
		// 组内按目标 ID 排序，保证分批顺序确定
		sort.Slice(group, func(i, j int) bool {
			return group[i].TargetID.String() < group[j].TargetID.String()
		})
		for start := 0; start < len(group) && !stop; start += batchSize {
			end := start + batchSize
			if end > len(group) {
				end = len(group)
			}
			if s.runBatch(ctx, t, group[start:end]) && t.Strategy.OnFailure == "stop" {
				stop = true
			}
		}
		if stop {
			break
		}
	}

	// 停止策略或上下文中断后余下 pending 一律改 skipped，任务结束时不留下 pending
	if err := s.store.SkipPendingTargets(ctx, t.ID); err != nil {
		log.Printf("任务 %s 标记跳过目标失败: %v", t.ID, err)
	}

	finalTargets, err := s.store.Targets(ctx, t.ID)
	if err != nil {
		log.Printf("任务 %s 汇总前读取目标失败: %v", t.ID, err)
		finalTargets = targets
	}
	final := computeFinalStatus(finalTargets)
	if err := s.store.SetStatus(ctx, t.ID, "running", final); err != nil {
		log.Printf("任务 %s 置终态 %s 失败: %v", t.ID, final, err)
	}
	s.auditFinish(ctx, t.ID, final, countTargetStatuses(finalTargets))
}

// runBatch 并发执行一批目标，返回该批是否有目标失败
func (s *Scheduler) runBatch(ctx context.Context, t Task, batch []Target) bool {
	batchSem := make(chan struct{}, strategyConcurrency(t.Strategy))
	var (
		wg     sync.WaitGroup
		failed atomic.Bool
	)
	for _, target := range batch {
		wg.Add(1)
		go func(target Target) {
			defer wg.Done()
			// 先受任务内并发约束，再受全局并发约束
			if !acquireSem(ctx, batchSem) {
				return
			}
			defer func() { <-batchSem }()
			if !acquireSem(ctx, s.sem) {
				return
			}
			defer func() { <-s.sem }()

			if err := s.store.SetTargetRunning(ctx, t.ID, target.TargetID); err != nil {
				if !errors.Is(err, ErrStatusConflict) {
					log.Printf("任务 %s 目标 %s 置为 running 失败: %v", t.ID, target.TargetID, err)
				}
				return
			}
			result := s.dispatch(ctx, t, target)
			if err := s.store.SetTargetResult(ctx, result); err != nil {
				log.Printf("任务 %s 目标 %s 写入结果失败: %v", t.ID, target.TargetID, err)
			}
			if result.Status != "succeeded" {
				failed.Store(true)
			}
		}(target)
	}
	wg.Wait()
	return failed.Load()
}

// acquireSem 获取信号量，ctx 取消时返回 false 避免永久阻塞
func acquireSem(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// taskContent 任务 content jsonb 的存储结构，与创建服务编码一致
type taskContent struct {
	Command      string            `json:"command"`
	ScriptB64    string            `json:"script_b64"`
	Files        []tunnel.FileSpec `json:"files"`
	Backup       bool              `json:"backup"`
	PackageID    string            `json:"package_id"`
	Version      string            `json:"version"`
	SHA256       string            `json:"sha256"`
	Size         int64             `json:"size"`
	DownloadPath string            `json:"download_path"`
}

// dispatch 向节点下发单台目标并返回待落库的目标结果
func (s *Scheduler) dispatch(ctx context.Context, t Task, target Target) Target {
	result := Target{
		TaskID:       t.ID,
		TargetID:     target.TargetID,
		NodeID:       target.NodeID,
		TargetType:   target.TargetType,
		AccountAlias: target.AccountAlias,
		// 回滚任务的目标备份清单在节点不回传新清单时保持不变
		Backup: target.Backup,
	}
	fail := func(msg string) Target {
		result.Status = "failed"
		result.ErrorMessage = msg
		return result
	}
	// 节点升级走专用编排：不查主机/账户，按版本轮询判定结果
	if t.Kind == "node_upgrade" {
		return s.dispatchUpgrade(ctx, t, target, result, fail)
	}

	peer, ok := s.peers.Peer(target.NodeID)
	if !ok || peer == nil {
		return fail("节点离线")
	}
	host, err := s.inv.GetHost(ctx, target.TargetID)
	if err != nil {
		return fail("查询主机失败")
	}
	// 任务创建后主机可能被归档，执行前再检查一次，已归档主机不再下发指令
	if host.ArchivedAt != nil {
		return fail("主机已归档")
	}
	account, err := s.inv.GetHostAccount(ctx, host.ID, target.AccountAlias)
	if err != nil {
		return fail("查询主机账户失败")
	}
	payload, err := buildDispatchPayload(t, target, host, account)
	if err != nil {
		return fail("构造命令分发失败")
	}

	timeout := time.Duration(strategyTimeoutSeconds(t.Strategy))*time.Second + s.cfg.DispatchSlack
	resp, err := peer.Request(ctx, tunnel.Envelope{
		Type:    tunnel.TypeCommandDispatch,
		ID:      uuid.NewString(),
		Payload: payload,
	}, timeout)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fail("等待节点响应超时")
		}
		return fail(fmt.Sprintf("调度失败: %v", err))
	}

	var rr tunnel.CommandResult
	if err := json.Unmarshal(resp.Payload, &rr); err != nil {
		return fail("解析节点结果失败")
	}

	stdout, err := decodeOutput(rr.StdoutB64)
	if err != nil {
		return fail("解码节点输出失败")
	}
	stderr, err := decodeOutput(rr.StderrB64)
	if err != nil {
		return fail("解码节点输出失败")
	}
	result.Stdout = stdout
	result.Stderr = stderr
	result.ExitCode = &rr.ExitCode
	result.OutputTruncated = rr.Truncated
	result.DurationMS = rr.DurationMS
	if len(rr.Backup) > 0 {
		if raw, err := json.Marshal(rr.Backup); err != nil {
			log.Printf("任务 %s 目标 %s 编码备份清单失败: %v", t.ID, target.TargetID, err)
		} else {
			result.Backup = raw
		}
	}
	if rr.Status == "succeeded" {
		result.Status = "succeeded"
	} else {
		result.Status = "failed"
		result.ErrorMessage = rr.Error
		if result.ErrorMessage == "" {
			result.ErrorMessage = "执行失败"
		}
	}
	// TOFU：仅在任务成功后回写节点观察到的主机指纹；失败结果不固定，避免污染可信指纹
	if result.Status == "succeeded" && rr.ObservedHostKey != "" && host.SSHHostKey == "" {
		s.pinHostKey(ctx, host.ID, rr.ObservedHostKey)
	}
	return result
}

// dispatchUpgrade 向节点下发 node_upgrade 帧，回 replacing 后轮询新版本上线并写 node.upgrade 审计
func (s *Scheduler) dispatchUpgrade(ctx context.Context, t Task, target Target, result Target, fail func(string) Target) Target {
	var content taskContent
	if err := json.Unmarshal(t.Content, &content); err != nil {
		return fail("解析任务内容失败")
	}
	// 旧版本仅用于审计，查询失败不阻断升级
	oldVersion := ""
	if s.versions != nil {
		if v, _, err := s.versions.NodeVersion(ctx, target.NodeID); err == nil {
			oldVersion = v
		}
	}
	peer, ok := s.peers.Peer(target.NodeID)
	if !ok || peer == nil {
		return fail("节点离线")
	}
	downloadPath := content.DownloadPath
	if downloadPath == "" {
		downloadPath = "/api/node/packages/" + content.PackageID + "/file"
	}
	payload, err := json.Marshal(tunnel.UpgradeDispatch{
		TaskID:       t.ID.String(),
		NodeID:       target.NodeID.String(),
		Version:      content.Version,
		PackageID:    content.PackageID,
		SHA256:       content.SHA256,
		Size:         content.Size,
		DownloadPath: downloadPath,
	})
	if err != nil {
		return fail("构造节点升级载荷失败")
	}
	resp, err := peer.Request(ctx, tunnel.Envelope{
		Type:    tunnel.TypeNodeUpgrade,
		ID:      uuid.NewString(),
		Payload: payload,
	}, upgradeDispatchTimeout)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fail("等待节点响应超时")
		}
		return fail(fmt.Sprintf("调度失败: %v", err))
	}
	var ur tunnel.UpgradeResult
	if err := json.Unmarshal(resp.Payload, &ur); err != nil {
		return fail("解析节点结果失败")
	}
	switch ur.Status {
	case "failed":
		msg := ur.Error
		if msg == "" {
			msg = "节点升级失败"
		}
		result = fail(msg)
	case "replacing", "succeeded":
		if s.versions == nil {
			result = fail("节点版本查询未配置")
			break
		}
		if err := s.waitForNodeVersion(ctx, target.NodeID, content.Version); err != nil {
			result = fail(upgradeTimeoutMessage)
			break
		}
		result.Status = "succeeded"
		result.ErrorMessage = ""
	default:
		result = fail("节点升级结果状态不合法")
	}
	// 目标终态确定后写节点升级审计；审计失败时成功结果降级为失败以尽量 fail-closed
	// shortcut: 节点已完成替换无法回滚，审计失败只能把目标记为失败并靠日志兜底，升级为补偿事务时再说
	if err := s.auditUpgrade(ctx, t.CreatedBy, target.NodeID, oldVersion, content.Version, result.Status); err != nil {
		log.Printf("任务 %s 节点 %s 升级审计失败: %v", t.ID, target.NodeID, err)
		if result.Status == "succeeded" {
			result = fail("写入节点升级审计失败")
		}
	}
	return result
}

// waitForNodeVersion 轮询节点直到以目标版本上线，超时或上下文取消返回错误
func (s *Scheduler) waitForNodeVersion(ctx context.Context, nodeID uuid.UUID, version string) error {
	deadline := time.Now().Add(s.cfg.UpgradeTimeout)
	for {
		gotVersion, status, err := s.versions.NodeVersion(ctx, nodeID)
		if err == nil && status == "online" && gotVersion == version {
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("%s", upgradeTimeoutMessage)
		}
		wait := s.cfg.UpgradePoll
		if wait > remaining {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// auditUpgrade 写单个节点的升级审计（成功/失败均记录），失败返回错误由调用方处理
func (s *Scheduler) auditUpgrade(ctx context.Context, creator uuid.UUID, nodeID uuid.UUID, oldVersion, newVersion, status string) error {
	var actorID *uuid.UUID
	if creator != uuid.Nil {
		actorID = &creator
	}
	return s.auditor.Log(ctx, audit.Entry{
		ActorID:    actorID,
		Action:     "node.upgrade",
		TargetType: "node",
		TargetID:   nodeID.String(),
		Detail: map[string]any{
			"node_id":     nodeID.String(),
			"old_version": oldVersion,
			"new_version": newVersion,
			"status":      status,
		},
	})
}

// buildDispatchPayload 组装 command_dispatch 载荷；凭据只做 base64 编码，不解析明文
func buildDispatchPayload(t Task, target Target, host inventory.Host, account inventory.HostAccount) ([]byte, error) {
	var content taskContent
	if err := json.Unmarshal(t.Content, &content); err != nil {
		return nil, fmt.Errorf("解析任务内容: %w", err)
	}
	kind := t.Kind
	if kind == "command" {
		if content.ScriptB64 != "" {
			kind = "script"
		} else {
			kind = "command"
		}
	}
	dispatch := tunnel.CommandDispatch{
		TaskID:        t.ID.String(),
		HostID:        target.TargetID.String(),
		Kind:          kind,
		Address:       host.Address,
		Port:          host.Port,
		Username:      account.Username,
		CiphertextB64: base64.StdEncoding.EncodeToString(account.CredentialCiphertext),
		HostKeyFP:     host.SSHHostKey,
		Command:       content.Command,
		ScriptB64:     content.ScriptB64,
		Files:         content.Files,
		Backup:        content.Backup,
		TimeoutSec:    strategyTimeoutSeconds(t.Strategy),
	}
	if kind == "rollback" && len(target.Backup) > 0 {
		if err := json.Unmarshal(target.Backup, &dispatch.Backups); err != nil {
			return nil, fmt.Errorf("解析回滚备份清单: %w", err)
		}
	}
	raw, err := json.Marshal(dispatch)
	if err != nil {
		return nil, fmt.Errorf("编码命令分发载荷: %w", err)
	}
	return raw, nil
}

// decodeOutput 解码节点回传的 base64 输出，空串视为无输出
func decodeOutput(b64 string) (string, error) {
	if b64 == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// pinHostKey 写 host.host_key 审计后条件写回主机指纹；审计失败跳过写入，均只记日志
func (s *Scheduler) pinHostKey(ctx context.Context, hostID uuid.UUID, fp string) {
	if err := s.auditor.Log(ctx, audit.Entry{
		Action:     "host.host_key",
		TargetType: "host",
		TargetID:   hostID.String(),
		Detail:     map[string]any{"fingerprint": fp, "source": "tofu"},
	}); err != nil {
		log.Printf("调度器主机 %s 指纹审计失败，跳过回写: %v", hostID, err)
		return
	}
	if err := s.inv.PinHostKey(ctx, hostID, fp); err != nil {
		log.Printf("调度器回写主机 %s 密钥指纹失败: %v", hostID, err)
	}
}

// auditFinish 写任务结束审计（detail 为状态计数）；执行后审计失败不重跑，只记日志
func (s *Scheduler) auditFinish(ctx context.Context, taskID uuid.UUID, final string, counts map[string]int) {
	// shortcut: 执行后审计失败不重跑，靠日志兜底，升级为两阶段提交时再说
	if err := s.auditor.Log(ctx, audit.Entry{
		Action:     "task.finish",
		TargetType: "task",
		TargetID:   taskID.String(),
		Detail: map[string]any{
			"status":       final,
			"succeeded":    counts["succeeded"],
			"failed":       counts["failed"],
			"skipped":      counts["skipped"],
			"unauthorized": counts["unauthorized"],
		},
	}); err != nil {
		log.Printf("任务 %s 结束审计失败: %v", taskID, err)
	}
}

// strategyBatchSize 返回生效的分批大小
func strategyBatchSize(st Strategy) int {
	if st.BatchSize <= 0 {
		return defaultBatchSize
	}
	return st.BatchSize
}

// strategyConcurrency 返回生效的任务内并发上限，不超过全局上限
func strategyConcurrency(st Strategy) int {
	c := st.Concurrency
	if c <= 0 {
		c = defaultConcurrency
	}
	if c > maxConcurrency {
		c = maxConcurrency
	}
	return c
}

// strategyTimeoutSeconds 返回生效的单台超时秒数
func strategyTimeoutSeconds(st Strategy) int {
	if st.TimeoutSeconds <= 0 {
		return defaultTimeoutSeconds
	}
	return st.TimeoutSeconds
}

// computeFinalStatus 按目标终态汇总任务状态：全成功 succeeded，无成功且无跳过 failed，其余 partial
func computeFinalStatus(targets []Target) string {
	counts := countTargetStatuses(targets)
	if counts["succeeded"] == 0 && counts["skipped"] == 0 {
		return "failed"
	}
	if counts["failed"] == 0 && counts["skipped"] == 0 && counts["unauthorized"] == 0 &&
		counts["pending"] == 0 && counts["running"] == 0 && counts["succeeded"] > 0 {
		return "succeeded"
	}
	return "partial"
}

// countTargetStatuses 统计各状态目标数量
func countTargetStatuses(targets []Target) map[string]int {
	counts := make(map[string]int)
	for _, target := range targets {
		counts[target.Status]++
	}
	return counts
}
