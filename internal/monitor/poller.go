// 文件名: poller.go
// 描述: 监控源轮询器：按 next_sync_at 定时串行拉取 Zabbix 快照并应用，失败降级保留旧快照
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
)

// pollInterval 轮询器扫描到期监控源的固定间隔
const pollInterval = 5 * time.Second

// Poller 监控源轮询器，单源顺序同步不重叠
type Poller struct {
	store         *Store
	client        Client
	key           []byte
	retentionDays int
	logf          func(format string, args ...any)
}

// NewPoller 构造监控源轮询器；key 为 32 字节 Token 解密密钥，retentionDays<1 应用快照时按 7 处理
func NewPoller(store *Store, client Client, key []byte, retentionDays int) *Poller {
	return &Poller{
		store:         store,
		client:        client,
		key:           key,
		retentionDays: retentionDays,
		logf:          log.Printf,
	}
}

// Run 启动后立即清理一次过期告警并扫描到期源，随后每 5s 扫描一次且每日清理，直到 ctx 取消
func (p *Poller) Run(ctx context.Context) {
	// 清理过期已恢复告警属系统维护，失败只记日志不阻断轮询
	nextPrune := time.Now()
	prune := func() {
		now := time.Now()
		if now.Before(nextPrune) {
			return
		}
		if _, err := p.store.PruneResolvedProblems(ctx, p.retentionDays, now); err != nil && ctx.Err() == nil {
			p.logf("monitor poller: 清理过期已恢复告警失败: %v", err)
		}
		nextPrune = now.Add(24 * time.Hour)
	}
	prune()
	p.syncDue(ctx)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			prune()
			p.syncDue(ctx)
		}
	}
}

// syncDue 串行同步当前全部到期监控源，失败仅记录源 ID/名称与脱敏错误，不中断其他源
func (p *Poller) syncDue(ctx context.Context) {
	sources, err := p.store.DueSources(ctx, time.Now())
	if err != nil {
		if ctx.Err() == nil {
			p.logf("monitor poller: 查询到期监控源失败: %v", err)
		}
		return
	}
	for _, src := range sources {
		if ctx.Err() != nil {
			return
		}
		if err := p.SyncSource(ctx, src.ID); err != nil {
			// ctx 取消不视为源错误，也不记录为源失败
			if ctx.Err() != nil {
				return
			}
			p.logf("monitor poller: 同步监控源失败 source_id=%s source_name=%q error=%s",
				src.ID, src.Name, err)
		}
	}
}

// SyncSource 执行一次完整的单源拉取并应用快照，导出供手动测试或接口触发调用
func (p *Poller) SyncSource(ctx context.Context, sourceID uuid.UUID) error {
	src, err := p.store.GetSource(ctx, sourceID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("读取监控源: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// markFailure 写入脱敏失败状态并返回该失败错误；ctx 已取消时不记录源错误
	markFailure := func(msg string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failNow := time.Now()
		next := failNow.Add(time.Duration(src.SyncIntervalSeconds) * time.Second)
		if err := p.store.MarkSyncFailure(ctx, sourceID, msg, src.NextSyncAt, failNow, next); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("记录监控源同步失败: %w", err)
		}
		return errors.New(msg)
	}

	if len(p.key) != 32 {
		return markFailure("监控密钥未配置或无效")
	}
	token, err := OpenToken(p.key, src.TokenCiphertext)
	if err != nil {
		return markFailure("Token 解密失败")
	}

	snap, err := p.fetchSnapshot(ctx, src, token)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return markFailure(sanitize(err.Error(), token))
	}

	now := time.Now()
	nextSync := now.Add(time.Duration(src.SyncIntervalSeconds) * time.Second)
	if err := p.store.ApplySnapshot(ctx, sourceID, snap, src.NextSyncAt, now, nextSync, p.retentionDays); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return markFailure(sanitize(err.Error(), token))
	}
	return nil
}

// fetchSnapshot 按设计 §8.1 依次拉取主机、告警、触发器主机映射与已映射主机指标
func (p *Poller) fetchSnapshot(ctx context.Context, src Source, token string) (RemoteSnapshot, error) {
	hosts, err := p.client.Hosts(ctx, src.APIURL, token)
	if err != nil {
		return RemoteSnapshot{}, err
	}
	problems, err := p.client.Problems(ctx, src.APIURL, token)
	if err != nil {
		return RemoteSnapshot{}, err
	}

	// triggerid 去重，无问题时不请求 TriggerHosts
	seen := make(map[string]bool)
	var triggerIDs []string
	for _, pr := range problems {
		if pr.TriggerID == "" || seen[pr.TriggerID] {
			continue
		}
		seen[pr.TriggerID] = true
		triggerIDs = append(triggerIDs, pr.TriggerID)
	}
	triggerHosts := map[string][]string{}
	if len(triggerIDs) > 0 {
		triggerHosts, err = p.client.TriggerHosts(ctx, src.APIURL, token, triggerIDs)
		if err != nil {
			return RemoteSnapshot{}, err
		}
		if triggerHosts == nil {
			triggerHosts = map[string][]string{}
		}
	}

	mappedIDs, err := p.store.MappedHostIDsFor(ctx, src.ID, hosts)
	if err != nil {
		return RemoteSnapshot{}, err
	}

	// itemKey -> 多个指标名（允许不同指标复用同一 itemKey）
	keys := EffectiveMetricKeys(src.MetricKeys)
	keyToMetrics := make(map[string][]string, len(keys))
	uniqueKeySet := make(map[string]bool, len(keys))
	var itemKeys []string
	for _, metric := range OrderedMetrics {
		key := keys[metric]
		if key == "" {
			continue
		}
		keyToMetrics[key] = append(keyToMetrics[key], metric)
		if !uniqueKeySet[key] {
			uniqueKeySet[key] = true
			itemKeys = append(itemKeys, key)
		}
	}

	metrics := make(map[string]map[string]RemoteMetric)
	if len(mappedIDs) > 0 && len(itemKeys) > 0 {
		raw, err := p.client.Items(ctx, src.APIURL, token, mappedIDs, itemKeys)
		if err != nil {
			return RemoteSnapshot{}, err
		}
		for zhostID, byKey := range raw {
			for itemKey, rm := range byKey {
				for _, metric := range keyToMetrics[itemKey] {
					if metrics[zhostID] == nil {
						metrics[zhostID] = make(map[string]RemoteMetric)
					}
					metrics[zhostID][metric] = rm
				}
			}
		}
	}

	return RemoteSnapshot{
		Hosts:        hosts,
		Problems:     problems,
		TriggerHosts: triggerHosts,
		Metrics:      metrics,
	}, nil
}
