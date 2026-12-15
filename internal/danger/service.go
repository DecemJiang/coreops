// 文件名: service.go
// 描述: 危险命令规则服务：输入校验、审计组装与服务层查询入口
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/audit"
)

// Service 危险命令规则服务
type Service struct {
	store   *Store
	auditor *audit.Service
}

// NewService 构造危险命令规则服务
func NewService(store *Store, auditor *audit.Service) *Service {
	return &Service{store: store, auditor: auditor}
}

// validateRuleInput 校验并归一化创建/更新输入：去首尾空白、长度上限、正则可编译与动作白名单
func validateRuleInput(in RuleInput) (RuleInput, error) {
	out := in
	out.Name = strings.TrimSpace(in.Name)
	if out.Name == "" || utf8.RuneCountInString(out.Name) > 100 {
		return RuleInput{}, fmt.Errorf("%w: 名称不能为空且不超过 100 个字符", ErrInvalid)
	}
	out.Pattern = strings.TrimSpace(in.Pattern)
	if out.Pattern == "" || utf8.RuneCountInString(out.Pattern) > 500 {
		return RuleInput{}, fmt.Errorf("%w: 正则不能为空且不超过 500 个字符", ErrInvalid)
	}
	if _, err := regexp.Compile(out.Pattern); err != nil {
		return RuleInput{}, fmt.Errorf("%w: 正则表达式不合法: %v", ErrInvalid, err)
	}
	if out.Action != ActionBlock && out.Action != ActionConfirm {
		return RuleInput{}, fmt.Errorf("%w: 动作仅支持 block 或 confirm", ErrInvalid)
	}
	out.Description = strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(out.Description) > 500 {
		return RuleInput{}, fmt.Errorf("%w: 说明不超过 500 个字符", ErrInvalid)
	}
	return out, nil
}

// List 列出全部危险规则（含禁用）
func (s *Service) List(ctx context.Context) ([]Rule, error) {
	return s.store.List(ctx)
}

// Create 校验输入、落库规则并在同一事务写 danger_rule.create 审计（失败回滚）
func (s *Service) Create(ctx context.Context, actor *uuid.UUID, in RuleInput) (Rule, error) {
	norm, err := validateRuleInput(in)
	if err != nil {
		return Rule{}, err
	}
	rule := Rule{
		Name:        norm.Name,
		Pattern:     norm.Pattern,
		Action:      norm.Action,
		Enabled:     norm.Enabled,
		Description: norm.Description,
	}
	return s.store.Create(ctx, rule, func(ctx context.Context, tx pgx.Tx, out Rule) error {
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "danger_rule.create",
			TargetType: "danger_rule",
			TargetID:   out.ID.String(),
			Detail: map[string]any{
				"id":      out.ID.String(),
				"name":    out.Name,
				"pattern": out.Pattern,
				"action":  string(out.Action),
				"enabled": out.Enabled,
			},
		})
	})
}

// Update 校验输入、全量更新规则并写 danger_rule.update 审计（detail 仅变更字段名，失败回滚）
func (s *Service) Update(ctx context.Context, actor *uuid.UUID, id uuid.UUID, in RuleInput) (Rule, error) {
	norm, err := validateRuleInput(in)
	if err != nil {
		return Rule{}, err
	}
	rule := Rule{
		ID:          id,
		Name:        norm.Name,
		Pattern:     norm.Pattern,
		Action:      norm.Action,
		Enabled:     norm.Enabled,
		Description: norm.Description,
	}
	return s.store.Update(ctx, id, rule, func(ctx context.Context, tx pgx.Tx, old, out Rule) error {
		changed := make([]string, 0, 5)
		if old.Name != out.Name {
			changed = append(changed, "name")
		}
		if old.Pattern != out.Pattern {
			changed = append(changed, "pattern")
		}
		if old.Action != out.Action {
			changed = append(changed, "action")
		}
		if old.Enabled != out.Enabled {
			changed = append(changed, "enabled")
		}
		if old.Description != out.Description {
			changed = append(changed, "description")
		}
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "danger_rule.update",
			TargetType: "danger_rule",
			TargetID:   out.ID.String(),
			Detail:     map[string]any{"changed": changed},
		})
	})
}

// Delete 删除规则并写 danger_rule.delete 审计（失败回滚），不存在返回 ErrNotFound
func (s *Service) Delete(ctx context.Context, actor *uuid.UUID, id uuid.UUID) error {
	return s.store.Delete(ctx, id, func(ctx context.Context, tx pgx.Tx, old Rule) error {
		return s.auditor.LogTx(ctx, tx, audit.Entry{
			ActorID:    actor,
			Action:     "danger_rule.delete",
			TargetType: "danger_rule",
			TargetID:   old.ID.String(),
			Detail: map[string]any{
				"id":   old.ID.String(),
				"name": old.Name,
			},
		})
	})
}

// EnabledCompiled 返回启用规则供终端网关匹配；Task 1 暂不编译正则，Task 3 接入 CompileRules
func (s *Service) EnabledCompiled(ctx context.Context) ([]CompiledRule, error) {
	rules, err := s.store.Enabled(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]CompiledRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, CompiledRule{Rule: r})
	}
	return out, nil
}
