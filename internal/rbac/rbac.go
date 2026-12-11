// 文件名: rbac.go
// 描述: RBAC 判定引擎（纯函数），按主体、动作、资源范围与账户匹配授权，deny 优先
// 作者: 江超欢
// 创建日期: 2026-12-11
package rbac

import (
	"slices"

	"github.com/google/uuid"
)

// Action 授权动作标识，字符串值直接落库
type Action string

// M1 授权动作常量，取值与设计文档 5.1 一致
const (
	ActionHostTerminal    Action = "host:terminal"
	ActionHostSFTP        Action = "host:sftp"
	ActionHostExec        Action = "host:exec"
	ActionDeployRun       Action = "deploy:run"
	ActionCMDBRead        Action = "cmdb:read"
	ActionCMDBManage      Action = "cmdb:manage"
	ActionMonitorView     Action = "monitor:view"
	ActionAuditView       Action = "audit:view"
	ActionGrantManage     Action = "grant:manage"
	ActionInventoryManage Action = "inventory:manage"
	ActionPlatformAdmin   Action = "platform:admin"
)

// Grant 一条授权记录，字段与 grants 表的列对应
type Grant struct {
	// ID 授权记录 ID，用于审计结论
	ID uuid.UUID
	// SubjectID 被授权用户 ID
	SubjectID uuid.UUID
	// Actions 授权动作集合
	Actions []Action
	// ScopeType 资源范围类型：global / domain / host / tag
	ScopeType string
	// ScopeIDs domain / host 范围下的目标 ID 集合
	ScopeIDs []uuid.UUID
	// ScopeTags tag 范围要求全部命中的标签
	ScopeTags map[string]string
	// AccountAlias 限定的主机账户别名，空表示任意账户
	AccountAlias string
	// Effect 效果：allow / deny
	Effect string
}

// Request 一次授权判定请求
type Request struct {
	// UserID 发起操作的用户
	UserID uuid.UUID
	// Action 待判定的动作
	Action Action
	// HostID 目标主机，主机级判定时必填
	HostID uuid.UUID
	// DomainID 目标业务域，业务域级判定时必填
	DomainID uuid.UUID
	// Tags 目标主机标签，用于 tag 范围匹配
	Tags map[string]string
	// AccountAlias 本次执行使用的主机账户别名
	AccountAlias string
}

// Decision 判定结论，Reason 与 MatchedGrantID 一并写入审计
type Decision struct {
	// Allowed 是否放行
	Allowed bool
	// Reason 结论来源：allow:<grantID> / deny:<grantID> / default-deny
	Reason string
	// MatchedGrantID 命中的授权记录 ID，默认拒绝时为空
	MatchedGrantID *uuid.UUID
}

// Decide 按默认拒绝、allow 并集、deny 优先的顺序给出判定结论
func Decide(grants []Grant, req Request) Decision {
	var allowGrant *Grant
	for i := range grants {
		g := &grants[i]
		// 只有同一主体、同一动作、账户与范围均匹配的授权才参与判定
		if g.SubjectID != req.UserID || !hasAction(g.Actions, req.Action) {
			continue
		}
		if !scopeMatches(*g, req) || !accountMatches(*g, req.AccountAlias) {
			continue
		}
		switch g.Effect {
		case "deny":
			// deny 优先，命中即返回
			id := g.ID
			return Decision{Allowed: false, Reason: "deny:" + id.String(), MatchedGrantID: &id}
		case "allow":
			if allowGrant == nil {
				allowGrant = g
			}
		}
	}
	if allowGrant != nil {
		id := allowGrant.ID
		return Decision{Allowed: true, Reason: "allow:" + id.String(), MatchedGrantID: &id}
	}
	return Decision{Allowed: false, Reason: "default-deny"}
}

// CanDelegate 判断授权者能否把 target 授出：动作与范围均不得超出自身
func CanDelegate(actorGrants []Grant, target Grant) bool {
	for _, action := range target.Actions {
		held := false
		for _, g := range actorGrants {
			if g.Effect != "allow" || !hasAction(g.Actions, action) {
				continue
			}
			if coversScope(g, target) && coversAlias(g.AccountAlias, target.AccountAlias) {
				held = true
				break
			}
		}
		if !held {
			return false
		}
	}
	return true
}

// hasAction 判断动作集合是否包含目标动作
func hasAction(actions []Action, target Action) bool {
	return slices.Contains(actions, target)
}

// scopeMatches 判断请求是否落在授权的资源范围内
func scopeMatches(g Grant, req Request) bool {
	switch g.ScopeType {
	case "global":
		return true
	case "domain":
		return slices.Contains(g.ScopeIDs, req.DomainID)
	case "host":
		return slices.Contains(g.ScopeIDs, req.HostID)
	case "tag":
		return tagsContain(req.Tags, g.ScopeTags)
	}
	return false
}

// accountMatches 授权未限定账户时匹配任意账户，否则要求别名相等
func accountMatches(g Grant, alias string) bool {
	return g.AccountAlias == "" || g.AccountAlias == alias
}

// tagsContain 判断 want 的每个键值是否都出现在 have 中
func tagsContain(have, want map[string]string) bool {
	for k, v := range want {
		if hv, ok := have[k]; !ok || hv != v {
			return false
		}
	}
	return true
}

// coversScope 判断授权者范围能否覆盖目标授权范围
func coversScope(actor, target Grant) bool {
	switch actor.ScopeType {
	case "global":
		return true
	case "domain":
		return target.ScopeType == "domain" && isSubset(target.ScopeIDs, actor.ScopeIDs)
	case "host":
		return target.ScopeType == "host" && isSubset(target.ScopeIDs, actor.ScopeIDs)
	case "tag":
		// 授权者标签要求更少才覆盖更窄的目标标签范围
		return target.ScopeType == "tag" && tagsContain(target.ScopeTags, actor.ScopeTags)
	}
	return false
}

// coversAlias 判断授权者账户约束能否覆盖目标账户约束，空别名表示任意账户
func coversAlias(actorAlias, targetAlias string) bool {
	return actorAlias == "" || actorAlias == targetAlias
}

// isSubset 判断 want 中的 ID 是否全部出现在 have 中
func isSubset(want, have []uuid.UUID) bool {
	for _, id := range want {
		if !slices.Contains(have, id) {
			return false
		}
	}
	return true
}
