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

// KnownActions 返回允许分配的全部动作常量，不包含仅作保留的 platform:admin
func KnownActions() []Action {
	return []Action{
		ActionHostTerminal,
		ActionHostSFTP,
		ActionHostExec,
		ActionDeployRun,
		ActionCMDBRead,
		ActionCMDBManage,
		ActionMonitorView,
		ActionAuditView,
		ActionGrantManage,
		ActionInventoryManage,
	}
}

// IsAssignableAction 判断动作是否允许写入角色或授权，platform:admin 与未知动作返回 false
func IsAssignableAction(a Action) bool {
	return slices.Contains(KnownActions(), a)
}

// Grant 一条授权记录，字段与 grants 表的列对应
type Grant struct {
	// ID 授权记录 ID，用于审计结论
	ID uuid.UUID
	// SubjectType 主体类型：user / group，空视为 user
	SubjectType string
	// SubjectID 被授权主体 ID（用户或用户组）
	SubjectID uuid.UUID
	// Actions 授权动作集合
	Actions []Action
	// RoleID 可选引用角色，展开有效授权时合并角色动作
	RoleID *uuid.UUID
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

// HasGrantAction 判断授权集合中是否存在带目标动作的 allow 授权
// 用于入口级粗粒度门禁（无任何相关授权直接拒绝），资源范围仍由 Decide 判定
func HasGrantAction(grants []Grant, action Action) bool {
	for _, g := range grants {
		if g.Effect == "allow" && hasAction(g.Actions, action) {
			return true
		}
	}
	return false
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
// 逐动作、逐资源复用 Decide，使 deny 同样生效，授不出自己被拒绝的权限
func CanDelegate(actorGrants []Grant, target Grant) bool {
	if len(actorGrants) == 0 {
		return false
	}
	// actorGrants 应只包含授权者本人的授权，取该主体 ID 做有效权限判定
	actorID := actorGrants[0].SubjectID
	reqs := targetRequests(target)
	if len(reqs) == 0 {
		return false
	}
	// global/tag 目标无法枚举具体资源，任一带该动作的 deny 都视为阻止委派（fail closed）
	checkAnyDeny := target.ScopeType == "global" || target.ScopeType == "tag"
	for _, action := range target.Actions {
		if checkAnyDeny && hasAnyDeny(actorGrants, action) {
			return false
		}
		for _, req := range reqs {
			req.UserID = actorID
			req.Action = action
			req.AccountAlias = target.AccountAlias
			if !Decide(actorGrants, req).Allowed {
				return false
			}
		}
	}
	return true
}

// targetRequests 把目标授权的资源范围展开为逐个资源的判定请求
func targetRequests(target Grant) []Request {
	switch target.ScopeType {
	case "global":
		return []Request{{}}
	case "domain":
		reqs := make([]Request, 0, len(target.ScopeIDs))
		for _, id := range target.ScopeIDs {
			reqs = append(reqs, Request{DomainID: id})
		}
		return reqs
	case "host":
		reqs := make([]Request, 0, len(target.ScopeIDs))
		for _, id := range target.ScopeIDs {
			reqs = append(reqs, Request{HostID: id})
		}
		return reqs
	case "tag":
		// 空标签范围不覆盖任何资源
		if len(target.ScopeTags) == 0 {
			return nil
		}
		return []Request{{Tags: target.ScopeTags}}
	}
	return nil
}

// hasAction 判断动作集合是否包含目标动作
func hasAction(actions []Action, target Action) bool {
	return slices.Contains(actions, target)
}

// hasAnyDeny 判断授权集合中是否存在带目标动作的 deny 授权
func hasAnyDeny(grants []Grant, action Action) bool {
	for _, g := range grants {
		if g.Effect == "deny" && hasAction(g.Actions, action) {
			return true
		}
	}
	return false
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
		// 空标签范围视为无效授权，不匹配任何请求
		return len(g.ScopeTags) > 0 && tagsContain(req.Tags, g.ScopeTags)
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
