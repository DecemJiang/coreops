// 文件名: rbac_test.go
// 描述: RBAC 判定引擎的表驱动单元测试，覆盖默认拒绝、deny 优先、各类范围与委派防提权
// 作者: 江超欢
// 创建日期: 2026-12-11
package rbac

import (
	"testing"

	"github.com/google/uuid"
)

// 测试用固定 UUID，便于断言 Reason 里的授权 ID
var (
	testUser      = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	testOtherUser = uuid.MustParse("22222222-2222-2222-2222-222222222222")
	testDomain1   = uuid.MustParse("33333333-3333-3333-3333-333333333333")
	testDomain2   = uuid.MustParse("44444444-4444-4444-4444-444444444444")
	testHost1     = uuid.MustParse("55555555-5555-5555-5555-555555555555")
	testHost2     = uuid.MustParse("66666666-6666-6666-6666-666666666666")
	grantAllow1   = uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	grantAllow2   = uuid.MustParse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	grantDeny1    = uuid.MustParse("cccccccc-cccc-cccc-cccc-cccccccccccc")
)

// TestDecide 表驱动校验判定规则与审计结论
func TestDecide(t *testing.T) {
	tests := []struct {
		name       string
		grants     []Grant
		req        Request
		want       bool
		wantReason string
	}{
		{"default deny", nil, Request{UserID: testUser, Action: ActionHostTerminal}, false, "default-deny"},
		{
			"domain allow", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, DomainID: testDomain1},
			true, "allow:" + grantAllow1.String(),
		},
		{
			"domain out of scope", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, DomainID: testDomain2},
			false, "default-deny",
		},
		{
			"deny overrides allow", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "deny",
				},
			},
			Request{UserID: testUser, Action: ActionHostTerminal, DomainID: testDomain1},
			false, "deny:" + grantDeny1.String(),
		},
		{
			"tag scope must match all", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", ScopeTags: map[string]string{"env": "prod", "tier": "web"}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, Tags: map[string]string{"env": "prod"}},
			false, "default-deny",
		},
		{
			"tag scope all present", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", ScopeTags: map[string]string{"env": "prod", "tier": "web"}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, Tags: map[string]string{"env": "prod", "tier": "web", "zone": "a"}},
			true, "allow:" + grantAllow1.String(),
		},
		{
			"account alias must match", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", AccountAlias: "root", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, AccountAlias: "ops"},
			false, "default-deny",
		},
		{
			"empty account alias matches any", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, AccountAlias: "ops"},
			true, "allow:" + grantAllow1.String(),
		},
		{
			"other action not granted", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostSFTP},
				ScopeType: "global", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal},
			false, "default-deny",
		},
		{
			"global scope matches anything", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, HostID: testHost1, DomainID: testDomain1},
			true, "allow:" + grantAllow1.String(),
		},
		{
			"host scope matches host id", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "host", ScopeIDs: []uuid.UUID{testHost1}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, HostID: testHost1},
			true, "allow:" + grantAllow1.String(),
		},
		{
			"host scope rejects other host", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "host", ScopeIDs: []uuid.UUID{testHost1}, Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, HostID: testHost2},
			false, "default-deny",
		},
		{
			"other subject filtered", []Grant{{
				ID: grantAllow1, SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal},
			false, "default-deny",
		},
		{
			"empty tag scope matches nothing", []Grant{{
				ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", Effect: "allow",
			}},
			Request{UserID: testUser, Action: ActionHostTerminal, Tags: map[string]string{}},
			false, "default-deny",
		},
		{
			"allow union across grants", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
				},
				{
					ID: grantAllow2, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain2}, Effect: "allow",
				},
			},
			Request{UserID: testUser, Action: ActionHostTerminal, DomainID: testDomain2},
			true, "allow:" + grantAllow2.String(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decide(tt.grants, tt.req)
			if got.Allowed != tt.want {
				t.Fatalf("Allowed = %v, want %v (reason %q)", got.Allowed, tt.want, got.Reason)
			}
			if got.Reason != tt.wantReason {
				t.Fatalf("Reason = %q, want %q", got.Reason, tt.wantReason)
			}
			if tt.want && (got.MatchedGrantID == nil || *got.MatchedGrantID == uuid.Nil) {
				t.Fatalf("MatchedGrantID 未设置")
			}
		})
	}
}

// TestIsAssignableAction 校验可分配动作判定：普通动作允许，platform:admin 与未知动作拒绝
func TestIsAssignableAction(t *testing.T) {
	tests := []struct {
		name   string
		action Action
		want   bool
	}{
		{"host:terminal 可分配", ActionHostTerminal, true},
		{"platform:admin 不可分配", ActionPlatformAdmin, false},
		{"未知动作不可分配", Action("unknown:action"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAssignableAction(tt.action); got != tt.want {
				t.Fatalf("IsAssignableAction(%q) = %v, want %v", tt.action, got, tt.want)
			}
		})
	}
}

// TestKnownActions 校验可分配动作列表非空且全部可分配、不含 platform:admin
func TestKnownActions(t *testing.T) {
	actions := KnownActions()
	if len(actions) == 0 {
		t.Fatal("KnownActions 不应为空")
	}
	for _, a := range actions {
		if !IsAssignableAction(a) {
			t.Fatalf("KnownActions 包含不可分配动作 %q", a)
		}
		if a == ActionPlatformAdmin {
			t.Fatalf("KnownActions 不应包含 platform:admin")
		}
	}
}

// TestCanDelegate 校验委派防提权：动作、范围、账户均不得超过授权者自身
func TestCanDelegate(t *testing.T) {
	// 基线目标授权：用户 B 在业务域 1 拥有终端权限
	target := Grant{
		ID: grantAllow2, SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
		ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
	}
	actorGrant := func(mod func(*Grant)) []Grant {
		g := Grant{
			ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
			ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
		}
		mod(&g)
		return []Grant{g}
	}

	tests := []struct {
		name        string
		actorGrants []Grant
		target      Grant
		want        bool
	}{
		{"same action and scope", actorGrant(func(*Grant) {}), target, true},
		{"global actor covers narrower scope", actorGrant(func(g *Grant) { g.ScopeType = "global"; g.ScopeIDs = nil }), target, true},
		{"escalation on missing action", actorGrant(func(g *Grant) { g.Actions = []Action{ActionHostSFTP} }), target, false},
		{"scope outside actor scope", actorGrant(func(g *Grant) { g.ScopeIDs = []uuid.UUID{testDomain2} }), target, false},
		{"host scope cannot cover domain", actorGrant(func(g *Grant) {
			g.ScopeType = "host"
			g.ScopeIDs = []uuid.UUID{testHost1}
		}), target, false},
		{"global scope covers global target", actorGrant(func(g *Grant) {
			g.ScopeType = "global"
			g.ScopeIDs = nil
		}), Grant{
			SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
			ScopeType: "global", Effect: "allow",
		}, true},
		{
			"platform admin escalation", actorGrant(func(g *Grant) { g.Actions = []Action{ActionHostTerminal} }),
			Grant{SubjectID: testOtherUser, Actions: []Action{ActionPlatformAdmin}, ScopeType: "global", Effect: "allow"},
			false,
		},
		{
			"deny grant does not count as holding", []Grant{{
				ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "deny",
			}}, target, false,
		},
		{
			"tag actor covers narrower tag target", actorGrant(func(g *Grant) {
				g.ScopeType = "tag"
				g.ScopeIDs = nil
				g.ScopeTags = map[string]string{"env": "prod"}
			}), Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", ScopeTags: map[string]string{"env": "prod", "tier": "web"}, Effect: "allow",
			}, true,
		},
		{
			"tag actor narrower than target", actorGrant(func(g *Grant) {
				g.ScopeType = "tag"
				g.ScopeIDs = nil
				g.ScopeTags = map[string]string{"env": "prod", "tier": "web"}
			}), Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", ScopeTags: map[string]string{"env": "prod"}, Effect: "allow",
			}, false,
		},
		{
			"empty actor alias covers specific target alias", actorGrant(func(g *Grant) {
				g.ScopeType = "global"
				g.ScopeIDs = nil
				g.AccountAlias = ""
			}),
			Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", AccountAlias: "root", Effect: "allow",
			}, true,
		},
		{
			"specific actor alias cannot cover different alias", actorGrant(func(g *Grant) {
				g.ScopeType = "global"
				g.ScopeIDs = nil
				g.AccountAlias = "ops"
			}),
			Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", AccountAlias: "root", Effect: "allow",
			}, false,
		},
		{
			"specific actor alias cannot cover any-alias target", actorGrant(func(g *Grant) {
				g.ScopeType = "global"
				g.ScopeIDs = nil
				g.AccountAlias = "root"
			}),
			Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}, false,
		},
		{
			"allow plus deny for same scope", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "global", Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "global", Effect: "deny",
				},
			}, target, false,
		},
		{
			"deny in target domain", []Grant{
				{
					ID: grantAllow2, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain2}, Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "deny",
				},
			}, target, false,
		},
		{
			"allow in non-denied domain", []Grant{
				{
					ID: grantAllow2, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain2}, Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "deny",
				},
			}, Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain2}, Effect: "allow",
			}, true,
		},
		{
			"domain actor cannot cover global target", actorGrant(func(*Grant) {}),
			Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}, false,
		},
		{
			"empty tag target cannot be delegated", actorGrant(func(g *Grant) {
				g.ScopeType = "global"
				g.ScopeIDs = nil
			}),
			Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", Effect: "allow",
			}, false,
		},
		{
			"global target blocked by narrower deny", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "global", Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "deny",
				},
			}, Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "global", Effect: "allow",
			}, false,
		},
		{
			"tag target blocked by narrower deny", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "global", Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "deny",
				},
			}, Grant{
				SubjectID: testOtherUser, Actions: []Action{ActionHostTerminal},
				ScopeType: "tag", ScopeTags: map[string]string{"env": "prod"}, Effect: "allow",
			}, false,
		},
		{
			"deny in other domain does not block domain target", []Grant{
				{
					ID: grantAllow1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain1}, Effect: "allow",
				},
				{
					ID: grantDeny1, SubjectID: testUser, Actions: []Action{ActionHostTerminal},
					ScopeType: "domain", ScopeIDs: []uuid.UUID{testDomain2}, Effect: "deny",
				},
			}, target, true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CanDelegate(tt.actorGrants, tt.target); got != tt.want {
				t.Fatalf("CanDelegate = %v, want %v", got, tt.want)
			}
		})
	}
}
