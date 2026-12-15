// 文件名: role_test.go
// 描述: 角色动作规范化单元测试（去重、拒绝空/未知/platform:admin）
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"errors"
	"reflect"
	"testing"

	"github.com/coreops/coreops/internal/rbac"
)

// TestNormalizeActions 校验动作去重并拒绝空、未知与 platform:admin
func TestNormalizeActions(t *testing.T) {
	got, err := NormalizeActions([]rbac.Action{
		rbac.ActionHostTerminal,
		rbac.ActionCMDBRead,
		rbac.ActionHostTerminal,
	})
	if err != nil {
		t.Fatalf("合法动作返回错误: %v", err)
	}
	want := []rbac.Action{rbac.ActionHostTerminal, rbac.ActionCMDBRead}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("去重结果 = %v, 期望 %v", got, want)
	}

	cases := []struct {
		name    string
		actions []rbac.Action
	}{
		{"nil", nil},
		{"空切片", []rbac.Action{}},
		{"未知动作", []rbac.Action{rbac.Action("unknown:action")}},
		{"platform:admin", []rbac.Action{rbac.ActionPlatformAdmin}},
		{"混合非法动作", []rbac.Action{rbac.ActionCMDBRead, rbac.ActionPlatformAdmin}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeActions(tc.actions); !errors.Is(err, ErrInvalid) {
				t.Fatalf("NormalizeActions(%v) 错误 = %v, 期望 ErrInvalid", tc.actions, err)
			}
		})
	}
}
