// 文件名: user_test.go
// 描述: 用户管理入参校验的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package admin

import (
	"errors"
	"strings"
	"testing"
)

// TestValidatePassword 校验密码长度边界：8-72 字节通过，7 或 73 字节失败
func TestValidatePassword(t *testing.T) {
	for _, n := range []int{7, 73} {
		if err := ValidatePassword(strings.Repeat("a", n)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%d 字节密码应返回 ErrInvalid，实际 %v", n, err)
		}
	}
	for _, n := range []int{8, 72} {
		if err := ValidatePassword(strings.Repeat("a", n)); err != nil {
			t.Fatalf("%d 字节密码应通过，实际 %v", n, err)
		}
	}
}

// TestValidateUsername 校验用户名去首尾空白、空串、内部空白与超长均失败
func TestValidateUsername(t *testing.T) {
	got, err := ValidateUsername("  alice  ")
	if err != nil {
		t.Fatalf("合法用户名应通过，实际 %v", err)
	}
	if got != "alice" {
		t.Fatalf("用户名 = %q，期望去空白后的 %q", got, "alice")
	}
	if _, err := ValidateUsername(strings.Repeat("a", 64)); err != nil {
		t.Fatalf("64 字符用户名应通过，实际 %v", err)
	}

	invalids := []string{"", "   ", "a b", strings.Repeat("a", 65)}
	for _, in := range invalids {
		if _, err := ValidateUsername(in); !errors.Is(err, ErrInvalid) {
			t.Fatalf("非法用户名 %q 应返回 ErrInvalid，实际 %v", in, err)
		}
	}
}
