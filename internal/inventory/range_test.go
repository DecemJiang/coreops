// 文件名: range_test.go
// 描述: IPv4 扫描范围解析的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-17
package inventory

import (
	"errors"
	"fmt"
	"testing"

	"github.com/coreops/coreops/internal/tunnel"
)

// TestMaxScanTargetsMatchesTunnel 校验本地上限常量与隧道协议上限一致，防止漂移
func TestMaxScanTargetsMatchesTunnel(t *testing.T) {
	if maxScanTargets != tunnel.HostScanMaxTargets {
		t.Fatalf("maxScanTargets = %d, tunnel.HostScanMaxTargets = %d", maxScanTargets, tunnel.HostScanMaxTargets)
	}
}

// TestExpandIPv4Range 表驱动校验单 IP、末段简写、闭区间与 CIDR 的展开结果
func TestExpandIPv4Range(t *testing.T) {
	shorthand := make([]string, 0, 100)
	for i := 1; i <= 100; i++ {
		shorthand = append(shorthand, fmt.Sprintf("192.168.1.%d", i))
	}
	cases := []struct {
		name string
		spec string
		want []string
	}{
		{name: "末段简写", spec: "192.168.1.1-100", want: shorthand},
		{
			name: "完整闭区间",
			spec: "192.168.1.10-192.168.1.12",
			want: []string{"192.168.1.10", "192.168.1.11", "192.168.1.12"},
		},
		{name: "单个地址", spec: "10.0.0.5", want: []string{"10.0.0.5"}},
		{name: "CIDR /30 排除网络与广播", spec: "192.168.1.0/30", want: []string{"192.168.1.1", "192.168.1.2"}},
		{name: "CIDR /31 原样展开", spec: "192.168.1.4/31", want: []string{"192.168.1.4", "192.168.1.5"}},
		{name: "CIDR /32 自身", spec: "192.168.1.9/32", want: []string{"192.168.1.9"}},
		{name: "前后空白", spec: " 10.0.0.1-2 ", want: []string{"10.0.0.1", "10.0.0.2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ExpandIPv4Range(c.spec)
			if err != nil {
				t.Fatalf("ExpandIPv4Range(%q) 返回错误: %v", c.spec, err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("地址数量 = %d, 期望 %d", len(got), len(c.want))
			}
			for i := range c.want {
				if got[i] != c.want[i] {
					t.Fatalf("第 %d 个地址 = %q, 期望 %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

// TestExpandIPv4RangeInvalid 校验非法格式与超上限输入均返回 ErrInvalid
func TestExpandIPv4RangeInvalid(t *testing.T) {
	specs := []string{
		"bad",
		"192.168.1.1-256",
		"192.168.1.20-10",
		"192.168.1.10-192.168.1.5",
		"2001:db8::1",
		"10.0.0.0/0",
		"10.0.0.1-10.4.5.6",
		"",
	}
	for _, spec := range specs {
		t.Run(spec, func(t *testing.T) {
			if _, err := ExpandIPv4Range(spec); !errors.Is(err, ErrInvalid) {
				t.Fatalf("ExpandIPv4Range(%q) err = %v, 期望 ErrInvalid", spec, err)
			}
		})
	}
}
