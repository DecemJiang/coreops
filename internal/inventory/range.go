// 文件名: range.go
// 描述: IPv4 扫描范围解析，支持单 IP、末段简写、起止闭区间与 CIDR 展开
// 作者: 江超欢
// 创建日期: 2026-12-17
package inventory

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// maxScanTargets 单次扫描的目标 IP 数量上限，与 tunnel.HostScanMaxTargets 保持一致（测试中校验防漂移）
const maxScanTargets = 1024

// ExpandIPv4Range 将扫描范围规范展开为 IPv4 地址列表。
// 支持单 IP、末段简写（如 192.168.1.1-100）、完整起止闭区间与 CIDR；
// CIDR 前缀小于 /31 时排除网络与广播地址，/31 与 /32 原样展开；
// 数量超过 maxScanTargets 或格式非法时返回包装 ErrInvalid 的错误。
func ExpandIPv4Range(spec string) ([]string, error) {
	// shortcut: 仅支持 IPv4 扫描范围，需要 IPv6 时扩展解析
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("%w: 扫描范围不能为空", ErrInvalid)
	}

	var start, end uint64
	switch {
	case strings.Contains(spec, "/"):
		prefix, err := netip.ParsePrefix(spec)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%w: 非法 CIDR 范围 %q", ErrInvalid, spec)
		}
		prefix = prefix.Masked()
		network := ipv4ToUint32(prefix.Addr())
		bits := prefix.Bits()
		switch {
		case bits == 32:
			start, end = uint64(network), uint64(network)
		case bits == 31:
			start, end = uint64(network), uint64(network)+1
		default:
			start = uint64(network) + 1
			end = uint64(network) + (uint64(1) << (32 - bits)) - 2
		}
	case strings.Contains(spec, "-"):
		left, right, _ := strings.Cut(spec, "-")
		startAddr, err := parseIPv4(left)
		if err != nil {
			return nil, fmt.Errorf("%w: 非法范围起点 %q", ErrInvalid, spec)
		}
		start = uint64(ipv4ToUint32(startAddr))
		if strings.Contains(right, ".") {
			endAddr, err := parseIPv4(right)
			if err != nil {
				return nil, fmt.Errorf("%w: 非法范围终点 %q", ErrInvalid, spec)
			}
			end = uint64(ipv4ToUint32(endAddr))
		} else {
			// 末段简写：右侧为 0-255 的末段八位组
			octet, err := strconv.ParseUint(right, 10, 8)
			if err != nil {
				return nil, fmt.Errorf("%w: 非法范围终点 %q", ErrInvalid, spec)
			}
			end = (start &^ 0xff) | octet
		}
		if start > end {
			return nil, fmt.Errorf("%w: 范围起点大于终点 %q", ErrInvalid, spec)
		}
	default:
		addr, err := parseIPv4(spec)
		if err != nil {
			return nil, fmt.Errorf("%w: 非法 IPv4 地址 %q", ErrInvalid, spec)
		}
		start = uint64(ipv4ToUint32(addr))
		end = start
	}

	count := end - start + 1
	if count > maxScanTargets {
		return nil, fmt.Errorf("%w: 范围包含 %d 个地址，超过上限 %d", ErrInvalid, count, maxScanTargets)
	}
	addrs := make([]string, 0, count)
	for v := start; v <= end; v++ {
		addrs = append(addrs, formatIPv4(uint32(v)))
	}
	return addrs, nil
}

// parseIPv4 解析规范点分十进制 IPv4 地址，拒绝 IPv6 与带前导零等非规范写法
func parseIPv4(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("非 IPv4 地址")
	}
	return addr, nil
}

// ipv4ToUint32 将 IPv4 地址转为 32 位无符号整数
func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// formatIPv4 将 32 位无符号整数格式化为规范点分十进制 IPv4 字符串
func formatIPv4(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
