// 文件名: matcher.go
// 描述: 危险命令规则编译与终端输入行过滤状态机（纯函数，无数据库依赖）
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"fmt"
	"regexp"
	"unicode/utf8"
)

// shortcut: 仅做交互式终端按行 best-effort 匹配，不覆盖非行编辑模式、TUI、补全/快捷键改写缓冲、
// 脚本/变量/编码绕过等情形；需要强制隔离时升级为受控执行网关或命令白名单。

// OpKind 过滤输出操作类型
type OpKind string

// 过滤操作类型常量
const (
	// OpForward 原样转发字节
	OpForward OpKind = "forward"
	// OpBlock 命中阻断规则
	OpBlock OpKind = "block"
	// OpConfirm 命中确认规则
	OpConfirm OpKind = "confirm"
)

// FilterOp 输入过滤结果操作；不同 Kind 只填充对应字段
type FilterOp struct {
	// Kind 操作类型
	Kind OpKind
	// Data 待转发原始字节（仅 OpForward）
	Data []byte
	// Rule 命中的规则（OpBlock/OpConfirm）
	Rule Rule
	// Newline 被扣住的回车字节，可能为 "\n"、"\r" 或 "\r\n"（仅 OpConfirm）
	Newline []byte
	// Remaining 本次 chunk 中回车之后尚未处理的字节，待后续重新 Feed（仅 OpConfirm）
	Remaining []byte
}

// ANSI 转义序列跳过状态
const (
	ansiNone = iota
	ansiEsc
	ansiCSI
	ansiOSC
	ansiOSCEsc
	ansiSS3
)

// LineFilter 终端输入行缓冲状态机；调用方按会话持有一个实例
type LineFilter struct {
	// line 当前行可打印字节缓冲（不含 ANSI 与控制字符）
	line []byte
	// ansi ANSI 转义序列解析状态
	ansi int
	// pendingLF 上一个 chunk 以孤立 \r 结尾，跨 chunk 吞掉紧随其后的 \n
	pendingLF bool
}

// NewLineFilter 构造新的输入行过滤器
func NewLineFilter() *LineFilter {
	return &LineFilter{}
}

// CompileRules 按输入顺序编译规则正则；任意一条非法即返回错误
func CompileRules(rules []Rule) ([]CompiledRule, error) {
	out := make([]CompiledRule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("编译危险命令规则 %q 失败: %w", r.Name, err)
		}
		out = append(out, CompiledRule{Rule: r, RE: re})
	}
	return out, nil
}

// MatchLine 用已编译规则匹配命令行：block 优先于 confirm，同动作取切片中第一条命中
func MatchLine(rules []CompiledRule, line string) (Rule, Action, bool) {
	var confirmRule *Rule
	for i := range rules {
		c := &rules[i]
		if c.RE == nil || !c.RE.MatchString(line) {
			continue
		}
		if c.Rule.Action == ActionBlock {
			return c.Rule, ActionBlock, true
		}
		if c.Rule.Action == ActionConfirm && confirmRule == nil {
			r := c.Rule
			confirmRule = &r
		}
	}
	if confirmRule != nil {
		return *confirmRule, ActionConfirm, true
	}
	return Rule{}, "", false
}

// advanceANSI 推进 ANSI 转义序列解析状态，序列字节本身始终原样转发
func (f *LineFilter) advanceANSI(b byte) {
	switch f.ansi {
	case ansiEsc:
		switch b {
		case '[':
			f.ansi = ansiCSI
		case ']':
			f.ansi = ansiOSC
		case 'O':
			f.ansi = ansiSS3
		case 0x1b:
			f.ansi = ansiEsc
		default:
			f.ansi = ansiNone
		}
	case ansiCSI:
		if b == 0x1b {
			f.ansi = ansiEsc
		} else if b >= 0x40 && b <= 0x7e {
			// CSI 终止字节范围为 0x40–0x7E
			f.ansi = ansiNone
		}
	case ansiOSC:
		if b == 0x07 {
			f.ansi = ansiNone
		} else if b == 0x1b {
			f.ansi = ansiOSCEsc
		}
	case ansiOSCEsc:
		switch b {
		case '\\':
			f.ansi = ansiNone
		case 0x1b:
			f.ansi = ansiOSCEsc
		default:
			f.ansi = ansiOSC
		}
	case ansiSS3:
		f.ansi = ansiNone
	}
}

// Feed 处理一个输入 chunk 并按规则产出转发/阻断/确认操作；
// 命中 block 时丢弃 chunk 剩余字节，命中 confirm 时通过 Remaining 返回未处理后缀。
func (f *LineFilter) Feed(chunk []byte, rules []CompiledRule) []FilterOp {
	ops := make([]FilterOp, 0)
	fwd := make([]byte, 0, len(chunk))

	// flushForward 把当前累积的待转发字节作为独立切片输出
	flushForward := func() {
		if len(fwd) == 0 {
			return
		}
		data := append([]byte(nil), fwd...)
		ops = append(ops, FilterOp{Kind: OpForward, Data: data})
		fwd = fwd[:0]
	}

	for i := 0; i < len(chunk); i++ {
		b := chunk[i]

		// ANSI 序列内部字节只转发不缓冲，也不当作行编辑/回车
		if f.ansi != ansiNone {
			fwd = append(fwd, b)
			f.advanceANSI(b)
			continue
		}

		// 跨 chunk 的 \r\n 合并：吞掉紧随 \r 的 \n 并直接转发
		if f.pendingLF {
			f.pendingLF = false
			if b == '\n' {
				fwd = append(fwd, b)
				continue
			}
		}

		switch {
		case b == 0x1b:
			// ESC 开始转义序列，字节原样转发
			fwd = append(fwd, b)
			f.ansi = ansiEsc

		case b == '\r' || b == '\n':
			var newline []byte
			switch {
			case b == '\r':
				if i+1 < len(chunk) && chunk[i+1] == '\n' {
					newline = []byte("\r\n")
					i++
				} else {
					newline = []byte("\r")
					if i == len(chunk)-1 {
						f.pendingLF = true
					}
				}
			default:
				newline = []byte("\n")
			}

			rule, action, matched := MatchLine(rules, string(f.line))
			f.line = f.line[:0]
			if !matched {
				// 未命中：回车字节随原字节一起转发
				fwd = append(fwd, newline...)
				continue
			}
			flushForward()
			switch action {
			case ActionBlock:
				// 丢弃本 chunk 回车后的剩余字节，避免被阻断命令后半段执行
				ops = append(ops, FilterOp{Kind: OpBlock, Rule: rule})
				return ops
			case ActionConfirm:
				remaining := append([]byte(nil), chunk[i+1:]...)
				ops = append(ops, FilterOp{
					Kind:      OpConfirm,
					Rule:      rule,
					Newline:   newline,
					Remaining: remaining,
				})
				return ops
			}

		case b == 0x03 || b == 0x15:
			// Ctrl-C / Ctrl-U 清空当前行缓冲，字节仍转发
			f.line = f.line[:0]
			fwd = append(fwd, b)

		case b == 0x08 || b == 0x7f:
			// 退格按完整 UTF-8 rune 删除末字符，字节仍转发
			if len(f.line) > 0 {
				_, size := utf8.DecodeLastRune(f.line)
				f.line = f.line[:len(f.line)-size]
			}
			fwd = append(fwd, b)

		case b < 0x20:
			// 其他控制字符不进入缓冲，但仍原样转发
			fwd = append(fwd, b)

		default:
			// 普通可打印字节进入行缓冲并转发
			f.line = append(f.line, b)
			fwd = append(fwd, b)
		}
	}

	flushForward()
	return ops
}
