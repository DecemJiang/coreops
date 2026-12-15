// 文件名: matcher_test.go
// 描述: 危险命令输入行匹配状态机与规则编译/匹配纯函数的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package danger

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// rules 按给定规则顺序编译，编译失败直接终止测试
func rules(t *testing.T, rs ...Rule) []CompiledRule {
	t.Helper()
	compiled, err := CompileRules(rs)
	if err != nil {
		t.Fatalf("编译测试规则失败: %v", err)
	}
	return compiled
}

// defaultRules 构造默认的 block `rm\s+-rf\s+/` 与 confirm `reboot` 两条规则
func defaultRules() (Rule, Rule) {
	block := Rule{
		ID:      uuid.New(),
		Name:    "block-rm-rf",
		Pattern: `rm\s+-rf\s+/`,
		Action:  ActionBlock,
		Enabled: true,
	}
	confirm := Rule{
		ID:      uuid.New(),
		Name:    "confirm-reboot",
		Pattern: `reboot`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	return block, confirm
}

// forwarded 拼接所有 OpForward 的输出字节
func forwarded(ops []FilterOp) []byte {
	var out []byte
	for _, op := range ops {
		if op.Kind == OpForward {
			out = append(out, op.Data...)
		}
	}
	return out
}

// countKinds 统计指定动作类型出现次数
func countKinds(ops []FilterOp, kind OpKind) int {
	n := 0
	for _, op := range ops {
		if op.Kind == kind {
			n++
		}
	}
	return n
}

// TestFilterForwardsUnmatchedVerbatim 验证无规则与未命中时原样转发全部字节（含 SSH 控制序列）
func TestFilterForwardsUnmatchedVerbatim(t *testing.T) {
	block, confirm := defaultRules()
	compiled := rules(t, block, confirm)

	// 无规则
	f := NewLineFilter()
	input := []byte("ls -la\r\n")
	ops := f.Feed(input, nil)
	if got := string(forwarded(ops)); got != string(input) {
		t.Fatalf("无规则转发不符: got %q want %q", got, input)
	}
	if len(ops) != 1 || ops[0].Kind != OpForward {
		t.Fatalf("无规则应只产生单个转发操作: %+v", ops)
	}

	// 无命中且含 SSH 控制序列
	f = NewLineFilter()
	input = []byte("\x1b[A\x1b[200~ls\x1b[201~\r\n")
	ops = f.Feed(input, compiled)
	if got := string(forwarded(ops)); got != string(input) {
		t.Fatalf("未命中转发不符: got %q want %q", got, input)
	}
	if countKinds(ops, OpBlock) != 0 || countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("未命中不应产生阻断或确认: %+v", ops)
	}

	// 返回切片应独立于调用方 chunk 缓冲区
	f = NewLineFilter()
	input = []byte("ls -la\n")
	ops = f.Feed(input, nil)
	for i := range input {
		input[i] = 'x'
	}
	if got := string(forwarded(ops)); got != "ls -la\n" {
		t.Fatalf("输出不应引用调用方缓冲区: got %q", got)
	}
}

// TestFilterLineEditing 验证退格删除末字符、Ctrl-C 与 Ctrl-U 清空行缓冲
func TestFilterLineEditing(t *testing.T) {
	block, confirm := defaultRules()
	compiled := rules(t, block, confirm)

	// rebootx + 退格 -> reboot 命中 confirm
	f := NewLineFilter()
	ops := f.Feed([]byte("rebootx\x7f\n"), compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("退格后应命中 confirm: %+v", ops)
	}
	if got := string(forwarded(ops)); got != "rebootx\x7f" {
		t.Fatalf("Confirm 前向转发不符: got %q", got)
	}
	for _, op := range ops {
		if op.Kind == OpConfirm && op.Rule.ID != confirm.ID {
			t.Fatalf("命中规则不符: %+v", op.Rule)
		}
	}

	// Ctrl-C 清空缓冲：阻断命令不再命中，原始字节照常转发
	f = NewLineFilter()
	input := []byte("rm -rf /\x03ls\n")
	ops = f.Feed(input, compiled)
	if countKinds(ops, OpBlock) != 0 || countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("Ctrl-C 后不应命中规则: %+v", ops)
	}
	if got := string(forwarded(ops)); got != string(input) {
		t.Fatalf("Ctrl-C 原字节转发不符: got %q want %q", got, input)
	}

	// Ctrl-U 同样清空缓冲
	f = NewLineFilter()
	input = []byte("rm -rf /\x15ls\n")
	ops = f.Feed(input, compiled)
	if countKinds(ops, OpBlock) != 0 || countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("Ctrl-U 后不应命中规则: %+v", ops)
	}
	if got := string(forwarded(ops)); got != string(input) {
		t.Fatalf("Ctrl-U 原字节转发不符: got %q want %q", got, input)
	}
}

// TestFilterAnsiNotInBuffer 验证 ANSI 转义序列转发但不进入匹配缓冲
func TestFilterAnsiNotInBuffer(t *testing.T) {
	block, confirm := defaultRules()
	anchoredConfirm := Rule{
		ID:      confirm.ID,
		Name:    "confirm-reboot-anchored",
		Pattern: `^reboot$`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	ansiRule := Rule{
		ID:      uuid.New(),
		Name:    "block-ansi-payload",
		Pattern: `A`,
		Action:  ActionBlock,
		Enabled: true,
	}
	compiled := rules(t, block, anchoredConfirm, ansiRule)

	// 方向键 CSI 不进入缓冲，因此规则 A 不会命中
	f := NewLineFilter()
	input := []byte("\x1b[A\n")
	ops := f.Feed(input, compiled)
	if countKinds(ops, OpBlock) != 0 || countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("ANSI 序列不应触发规则: %+v", ops)
	}
	if got := string(forwarded(ops)); got != string(input) {
		t.Fatalf("ANSI 字节应原样转发: got %q want %q", got, input)
	}

	// 括号粘贴序列包裹 reboot，ANSI 不入缓冲，缓冲为 reboot 并命中 confirm
	f = NewLineFilter()
	input = []byte("\x1b[200~reboot\x1b[201~\n")
	ops = f.Feed(input, compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("括号粘贴 reboot 应命中 confirm: %+v", ops)
	}
	if got := string(forwarded(ops)); got != "\x1b[200~reboot\x1b[201~" {
		t.Fatalf("Confirm 前向字节不符: got %q", got)
	}
}

// TestFilterCRLFAndLF 验证 CRLF 作为一个回车、单 LF 回车与普通行单次转发
func TestFilterCRLFAndLF(t *testing.T) {
	block, confirm := defaultRules()
	compiled := rules(t, block, confirm)

	f := NewLineFilter()
	ops := f.Feed([]byte("reboot\r\n"), compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("reboot\\r\\n 应命中 confirm: %+v", ops)
	}
	for _, op := range ops {
		if op.Kind != OpConfirm {
			continue
		}
		if string(op.Newline) != "\r\n" {
			t.Fatalf("CRLF Newline 不符: got %q want %q", op.Newline, "\r\n")
		}
		if op.Rule.ID != confirm.ID {
			t.Fatalf("命中规则不符: %+v", op.Rule)
		}
		if len(op.Remaining) != 0 {
			t.Fatalf("无后续字节时 Remaining 应为空: %q", op.Remaining)
		}
	}

	f = NewLineFilter()
	ops = f.Feed([]byte("reboot\n"), compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("reboot\\n 应命中 confirm: %+v", ops)
	}
	for _, op := range ops {
		if op.Kind == OpConfirm && string(op.Newline) != "\n" {
			t.Fatalf("LF Newline 不符: got %q want %q", op.Newline, "\n")
		}
	}

	f = NewLineFilter()
	ops = f.Feed([]byte("ls\r\n"), compiled)
	if len(ops) != 1 || ops[0].Kind != OpForward {
		t.Fatalf("普通行应单次转发: %+v", ops)
	}
	if got := string(ops[0].Data); got != "ls\r\n" {
		t.Fatalf("普通行转发不符: got %q", got)
	}
}

// TestFilterBlockPriorityAndOrder 验证 block 优先于 confirm 且同动作取规则切片第一条
func TestFilterBlockPriorityAndOrder(t *testing.T) {
	_, confirm := defaultRules()
	confirmRM := Rule{
		ID:      uuid.New(),
		Name:    "confirm-rm",
		Pattern: `rm`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	blockRF := Rule{
		ID:      uuid.New(),
		Name:    "block-rm-rf",
		Pattern: `rm -rf`,
		Action:  ActionBlock,
		Enabled: true,
	}
	// confirm 排在 block 之前，block 仍应优先
	compiled := rules(t, confirmRM, blockRF, confirm)
	f := NewLineFilter()
	ops := f.Feed([]byte("rm -rf /\n"), compiled)
	if countKinds(ops, OpBlock) != 1 {
		t.Fatalf("应命中 block: %+v", ops)
	}
	for _, op := range ops {
		if op.Kind == OpBlock && op.Rule.ID != blockRF.ID {
			t.Fatalf("block 规则选择不符: %+v", op.Rule)
		}
	}

	// 两条 confirm 命中时取规则切片中第一条
	firstConfirm := Rule{
		ID:      uuid.New(),
		Name:    "confirm-first",
		Pattern: `reboot`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	secondConfirm := Rule{
		ID:      uuid.New(),
		Name:    "confirm-second",
		Pattern: `boot`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	compiled = rules(t, firstConfirm, secondConfirm)
	f = NewLineFilter()
	ops = f.Feed([]byte("reboot\n"), compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("应命中 confirm: %+v", ops)
	}
	for _, op := range ops {
		if op.Kind == OpConfirm && op.Rule.ID != firstConfirm.ID {
			t.Fatalf("同动作应取第一条规则: got %+v want %+v", op.Rule, firstConfirm)
		}
	}
}

// TestFilterBlockDropsTail 验证 block 丢弃本 chunk 回车后的剩余字节并清空行缓冲
func TestFilterBlockDropsTail(t *testing.T) {
	block, confirm := defaultRules()
	compiled := rules(t, block, confirm)

	f := NewLineFilter()
	ops := f.Feed([]byte("rm -rf /\nreboot\n"), compiled)
	if len(ops) != 2 || ops[0].Kind != OpForward || ops[1].Kind != OpBlock {
		t.Fatalf("block 结果应仅为 forward + block: %+v", ops)
	}
	if got := string(ops[0].Data); got != "rm -rf /" {
		t.Fatalf("block 前转发不符: got %q", got)
	}
	if ops[1].Rule.ID != block.ID {
		t.Fatalf("block 规则不符: %+v", ops[1].Rule)
	}
	if countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("block 后不应继续匹配后续行: %+v", ops)
	}

	// 下一次 Feed 正常转发
	ops = f.Feed([]byte("ls\n"), compiled)
	if got := string(forwarded(ops)); got != "ls\n" {
		t.Fatalf("block 后下一次输入转发不符: got %q", got)
	}
	if countKinds(ops, OpBlock) != 0 || countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("block 后未命中行不应触发规则: %+v", ops)
	}
}

// TestFilterConfirmReturnsTail 验证 confirm 返回未处理后缀且可再次 Feed 正常转发
func TestFilterConfirmReturnsTail(t *testing.T) {
	block, confirm := defaultRules()
	compiled := rules(t, block, confirm)

	f := NewLineFilter()
	ops := f.Feed([]byte("reboot\nls\n"), compiled)
	if len(ops) != 2 || ops[0].Kind != OpForward || ops[1].Kind != OpConfirm {
		t.Fatalf("confirm 结果应仅为 forward + confirm: %+v", ops)
	}
	if got := string(ops[0].Data); got != "reboot" {
		t.Fatalf("confirm 前转发不符: got %q", got)
	}
	op := ops[1]
	if op.Rule.ID != confirm.ID || string(op.Newline) != "\n" || string(op.Remaining) != "ls\n" {
		t.Fatalf("confirm 操作字段不符: rule=%+v newline=%q remaining=%q", op.Rule, op.Newline, op.Remaining)
	}

	// 新 filter 与同一 filter 再次 Feed Remaining 都只转发 ls\n
	nf := NewLineFilter()
	ops = nf.Feed(op.Remaining, compiled)
	if got := string(forwarded(ops)); got != "ls\n" || countKinds(ops, OpConfirm) != 0 || countKinds(ops, OpBlock) != 0 {
		t.Fatalf("新 filter 重喂 Remaining 结果不符: %+v", ops)
	}
	ops = f.Feed(op.Remaining, compiled)
	if got := string(forwarded(ops)); got != "ls\n" || countKinds(ops, OpConfirm) != 0 || countKinds(ops, OpBlock) != 0 {
		t.Fatalf("原 filter 重喂 Remaining 结果不符: %+v", ops)
	}
}

// TestFilterUTF8Backspace 验证退格按 rune 删除多字节 UTF-8 字符
func TestFilterUTF8Backspace(t *testing.T) {
	confirmUTF8 := Rule{
		ID:      uuid.New(),
		Name:    "confirm-echo-cn",
		Pattern: `^echo 中$`,
		Action:  ActionConfirm,
		Enabled: true,
	}
	compiled := rules(t, confirmUTF8)

	// 删除“中”后为 "echo "，不命中
	f := NewLineFilter()
	ops := f.Feed([]byte("echo 中\x7f\n"), compiled)
	if countKinds(ops, OpConfirm) != 0 {
		t.Fatalf("退格删除整个 rune 后不应命中: %+v", ops)
	}
	if got := string(forwarded(ops)); got != "echo 中\x7f\n" {
		t.Fatalf("未命中转发不符: got %q", got)
	}

	// 删除后重新输入“中”，缓冲为 "echo 中"，命中 confirm
	f = NewLineFilter()
	ops = f.Feed([]byte("echo 中\x7f中\n"), compiled)
	if countKinds(ops, OpConfirm) != 1 {
		t.Fatalf("重输后应命中 confirm: %+v", ops)
	}
	if got := string(forwarded(ops)); got != "echo 中\x7f中" {
		t.Fatalf("confirm 前转发不符: got %q", got)
	}
}

// TestCompileRulesInvalidRegex 验证 CompileRules 在任意规则正则非法时返回错误
func TestCompileRulesInvalidRegex(t *testing.T) {
	block, _ := defaultRules()
	bad := Rule{
		ID:      uuid.New(),
		Name:    "bad-regex",
		Pattern: `(`,
		Action:  ActionBlock,
		Enabled: true,
	}
	if _, err := CompileRules([]Rule{block, bad}); err == nil {
		t.Fatalf("非法正则应返回错误")
	}
	if _, err := CompileRules(nil); err != nil {
		t.Fatalf("空规则列表不应报错: %v", err)
	}
	compiled, err := CompileRules([]Rule{block})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled) != 1 || compiled[0].RE == nil || !compiled[0].RE.MatchString("rm -rf /") {
		t.Fatalf("编译结果不符: %+v", compiled)
	}
	if !strings.Contains(compiled[0].RE.String(), `rm\s+-rf`) {
		t.Fatalf("编译正则内容不符: %q", compiled[0].RE.String())
	}
}
