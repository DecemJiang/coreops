// 文件名: recorder_test.go
// 描述: asciicast v2 录制格式测试：头部字段与输出/输入事件行
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestRecorderWritesAsciicastV2 校验头部含 version=2/width/height/env，事件行可解析为 [elapsed,"o"|"i",data]
func TestRecorderWritesAsciicastV2(t *testing.T) {
	var buf bytes.Buffer
	started := time.Unix(1700000000, 0)
	rec := New(&buf, 120, 40, started)
	if err := rec.Output([]byte("hi")); err != nil {
		t.Fatalf("写输出事件: %v", err)
	}
	if err := rec.Input([]byte("x")); err != nil {
		t.Fatalf("写输入事件: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("关闭录制: %v", err)
	}

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("行数 = %d, 期望 1 头部 + 2 事件: %q", len(lines), buf.String())
	}

	var header struct {
		Version   int               `json:"version"`
		Width     int               `json:"width"`
		Height    int               `json:"height"`
		Timestamp int64             `json:"timestamp"`
		Env       map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		t.Fatalf("解析头部: %v", err)
	}
	if header.Version != 2 || header.Width != 120 || header.Height != 40 {
		t.Fatalf("头部 = %+v, 期望 version=2 width=120 height=40", header)
	}
	if header.Timestamp != 1700000000 {
		t.Fatalf("timestamp = %d, 期望 1700000000", header.Timestamp)
	}
	if header.Env["SHELL"] != "/bin/sh" || header.Env["TERM"] != "xterm-256color" {
		t.Fatalf("env = %+v", header.Env)
	}

	var output []any
	if err := json.Unmarshal([]byte(lines[1]), &output); err != nil {
		t.Fatalf("解析输出事件: %v", err)
	}
	if len(output) != 3 || output[1] != "o" || output[2] != "hi" {
		t.Fatalf("输出事件 = %v, 期望 [<elapsed>,\"o\",\"hi\"]", output)
	}
	if _, ok := output[0].(float64); !ok {
		t.Fatalf("elapsed 类型 = %T, 期望 float64", output[0])
	}

	var input []any
	if err := json.Unmarshal([]byte(lines[2]), &input); err != nil {
		t.Fatalf("解析输入事件: %v", err)
	}
	if len(input) != 3 || input[1] != "i" || input[2] != "x" {
		t.Fatalf("输入事件 = %v, 期望 [<elapsed>,\"i\",\"x\"]", input)
	}
}

// TestRecorderCloseIsIdempotent 校验 Close 可重复调用且不追加额外帧
func TestRecorderCloseIsIdempotent(t *testing.T) {
	var buf bytes.Buffer
	rec := New(&buf, 80, 24, time.Now())
	if err := rec.Output([]byte("a")); err != nil {
		t.Fatalf("写输出: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("首次关闭: %v", err)
	}
	before := buf.Len()
	if err := rec.Close(); err != nil {
		t.Fatalf("重复关闭: %v", err)
	}
	if buf.Len() != before {
		t.Fatalf("重复 Close 追加了数据: %d -> %d", before, buf.Len())
	}
}
