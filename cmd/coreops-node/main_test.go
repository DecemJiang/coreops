// 文件名: main_test.go
// 描述: 控制节点入口命令行参数测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package main

import (
	"bytes"
	"testing"
)

// TestVersionFlag 验证 --version 输出单行版本号且无需环境配置
func TestVersionFlag(t *testing.T) {
	var buf bytes.Buffer
	if err := run([]string{"--version"}, &buf); err != nil {
		t.Fatalf("run 返回错误: %v", err)
	}
	if got, want := buf.String(), "coreops-node dev\n"; got != want {
		t.Fatalf("stdout = %q, 期望 %q", got, want)
	}
}
