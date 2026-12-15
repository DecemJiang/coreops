// 文件名: service_test.go
// 描述: 任务创建服务的无数据库单元测试：请求校验、base64 长度与审计摘要
// 作者: 江超欢
// 创建日期: 2026-12-15
package task

import (
	"errors"
	"strings"
	"testing"

	"github.com/coreops/coreops/internal/tunnel"
)

// validCommandRequest 构造一个通过校验的 command 请求
func validCommandRequest() CreateRequest {
	return CreateRequest{
		Kind:    "command",
		Target:  TargetSpec{Tag: "env=prod"},
		Command: "echo hi",
		Strategy: Strategy{
			BatchSize:      10,
			Concurrency:    10,
			OnFailure:      "continue",
			TimeoutSeconds: 300,
		},
	}
}

// TestValidateCreateRequestCommandXorScript 校验 command 与 script_b64 必须恰好一个
func TestValidateCreateRequestCommandXorScript(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*CreateRequest)
		wantErr bool
	}{
		{name: "仅 command", mutate: func(r *CreateRequest) {}},
		{name: "仅 script", mutate: func(r *CreateRequest) {
			r.Command = ""
			r.ScriptB64 = "ZWNobyBoaQ=="
		}},
		{name: "两者都有", mutate: func(r *CreateRequest) { r.ScriptB64 = "ZWNobyBoaQ==" }, wantErr: true},
		{name: "两者都无", mutate: func(r *CreateRequest) { r.Command = "" }, wantErr: true},
		{name: "command 超 64KiB", mutate: func(r *CreateRequest) {
			r.Command = strings.Repeat("a", 64*1024+1)
		}, wantErr: true},
		{name: "未知 kind", mutate: func(r *CreateRequest) { r.Kind = "rollback" }, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validCommandRequest()
			tc.mutate(&req)
			err := validateCreateRequest(&req)
			if tc.wantErr && !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, 期望 ErrInvalid", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("无误期望却返回 err = %v", err)
			}
		})
	}
}

// TestValidateCreateRequestStrategy 校验策略默认值与范围限制
func TestValidateCreateRequestStrategy(t *testing.T) {
	// 零值策略填充默认值
	req := validCommandRequest()
	req.Strategy = Strategy{OnFailure: "continue"}
	if err := validateCreateRequest(&req); err != nil {
		t.Fatalf("默认策略校验失败: %v", err)
	}
	if req.Strategy.TimeoutSeconds != 300 || req.Strategy.BatchSize != 10 || req.Strategy.Concurrency != 10 {
		t.Fatalf("默认策略 = %+v", req.Strategy)
	}

	invalid := []Strategy{
		{BatchSize: 10, Concurrency: 10, OnFailure: "", TimeoutSeconds: 300},
		{BatchSize: 10, Concurrency: 10, OnFailure: "retry", TimeoutSeconds: 300},
		{BatchSize: 10, Concurrency: 10, OnFailure: "continue", TimeoutSeconds: -1},
		{BatchSize: 10, Concurrency: 10, OnFailure: "continue", TimeoutSeconds: 3601},
		{BatchSize: 0, Concurrency: 51, OnFailure: "stop", TimeoutSeconds: 300},
		{BatchSize: -1, Concurrency: 10, OnFailure: "stop", TimeoutSeconds: 300},
	}
	for _, st := range invalid {
		req := validCommandRequest()
		req.Strategy = st
		if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
			t.Fatalf("策略 %+v err = %v, 期望 ErrInvalid", st, err)
		}
	}
}

// TestValidateCreateRequestDeployFiles 校验 deploy 必须有文件且 base64 长度合法
func TestValidateCreateRequestDeployFiles(t *testing.T) {
	req := CreateRequest{
		Kind:     "deploy",
		Target:   TargetSpec{Tag: "env=prod"},
		Strategy: Strategy{OnFailure: "stop"},
	}
	if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("空文件 err = %v, 期望 ErrInvalid", err)
	}
	req.Files = []tunnel.FileSpec{{Path: "/tmp/a", DataB64: "QUJD"}}
	if err := validateCreateRequest(&req); err != nil {
		t.Fatalf("合法 deploy err = %v", err)
	}
	if req.Strategy.TimeoutSeconds != 300 || req.Strategy.BatchSize != 10 || req.Strategy.Concurrency != 10 {
		t.Fatalf("deploy 默认策略 = %+v", req.Strategy)
	}
	req.Files = []tunnel.FileSpec{{Path: "/tmp/a", DataB64: "bad"}}
	if err := validateCreateRequest(&req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("非法 base64 长度 err = %v, 期望 ErrInvalid", err)
	}
}

// TestDecodedBase64Len 校验 base64 解码长度计算（含 padding）
func TestDecodedBase64Len(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"", 0, true},
		{"QUJD", 3, true},
		{"QQ==", 1, true},
		{"QUI=", 2, true},
		{"abc", 0, false},
	}
	for _, tc := range cases {
		got, ok := decodedBase64Len(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("decodedBase64Len(%q) = (%d,%v), 期望 (%d,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestCommandSummary 校验审计命令摘要：截断 120 字符、脚本只记 script
func TestCommandSummary(t *testing.T) {
	req := validCommandRequest()
	req.Command = strings.Repeat("命", 130)
	if got := commandSummary(req); len([]rune(got)) != 120 {
		t.Fatalf("摘要长度 = %d, 期望 120", len([]rune(got)))
	}
	req = validCommandRequest()
	req.Command = ""
	req.ScriptB64 = "ZWNobyBoaQ=="
	if got := commandSummary(req); got != "script" {
		t.Fatalf("脚本摘要 = %q, 期望 script", got)
	}
}
