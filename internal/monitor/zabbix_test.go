// 文件名: zabbix_test.go
// 描述: Zabbix 只读 JSON-RPC 客户端的单元测试（使用 httptest 假服务）
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rpcTestRequest 测试用 JSON-RPC 请求结构
type rpcTestRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Auth    string          `json:"auth"`
}

// decodeRPCRequest 解析假服务收到的 JSON-RPC 请求
func decodeRPCRequest(t *testing.T, r *http.Request) rpcTestRequest {
	t.Helper()
	var req rpcTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		t.Fatalf("解析请求失败: %v", err)
	}
	return req
}

// writeRPCResult 向客户端返回 JSON-RPC result
func writeRPCResult(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  result,
	})
}

// TestHTTPClientHostsParsesInterfaces 校验 host.get 解析与主接口选择规则
func TestHTTPClientHostsParsesInterfaces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization 头不正确: %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type 头不正确: %q", got)
		}
		req := decodeRPCRequest(t, r)
		if req.Method != "host.get" {
			t.Errorf("期望 host.get，实际 %s", req.Method)
		}
		if req.Auth != "test-token" {
			t.Errorf("auth 字段不正确: %q", req.Auth)
		}
		writeRPCResult(w, []map[string]any{
			{
				"hostid": "10084",
				"host":   "web-01",
				"name":   "Web Server 01",
				"status": "0",
				"interfaces": []map[string]string{
					{"ip": "10.0.0.1", "type": "1", "main": "1", "default": "0"},
					{"ip": "10.0.0.2", "type": "1", "main": "0", "default": "0"},
					{"ip": "10.0.0.9", "type": "2", "main": "1", "default": "1"},
					{"ip": "10.0.0.10", "type": "1", "main": "1", "default": "1"},
				},
			},
			{
				"hostid": "10085",
				"host":   "db-01",
				"name":   "",
				"status": "1",
				"interfaces": []map[string]string{
					{"ip": "", "type": "1", "main": "1", "default": "1"},
					{"ip": "192.168.1.5", "type": "1", "main": "0", "default": "0"},
					{"ip": "192.168.1.6", "type": "1", "main": "0", "default": "0"},
				},
			},
		})
	}))
	defer server.Close()

	client := NewHTTPClient()
	hosts, err := client.Hosts(context.Background(), server.URL, "test-token")
	if err != nil {
		t.Fatalf("Hosts 失败: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("期望 2 台主机，实际 %d", len(hosts))
	}
	h1 := hosts[0]
	if h1.ZabbixHostID != "10084" || h1.TechnicalName != "web-01" || h1.Name != "Web Server 01" || h1.IP != "10.0.0.10" || !h1.Monitored {
		t.Fatalf("主机1解析错误: %+v", h1)
	}
	h2 := hosts[1]
	if h2.ZabbixHostID != "10085" || h2.TechnicalName != "db-01" || h2.Name != "db-01" || h2.IP != "192.168.1.5" || h2.Monitored {
		t.Fatalf("主机2解析错误: %+v", h2)
	}
}

// TestHTTPClientProblemsAndTriggerHosts 校验 problem.get 解析、trigger.get 分批与空列表短路
func TestHTTPClientProblemsAndTriggerHosts(t *testing.T) {
	var mu sync.Mutex
	triggerCalls := 0
	var batches []int
	var authHeaders []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := decodeRPCRequest(t, r)
		switch req.Method {
		case "problem.get":
			writeRPCResult(w, []map[string]string{
				{
					"eventid":      "5001",
					"objectid":     "3001",
					"name":         "CPU high",
					"severity":     "4",
					"clock":        "1700000000",
					"r_eventid":    "0",
					"r_clock":      "0",
					"acknowledged": "0",
				},
				{
					"eventid":      "5002",
					"objectid":     "3002",
					"name":         "Disk full",
					"severity":     "2",
					"clock":        "1700000100",
					"r_eventid":    "5002",
					"r_clock":      "1700000200",
					"acknowledged": "1",
				},
			})
		case "trigger.get":
			var params struct {
				TriggerIDs []string `json:"triggerids"`
			}
			if err := json.Unmarshal(req.Params, &params); err != nil {
				t.Errorf("解析 trigger.get 参数失败: %v", err)
			}
			mu.Lock()
			triggerCalls++
			batches = append(batches, len(params.TriggerIDs))
			authHeaders = append(authHeaders, r.Header.Get("Authorization"))
			mu.Unlock()
			result := make([]map[string]any, 0, len(params.TriggerIDs))
			for _, id := range params.TriggerIDs {
				result = append(result, map[string]any{
					"triggerid": id,
					"hosts":     []map[string]string{{"hostid": "h-" + id}},
				})
			}
			writeRPCResult(w, result)
		default:
			t.Errorf("意外方法: %s", req.Method)
		}
	}))
	defer server.Close()

	client := NewHTTPClient()
	problems, err := client.Problems(context.Background(), server.URL, "secret-token")
	if err != nil {
		t.Fatalf("Problems 失败: %v", err)
	}
	if len(problems) != 2 {
		t.Fatalf("期望 2 条问题，实际 %d", len(problems))
	}
	p1 := problems[0]
	if p1.EventID != "5001" || p1.TriggerID != "3001" || p1.Name != "CPU high" || p1.Severity != 4 ||
		!p1.Clock.Equal(time.Unix(1700000000, 0)) || p1.Resolved || p1.ResolvedAt != nil || p1.Acknowledged {
		t.Fatalf("未恢复问题解析错误: %+v", p1)
	}
	p2 := problems[1]
	if p2.EventID != "5002" || p2.TriggerID != "3002" || p2.Severity != 2 ||
		!p2.Clock.Equal(time.Unix(1700000100, 0)) || !p2.Resolved || p2.ResolvedAt == nil ||
		!p2.ResolvedAt.Equal(time.Unix(1700000200, 0)) || !p2.Acknowledged {
		t.Fatalf("已恢复问题解析错误: %+v", p2)
	}

	// 空列表不发请求
	emptyMap, err := client.TriggerHosts(context.Background(), server.URL, "secret-token", nil)
	if err != nil || len(emptyMap) != 0 {
		t.Fatalf("空 triggerIDs 应返回空 map: map=%v err=%v", emptyMap, err)
	}
	mu.Lock()
	if triggerCalls != 0 {
		t.Fatalf("空 triggerIDs 不应发请求，实际 %d 次", triggerCalls)
	}
	mu.Unlock()

	ids := make([]string, 1200)
	for i := range ids {
		ids[i] = fmt.Sprintf("t%d", i)
	}
	hostsByTrigger, err := client.TriggerHosts(context.Background(), server.URL, "secret-token", ids)
	if err != nil {
		t.Fatalf("TriggerHosts 失败: %v", err)
	}
	if len(hostsByTrigger) != 1200 {
		t.Fatalf("期望 1200 个 trigger 映射，实际 %d", len(hostsByTrigger))
	}
	if got := hostsByTrigger["t1199"]; len(got) != 1 || got[0] != "h-t1199" {
		t.Fatalf("trigger 主机关联错误: %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if triggerCalls < 3 {
		t.Fatalf("1200 个 triggerid 应至少分 3 次请求，实际 %d 次", triggerCalls)
	}
	total := 0
	for _, n := range batches {
		if n > 500 {
			t.Fatalf("单批 triggerid 超过 500: %d", n)
		}
		total += n
	}
	if total != 1200 {
		t.Fatalf("分批总数应为 1200，实际 %d", total)
	}
	for _, h := range authHeaders {
		if h != "Bearer secret-token" {
			t.Fatalf("Authorization 头不正确: %q", h)
		}
	}
}

// TestHTTPClientItemsBatchesAndParses 校验 item.get 分批、filter.key_ 与指标映射
func TestHTTPClientItemsBatchesAndParses(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	var batchSizes []int
	var filterKeys []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := decodeRPCRequest(t, r)
		if req.Method != "item.get" {
			t.Errorf("期望 item.get，实际 %s", req.Method)
		}
		var params struct {
			HostIDs []string `json:"hostids"`
			Filter  struct {
				Key []string `json:"key_"`
			} `json:"filter"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			t.Errorf("解析 item.get 参数失败: %v", err)
		}
		mu.Lock()
		calls++
		batchSizes = append(batchSizes, len(params.HostIDs))
		filterKeys = params.Filter.Key
		mu.Unlock()
		writeRPCResult(w, []map[string]string{
			{
				"itemid":    "i1",
				"hostid":    "h1",
				"key_":      "system.cpu.load[percpu,avg1]",
				"lastvalue": "0.42",
				"lastclock": "1700000000",
				"units":     "",
				"name":      "CPU load",
			},
			{
				"itemid":    "i2",
				"hostid":    "h1",
				"key_":      "system.cpu.load[percpu,avg1]",
				"lastvalue": "0.55",
				"lastclock": "1700000100",
				"units":     "",
				"name":      "CPU load newer",
			},
			{
				"itemid":    "i3",
				"hostid":    "h2",
				"key_":      "vm.memory.size[pused]",
				"lastvalue": "61.5",
				"lastclock": "1700000200",
				"units":     "%",
				"name":      "Memory used",
			},
		})
	}))
	defer server.Close()

	client := NewHTTPClient()
	keys := []string{"system.cpu.load[percpu,avg1]", "vm.memory.size[pused]"}

	emptyMap, err := client.Items(context.Background(), server.URL, "secret-token", nil, keys)
	if err != nil || len(emptyMap) != 0 {
		t.Fatalf("空 hostIDs 应返回空 map: map=%v err=%v", emptyMap, err)
	}
	mu.Lock()
	if calls != 0 {
		t.Fatalf("空 hostIDs 不应发请求，实际 %d 次", calls)
	}
	mu.Unlock()

	emptyKeys, err := client.Items(context.Background(), server.URL, "secret-token", []string{"h1"}, nil)
	if err != nil || len(emptyKeys) != 0 {
		t.Fatalf("空 itemKeys 应返回空 map: map=%v err=%v", emptyKeys, err)
	}
	mu.Lock()
	if calls != 0 {
		t.Fatalf("空 itemKeys 不应发请求，实际 %d 次", calls)
	}
	mu.Unlock()

	hostIDs := make([]string, 450)
	for i := range hostIDs {
		hostIDs[i] = fmt.Sprintf("h%d", i)
	}
	metrics, err := client.Items(context.Background(), server.URL, "secret-token", hostIDs, keys)
	if err != nil {
		t.Fatalf("Items 失败: %v", err)
	}
	mu.Lock()
	if calls != 3 {
		t.Fatalf("450 个 hostid 应分 3 批，实际 %d 次", calls)
	}
	total := 0
	for _, n := range batchSizes {
		if n > 200 {
			t.Fatalf("单批 hostid 超过 200: %d", n)
		}
		total += n
	}
	if total != 450 {
		t.Fatalf("分批总数应为 450，实际 %d", total)
	}
	if len(filterKeys) != 2 || filterKeys[0] != keys[0] || filterKeys[1] != keys[1] {
		t.Fatalf("filter.key_ 不正确: %v", filterKeys)
	}
	mu.Unlock()

	cpu, ok := metrics["h1"]["system.cpu.load[percpu,avg1]"]
	if !ok {
		t.Fatalf("缺少 h1 CPU 指标: %v", metrics)
	}
	if cpu.Value != "0.55" || cpu.Units != "" || cpu.Clock == nil || !cpu.Clock.Equal(time.Unix(1700000100, 0)) {
		t.Fatalf("h1 CPU 指标应取最新 lastclock: %+v", cpu)
	}
	mem, ok := metrics["h2"]["vm.memory.size[pused]"]
	if !ok {
		t.Fatalf("缺少 h2 内存指标: %v", metrics)
	}
	if mem.Value != "61.5" || mem.Units != "%" || mem.Clock == nil || !mem.Clock.Equal(time.Unix(1700000200, 0)) {
		t.Fatalf("h2 内存指标解析错误: %+v", mem)
	}
}

// TestHTTPClientJSONRPCErrorSanitized 校验 JSON-RPC 错误脱敏、截断且不含 Token
func TestHTTPClientJSONRPCErrorSanitized(t *testing.T) {
	const token = "super-secret-token-123"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"error": map[string]any{
				"code":    -32602,
				"message": token + " " + strings.Repeat("A", 600),
				"data":    token + " extra data",
			},
		})
	}))
	defer server.Close()

	client := NewHTTPClient()
	_, err := client.Problems(context.Background(), server.URL, token)
	if err == nil {
		t.Fatal("期望返回错误")
	}
	msg := err.Error()
	if !strings.Contains(msg, "problem.get") {
		t.Fatalf("错误应包含方法名: %q", msg)
	}
	if strings.Contains(msg, token) {
		t.Fatalf("错误不应包含 Token: %q", msg)
	}
	if len([]rune(msg)) > 500 {
		t.Fatalf("错误长度应 <= 500，实际 %d", len([]rune(msg)))
	}
	if !strings.Contains(msg, "-32602") {
		t.Fatalf("错误应包含错误码: %q", msg)
	}
}

// TestHTTPClientRejectsRedirect 校验不跟随重定向且不向重定向目标转发 Token
func TestHTTPClientRejectsRedirect(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		writeRPCResult(w, []any{})
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	client := NewHTTPClient()
	_, err := client.Hosts(context.Background(), redirector.URL, "secret-token")
	if err == nil {
		t.Fatal("重定向应返回错误")
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("错误不应包含 Token: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("重定向目标不应收到请求，实际 %d 次", targetHits.Load())
	}
}

// TestHTTPClientTimeout 校验超时配置生效并返回超时错误
func TestHTTPClientTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
	}))
	defer server.Close()

	client := NewHTTPClient()
	client.Timeout = 50 * time.Millisecond
	_, err := client.Hosts(context.Background(), server.URL, "secret-token")
	if err == nil {
		t.Fatal("期望超时错误")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("期望 context.DeadlineExceeded，实际: %v", err)
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("错误不应包含 Token: %v", err)
	}
}

// TestHTTPClientMalformedNumbers 校验 severity/clock/status 非数字返回错误
func TestHTTPClientMalformedNumbers(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		response any
		call     func(c *HTTPClient, endpoint string) error
	}{
		{
			name:   "severity 非数字",
			method: "problem.get",
			response: []map[string]string{{
				"eventid": "1", "objectid": "2", "name": "x", "severity": "high",
				"clock": "1700000000", "r_eventid": "0", "r_clock": "0", "acknowledged": "0",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Problems(context.Background(), endpoint, "secret-token")
				return err
			},
		},
		{
			name:   "clock 非数字",
			method: "problem.get",
			response: []map[string]string{{
				"eventid": "1", "objectid": "2", "name": "x", "severity": "3",
				"clock": "not-a-time", "r_eventid": "0", "r_clock": "0", "acknowledged": "0",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Problems(context.Background(), endpoint, "secret-token")
				return err
			},
		},
		{
			name:   "host status 非数字",
			method: "host.get",
			response: []map[string]any{{
				"hostid": "1", "host": "h", "name": "h", "status": "bad",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Hosts(context.Background(), endpoint, "secret-token")
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req := decodeRPCRequest(t, r)
				if req.Method != tc.method {
					t.Errorf("期望方法 %s，实际 %s", tc.method, req.Method)
				}
				writeRPCResult(w, tc.response)
			}))
			defer server.Close()

			client := NewHTTPClient()
			if err := tc.call(client, server.URL); err == nil {
				t.Fatal("期望数字解析错误")
			}
		})
	}
}

// TestHTTPClientParseErrorsSanitized 校验各类数字解析错误同样脱敏 Token 并截断到 500 字符
func TestHTTPClientParseErrorsSanitized(t *testing.T) {
	const token = "parse-secret-token-456"
	bad := token + " " + strings.Repeat("X", 600)

	cases := []struct {
		name     string
		method   string
		response any
		call     func(c *HTTPClient, endpoint string) error
	}{
		{
			name:   "host status 含 Token 且超长",
			method: "host.get",
			response: []map[string]any{{
				"hostid": token, "host": "h", "name": "h", "status": bad,
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Hosts(context.Background(), endpoint, token)
				return err
			},
		},
		{
			name:   "problem severity 含 Token 且超长",
			method: "problem.get",
			response: []map[string]string{{
				"eventid": "1", "objectid": "2", "name": "x", "severity": bad,
				"clock": "1700000000", "r_eventid": "0", "r_clock": "0", "acknowledged": "0",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Problems(context.Background(), endpoint, token)
				return err
			},
		},
		{
			name:   "problem clock 含 Token 且超长",
			method: "problem.get",
			response: []map[string]string{{
				"eventid": "1", "objectid": "2", "name": "x", "severity": "3",
				"clock": bad, "r_eventid": "0", "r_clock": "0", "acknowledged": "0",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Problems(context.Background(), endpoint, token)
				return err
			},
		},
		{
			name:   "problem r_clock 含 Token 且超长",
			method: "problem.get",
			response: []map[string]string{{
				"eventid": "1", "objectid": "2", "name": "x", "severity": "3",
				"clock": "1700000000", "r_eventid": "0", "r_clock": bad, "acknowledged": "0",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Problems(context.Background(), endpoint, token)
				return err
			},
		},
		{
			name:   "item lastclock 含 Token 且超长",
			method: "item.get",
			response: []map[string]string{{
				"itemid": "1", "hostid": "h1", "key_": "k", "lastvalue": "1",
				"lastclock": bad, "units": "", "name": "n",
			}},
			call: func(c *HTTPClient, endpoint string) error {
				_, err := c.Items(context.Background(), endpoint, token, []string{"h1"}, []string{"k"})
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				req := decodeRPCRequest(t, r)
				if req.Method != tc.method {
					t.Errorf("期望方法 %s，实际 %s", tc.method, req.Method)
				}
				writeRPCResult(w, tc.response)
			}))
			defer server.Close()

			client := NewHTTPClient()
			err := tc.call(client, server.URL)
			if err == nil {
				t.Fatal("期望数字解析错误")
			}
			msg := err.Error()
			if strings.Contains(msg, token) {
				t.Fatalf("解析错误不应包含 Token: %q", msg)
			}
			if len([]rune(msg)) > 500 {
				t.Fatalf("解析错误长度应 <= 500，实际 %d", len([]rune(msg)))
			}
		})
	}
}
