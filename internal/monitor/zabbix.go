// 文件名: zabbix.go
// 描述: Zabbix 只读 JSON-RPC 客户端接口与 HTTP 实现（Bearer 认证、禁重定向、错误脱敏）
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 只读 JSON-RPC 方法白名单
const (
	methodHostGet    = "host.get"
	methodProblemGet = "problem.get"
	methodTriggerGet = "trigger.get"
	methodItemGet    = "item.get"
)

// 批量请求上限与错误信息截断长度
const (
	triggerBatchSize = 500
	itemBatchSize    = 200
	maxErrorLen      = 500
)

// Client 监控拉取所需的 Zabbix 只读客户端接口
type Client interface {
	Hosts(ctx context.Context, endpoint, token string) ([]ZabbixHost, error)
	Problems(ctx context.Context, endpoint, token string) ([]RemoteProblem, error)
	TriggerHosts(ctx context.Context, endpoint, token string, triggerIDs []string) (map[string][]string, error)
	Items(ctx context.Context, endpoint, token string, hostIDs, itemKeys []string) (map[string]map[string]RemoteMetric, error)
}

// HTTPClient 基于 HTTP JSON-RPC 的 Zabbix 客户端
type HTTPClient struct {
	Timeout    time.Duration
	HTTPClient *http.Client
}

// NewHTTPClient 创建默认超时 10s 且拒绝 HTTP 重定向的客户端
func NewHTTPClient() *HTTPClient {
	return &HTTPClient{
		Timeout:    10 * time.Second,
		HTTPClient: newHTTPClient(),
	}
}

// newHTTPClient 构造永不跟随重定向的 http.Client，避免 Token 被转发到其他主机
func newHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirect not allowed")
		},
	}
}

// rpcRequest JSON-RPC 2.0 请求体
type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
	// Zabbix 6.0 只支持 auth 字段认证；同时保留 Bearer 头兼容 7.0+
	// shortcut: 同时发送 auth 字段与 Bearer 头，升级到移除 auth 字段的 Zabbix 版本后删除 Auth
	Auth string `json:"auth,omitempty"`
}

// rpcError JSON-RPC 错误对象（只读取 code/message，data 不对外返回）
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rpcResponse JSON-RPC 2.0 响应体
type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

// sanitizedError 保留原始错误链以支持 errors.Is，同时输出脱敏截断后的消息
type sanitizedError struct {
	msg   string
	cause error
}

// Error 返回脱敏截断后的错误消息
func (e *sanitizedError) Error() string { return e.msg }

// Unwrap 返回原始错误供 errors.Is/As 判断
func (e *sanitizedError) Unwrap() error { return e.cause }

// sanitize 将 Token 替换为 *** 并截断到 500 字符
func sanitize(s, token string) string {
	if token != "" {
		s = strings.ReplaceAll(s, token, "***")
	}
	runes := []rune(s)
	if len(runes) > maxErrorLen {
		runes = runes[:maxErrorLen]
	}
	return string(runes)
}

// wrapSanitized 生成脱敏截断且可 unwrap 的错误
func wrapSanitized(method, token string, cause error) error {
	return &sanitizedError{
		msg:   sanitize(fmt.Sprintf("zabbix %s: %v", method, cause), token),
		cause: cause,
	}
}

// httpClient 返回强制禁重定向的 HTTP 客户端副本
func (c *HTTPClient) httpClient() *http.Client {
	var base *http.Client
	if c != nil && c.HTTPClient != nil {
		base = c.HTTPClient
	} else {
		base = newHTTPClient()
	}
	// 浅拷贝并强制覆盖 CheckRedirect，即使调用方注入了自定义客户端也不跟随重定向
	hc := *base
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirect not allowed")
	}
	return &hc
}

// call 发起单次只读 JSON-RPC 请求并解析 result
func (c *HTTPClient) call(ctx context.Context, endpoint, token, method string, params any, result any) error {
	// 方法白名单：仅允许四个只读方法
	switch method {
	case methodHostGet, methodProblemGet, methodTriggerGet, methodItemGet:
	default:
		return fmt.Errorf("zabbix: method not allowed: %s", sanitize(method, token))
	}

	payload, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params, Auth: token})
	if err != nil {
		return wrapSanitized(method, token, err)
	}

	timeout := 10 * time.Second
	if c != nil && c.Timeout > 0 {
		timeout = c.Timeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return wrapSanitized(method, token, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return wrapSanitized(method, token, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		msg := fmt.Sprintf("zabbix %s: http status %d: %s", method, resp.StatusCode, strings.TrimSpace(string(body)))
		return &sanitizedError{msg: sanitize(msg, token), cause: fmt.Errorf("http status %d", resp.StatusCode)}
	}

	var rpcResp rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return wrapSanitized(method, token, err)
	}
	if rpcResp.Error != nil {
		msg := fmt.Sprintf("zabbix %s: [%d] %s", method, rpcResp.Error.Code, sanitize(rpcResp.Error.Message, token))
		return &sanitizedError{msg: sanitize(msg, token), cause: fmt.Errorf("json-rpc error %d", rpcResp.Error.Code)}
	}
	if err := json.Unmarshal(rpcResp.Result, result); err != nil {
		return wrapSanitized(method, token, err)
	}
	return nil
}

// rawInterface Zabbix 主机接口字段
type rawInterface struct {
	IP      string `json:"ip"`
	Type    string `json:"type"`
	Main    string `json:"main"`
	Default string `json:"default"`
}

// rawHost host.get 返回的主机字段
type rawHost struct {
	HostID     string         `json:"hostid"`
	Host       string         `json:"host"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Interfaces []rawInterface `json:"interfaces"`
}

// Hosts 拉取 Zabbix 主机列表并选出主接口 IP
func (c *HTTPClient) Hosts(ctx context.Context, endpoint, token string) ([]ZabbixHost, error) {
	params := map[string]any{
		"output":           []string{"hostid", "host", "name", "status", "available"},
		"selectInterfaces": []string{"ip", "type", "main", "default"},
	}
	var raw []rawHost
	if err := c.call(ctx, endpoint, token, methodHostGet, params, &raw); err != nil {
		return nil, err
	}

	hosts := make([]ZabbixHost, 0, len(raw))
	for _, r := range raw {
		status, err := strconv.Atoi(r.Status)
		if err != nil {
			return nil, wrapSanitized(methodHostGet, token, fmt.Errorf("host %s invalid status: %w", r.HostID, err))
		}
		name := r.Name
		if name == "" {
			name = r.Host
		}
		hosts = append(hosts, ZabbixHost{
			ZabbixHostID:  r.HostID,
			Name:          name,
			TechnicalName: r.Host,
			IP:            pickHostIP(r.Interfaces),
			Monitored:     status == 0,
		})
	}
	return hosts, nil
}

// pickHostIP 优先选择 main=1 default=1 type=1 的 agent 接口，否则取首个非空 IP 接口
func pickHostIP(interfaces []rawInterface) string {
	fallback := ""
	for _, iface := range interfaces {
		if iface.IP == "" {
			continue
		}
		if iface.Main == "1" && iface.Default == "1" && iface.Type == "1" {
			return iface.IP
		}
		if fallback == "" {
			fallback = iface.IP
		}
	}
	return fallback
}

// rawProblem problem.get 返回的告警字段（数字均为字符串）
type rawProblem struct {
	EventID      string `json:"eventid"`
	ObjectID     string `json:"objectid"`
	Name         string `json:"name"`
	Severity     string `json:"severity"`
	Clock        string `json:"clock"`
	REventID     string `json:"r_eventid"`
	RClock       string `json:"r_clock"`
	Acknowledged string `json:"acknowledged"`
}

// Problems 拉取最近告警（含已恢复）并解析为领域模型
func (c *HTTPClient) Problems(ctx context.Context, endpoint, token string) ([]RemoteProblem, error) {
	params := map[string]any{
		"output": []string{"eventid", "objectid", "name", "severity", "clock", "r_eventid", "r_clock", "acknowledged"},
		"recent": true,
	}
	var raw []rawProblem
	if err := c.call(ctx, endpoint, token, methodProblemGet, params, &raw); err != nil {
		return nil, err
	}

	problems := make([]RemoteProblem, 0, len(raw))
	for _, r := range raw {
		severity, err := strconv.Atoi(r.Severity)
		if err != nil {
			return nil, wrapSanitized(methodProblemGet, token, fmt.Errorf("event %s invalid severity: %w", r.EventID, err))
		}
		clockSec, err := strconv.ParseInt(r.Clock, 10, 64)
		if err != nil {
			return nil, wrapSanitized(methodProblemGet, token, fmt.Errorf("event %s invalid clock: %w", r.EventID, err))
		}
		var rClock int64
		if r.RClock != "" {
			rClock, err = strconv.ParseInt(r.RClock, 10, 64)
			if err != nil {
				return nil, wrapSanitized(methodProblemGet, token, fmt.Errorf("event %s invalid r_clock: %w", r.EventID, err))
			}
		}

		resolved := (r.REventID != "" && r.REventID != "0") || rClock > 0
		var resolvedAt *time.Time
		if resolved && rClock > 0 {
			t := time.Unix(rClock, 0).UTC()
			resolvedAt = &t
		}
		problems = append(problems, RemoteProblem{
			EventID:      r.EventID,
			TriggerID:    r.ObjectID,
			Name:         r.Name,
			Severity:     severity,
			Clock:        time.Unix(clockSec, 0).UTC(),
			Resolved:     resolved,
			ResolvedAt:   resolvedAt,
			Acknowledged: r.Acknowledged == "1",
		})
	}
	return problems, nil
}

// TriggerHosts 按每批最多 500 个 triggerid 拉取 triggerid -> zabbix hostid 列表
func (c *HTTPClient) TriggerHosts(ctx context.Context, endpoint, token string, triggerIDs []string) (map[string][]string, error) {
	result := make(map[string][]string)
	if len(triggerIDs) == 0 {
		return result, nil
	}

	for start := 0; start < len(triggerIDs); start += triggerBatchSize {
		end := start + triggerBatchSize
		if end > len(triggerIDs) {
			end = len(triggerIDs)
		}
		batch := triggerIDs[start:end]
		params := map[string]any{
			"output":      []string{"triggerid"},
			"selectHosts": []string{"hostid"},
			"triggerids":  batch,
		}
		var rows []struct {
			TriggerID string `json:"triggerid"`
			Hosts     []struct {
				HostID string `json:"hostid"`
			} `json:"hosts"`
		}
		if err := c.call(ctx, endpoint, token, methodTriggerGet, params, &rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			hostIDs := make([]string, 0, len(row.Hosts))
			for _, h := range row.Hosts {
				hostIDs = append(hostIDs, h.HostID)
			}
			result[row.TriggerID] = append(result[row.TriggerID], hostIDs...)
		}
	}
	return result, nil
}

// rawItem item.get 返回的指标项字段
type rawItem struct {
	HostID    string `json:"hostid"`
	Key       string `json:"key_"`
	LastValue string `json:"lastvalue"`
	LastClock string `json:"lastclock"`
	Units     string `json:"units"`
}

// Items 按每批最多 200 个 hostid 拉取指标最新值，内层 map 以 item key 为键
func (c *HTTPClient) Items(ctx context.Context, endpoint, token string, hostIDs, itemKeys []string) (map[string]map[string]RemoteMetric, error) {
	result := make(map[string]map[string]RemoteMetric)
	if len(hostIDs) == 0 || len(itemKeys) == 0 {
		return result, nil
	}

	for start := 0; start < len(hostIDs); start += itemBatchSize {
		end := start + itemBatchSize
		if end > len(hostIDs) {
			end = len(hostIDs)
		}
		batch := hostIDs[start:end]
		params := map[string]any{
			"output":  []string{"itemid", "hostid", "key_", "lastvalue", "lastclock", "units", "name"},
			"hostids": batch,
			"filter":  map[string]any{"key_": itemKeys},
		}
		var rows []rawItem
		if err := c.call(ctx, endpoint, token, methodItemGet, params, &rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			var clock *time.Time
			if r.LastClock != "" && r.LastClock != "0" {
				sec, err := strconv.ParseInt(r.LastClock, 10, 64)
				if err != nil {
					return nil, wrapSanitized(methodItemGet, token, fmt.Errorf("item %s invalid lastclock: %w", r.HostID, err))
				}
				t := time.Unix(sec, 0).UTC()
				clock = &t
			}
			if result[r.HostID] == nil {
				result[r.HostID] = make(map[string]RemoteMetric)
			}
			existing, ok := result[r.HostID][r.Key]
			// 同一主机同一 key 多个 item 时保留 lastclock 最新的一条
			if ok && !metricClockNewer(clock, existing.Clock) {
				continue
			}
			result[r.HostID][r.Key] = RemoteMetric{
				Value: r.LastValue,
				Units: r.Units,
				Clock: clock,
			}
		}
	}
	return result, nil
}

// metricClockNewer 判断候选 clock 是否比已有 clock 更新
func metricClockNewer(candidate, existing *time.Time) bool {
	if candidate == nil {
		return false
	}
	if existing == nil {
		return true
	}
	return candidate.After(*existing)
}
