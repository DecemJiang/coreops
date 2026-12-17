// 文件名: scan.go
// 描述: 节点主机扫描帧处理：校验载荷、解密凭据、并发 SSH 认证探测并按输入顺序回传结果
// 作者: 江超欢
// 创建日期: 2026-12-17
package nodeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// hostScanConcurrency 扫描并发 worker 数
	hostScanConcurrency = 32
	// hostScanOverallTimeout 单次扫描整体截止时间
	hostScanOverallTimeout = 90 * time.Second
)

// handleHostScan 处理中心下发的 host_scan 并回 host_scan_result；
// 调用方负责在独立协程中执行，避免大批量扫描阻塞隧道读循环
func (a *Agent) handleHostScan(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	res := a.scanHosts(env.Payload)
	payload, err := json.Marshal(res)
	if err != nil {
		// 结果结构固定可编码，此分支仅作兜底
		payload = []byte(`{"error":"编码扫描结果失败"}`)
	}
	if err := send(tunnel.Envelope{Type: tunnel.TypeHostScanResult, ID: env.ID, Payload: payload}); err != nil {
		log.Printf("节点回传扫描结果失败: %v", err)
	}
}

// scanHosts 解析校验载荷并并发探测全部目标；载荷非法或解密失败时返回顶层 Error
func (a *Agent) scanHosts(raw json.RawMessage) tunnel.HostScanResult {
	var req tunnel.HostScanRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return tunnel.HostScanResult{Error: "扫描载荷非法"}
	}
	if len(req.Targets) == 0 || len(req.Targets) > tunnel.HostScanMaxTargets {
		return tunnel.HostScanResult{Error: "扫描目标数量非法"}
	}
	for _, target := range req.Targets {
		if ip := net.ParseIP(target); ip == nil || ip.To4() == nil {
			return tunnel.HostScanResult{Error: "扫描目标不是合法 IPv4 地址"}
		}
	}
	if req.Port <= 0 || req.Port > 65535 || req.Username == "" || req.CiphertextB64 == "" {
		return tunnel.HostScanResult{Error: "扫描参数不完整"}
	}
	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		return tunnel.HostScanResult{Error: "凭据密文非法"}
	}
	secret, err := a.DecryptCredential(ciphertext)
	if err != nil {
		// 只记失败事实，不输出密文或底层解密细节
		log.Printf("节点主机扫描凭据解密失败")
		return tunnel.HostScanResult{Error: "凭据解密失败"}
	}

	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = tunnel.HostScanDefaultTimeoutMS
	}
	if timeoutMS > tunnel.HostScanMaxTimeoutMS {
		timeoutMS = tunnel.HostScanMaxTimeoutMS
	}
	perTarget := time.Duration(timeoutMS) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), hostScanOverallTimeout)
	defer cancel()

	// 预先填入地址，worker 只写各自索引，保证结果按输入顺序返回
	results := make([]tunnel.HostScanItem, len(req.Targets))
	for i, target := range req.Targets {
		results[i].Address = target
	}
	workers := hostScanConcurrency
	if workers > len(req.Targets) {
		workers = len(req.Targets)
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= len(req.Targets) {
					return
				}
				results[i] = probeHost(ctx, req.Targets[i], req.Port, req.Username, secret, perTarget)
			}
		}()
	}
	wg.Wait()
	return tunnel.HostScanResult{Results: results}
}

// probeHost 探测单个目标；整体或单目标超时、认证失败、连接失败均映射为通用中文原因
func probeHost(parent context.Context, address string, port int, username, secret string, timeout time.Duration) tunnel.HostScanItem {
	item := tunnel.HostScanItem{Address: address}
	if parent.Err() != nil {
		item.Error = "扫描超时"
		return item
	}
	targetCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	fp, err := sshx.Probe(targetCtx, address, port, username, secret)
	if err != nil {
		switch {
		case parent.Err() != nil:
			item.Error = "扫描超时"
		case errors.Is(targetCtx.Err(), context.DeadlineExceeded):
			item.Error = "超时"
		case strings.Contains(err.Error(), "unable to authenticate"):
			item.Error = "认证失败"
		default:
			item.Error = "连接失败"
		}
		return item
	}
	item.OK = true
	item.SSHHostKey = fp
	return item
}
