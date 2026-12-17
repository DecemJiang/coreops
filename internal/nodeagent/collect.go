// 文件名: collect.go
// 描述: 节点主机信息采集帧处理：校验载荷、解密凭据、固定指纹 SSH 执行只读采集脚本并解析结果
// 作者: 江超欢
// 创建日期: 2026-12-17
package nodeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/coreops/coreops/internal/sshx"
	"github.com/coreops/coreops/internal/tunnel"
)

// hostCollectMaxTimeoutMS 单次主机信息采集超时上限（毫秒）
const hostCollectMaxTimeoutMS = 30000

// collectScript 固定只读采集脚本：只输出 HOST/OS/CPU/MEM(kB)/DISK(KiB) 行，
// 不拼接任何请求字段，也不包含写操作
const collectScript = `hostname 2>/dev/null | sed 's/^/HOST=/'
os=""
if [ -r /etc/os-release ]; then
  os=$( . /etc/os-release 2>/dev/null; printf '%s' "$PRETTY_NAME" )
fi
if [ -z "$os" ]; then
  os=$(uname -s 2>/dev/null)
fi
printf 'OS=%s\n' "$os"
cpu=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)
printf 'CPU=%s\n' "$cpu"
mem=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null)
printf 'MEM=%s\n' "$mem"
disk=$(df -Pk / 2>/dev/null | awk 'NR==2{print $2}')
printf 'DISK=%s\n' "$disk"
`

// handleHostCollect 处理中心下发的 host_collect 并回 host_collect_result；
// 调用方负责在独立协程中执行，避免 SSH 采集阻塞隧道读循环
func (a *Agent) handleHostCollect(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	res := a.collectHost(env.Payload)
	payload, err := json.Marshal(res)
	if err != nil {
		// 结果结构固定可编码，此分支仅作兜底
		payload = []byte(`{"status":"failed","error":"编码采集结果失败"}`)
	}
	if err := send(tunnel.Envelope{Type: tunnel.TypeHostCollectResult, ID: env.ID, Payload: payload}); err != nil {
		log.Printf("节点回传主机信息失败: %v", err)
	}
}

// collectHost 校验载荷与凭据、连接目标执行固定脚本并解析结构化主机信息
func (a *Agent) collectHost(raw json.RawMessage) tunnel.HostCollectResult {
	var req tunnel.HostCollectRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return tunnel.HostCollectResult{Status: "failed", Error: "采集载荷非法"}
	}
	if req.Address == "" || req.Port <= 0 || req.Port > 65535 || req.Username == "" || req.CiphertextB64 == "" || req.HostKeyFP == "" {
		return tunnel.HostCollectResult{Status: "failed", Error: "采集参数不完整"}
	}
	ciphertext, err := base64.StdEncoding.DecodeString(req.CiphertextB64)
	if err != nil {
		return tunnel.HostCollectResult{Status: "failed", Error: "凭据密文非法"}
	}
	secret, err := a.DecryptCredential(ciphertext)
	if err != nil {
		// 只记失败事实，不输出密文或底层解密细节
		log.Printf("节点主机信息采集凭据解密失败")
		return tunnel.HostCollectResult{Status: "failed", Error: "凭据解密失败"}
	}

	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = tunnel.HostCollectTimeoutMS
	}
	if timeoutMS > hostCollectMaxTimeoutMS {
		timeoutMS = hostCollectMaxTimeoutMS
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()

	client, _, err := sshx.Dial(ctx, req.Address, req.Port, req.Username, secret, req.HostKeyFP)
	if err != nil {
		log.Printf("节点主机信息采集连接 %s 失败: %v", req.Address, err)
		switch {
		case errors.Is(err, sshx.ErrHostKeyMismatch):
			return tunnel.HostCollectResult{Status: "failed", Error: "主机密钥指纹不匹配"}
		case ctx.Err() != nil:
			return tunnel.HostCollectResult{Status: "failed", Error: "采集超时"}
		default:
			return tunnel.HostCollectResult{Status: "failed", Error: "连接主机失败"}
		}
	}
	defer client.Close()
	// ctx 取消或超时时主动关闭连接，保证 NewSession 与 Run 等阻塞调用及时返回
	stopClose := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClose()

	session, err := client.NewSession()
	if err != nil {
		log.Printf("节点主机信息采集创建 SSH 会话失败: %v", err)
		if ctx.Err() != nil {
			return tunnel.HostCollectResult{Status: "failed", Error: "采集超时"}
		}
		return tunnel.HostCollectResult{Status: "failed", Error: "创建 SSH 会话失败"}
	}
	defer session.Close()

	stdout := newLimitedBuffer(execOutputLimit)
	session.Stdout = stdout
	session.Stderr = io.Discard
	session.Stdin = strings.NewReader(collectScript)

	done := make(chan error, 1)
	go func() { done <- session.Run("sh -s") }()

	var runErr error
	select {
	case runErr = <-done:
	case <-ctx.Done():
		// 超时主动关闭会话与连接，保证 Run 协程及时返回
		_ = session.Close()
		_ = client.Close()
		<-done
		return tunnel.HostCollectResult{Status: "failed", Error: "采集超时"}
	}
	if runErr != nil {
		log.Printf("节点主机信息采集执行失败: %v", runErr)
		if ctx.Err() != nil {
			return tunnel.HostCollectResult{Status: "failed", Error: "采集超时"}
		}
		return tunnel.HostCollectResult{Status: "failed", Error: "采集失败"}
	}

	hostname, osName, cpu, memMB, diskGB := parseCollectOutput(string(stdout.Bytes()))
	if hostname == "" && osName == "" && cpu == nil && memMB == nil && diskGB == nil {
		return tunnel.HostCollectResult{Status: "failed", Error: "未采集到主机信息"}
	}
	return tunnel.HostCollectResult{
		Status:   "ok",
		Hostname: hostname,
		OS:       osName,
		CPUCores: cpu,
		MemMB:    memMB,
		DiskGB:   diskGB,
	}
}

// parseCollectOutput 逐行解析 KEY=VALUE 采集输出；缺失或非法数值字段为 nil
func parseCollectOutput(stdout string) (hostname, osName string, cpu, memMB, diskGB *int) {
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSuffix(line, "\r")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "HOST":
			if hostname == "" {
				hostname = val
			}
		case "OS":
			if osName == "" {
				osName = val
			}
		case "CPU":
			if cpu == nil {
				if n, ok := parsePositiveInt64(val); ok {
					v := int(n)
					cpu = &v
				}
			}
		case "MEM":
			if memMB == nil {
				if n, ok := parsePositiveInt64(val); ok {
					// kB 四舍五入为 MiB
					v := int((n + 512) / 1024)
					memMB = &v
				}
			}
		case "DISK":
			if diskGB == nil {
				if n, ok := parsePositiveInt64(val); ok {
					// KiB 四舍五入为 GiB
					v := int((n + 512*1024) / (1024 * 1024))
					diskGB = &v
				}
			}
		}
	}
	return hostname, osName, cpu, memMB, diskGB
}

// parsePositiveInt64 解析正整数，非法或 ≤0 返回 false
func parsePositiveInt64(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
