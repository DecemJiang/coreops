// 文件名: upgrade.go
// 描述: 节点自更新：目录可写自检、拉取升级包并校验大小与 sha256、新版本 --version 自检、原子替换二进制
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/coreops/coreops/internal/tunnel"
)

const (
	// upgradeDownloadTimeout 升级包整体下载超时
	upgradeDownloadTimeout = 5 * time.Minute
	// upgradeSelfCheckTimeout 新二进制 --version 自检超时
	upgradeSelfCheckTimeout = 5 * time.Second
	// upgradeFlushWait 回 replacing 后等待结果帧写出的时间
	upgradeFlushWait = time.Second
	// upgradeNewFileName 下载到二进制目录的临时文件名
	upgradeNewFileName = ".coreops-node.new"
	// upgradePrevSuffix 替换前旧二进制的备份后缀
	upgradePrevSuffix = ".prev"
)

// errBinaryDirNotWritable 二进制目录不可写；错误文案需与中心约定保持一致
var errBinaryDirNotWritable = errors.New("binary dir not writable")

// currentExecutable 返回当前二进制路径；测试可注入 executableFn
func (a *Agent) currentExecutable() (string, error) {
	if a.executableFn != nil {
		return a.executableFn()
	}
	return os.Executable()
}

// exit 退出进程；测试可注入 exitFn 避免真正退出
func (a *Agent) exit(code int) {
	if a.exitFn != nil {
		a.exitFn(code)
		return
	}
	os.Exit(code)
}

// handleUpgrade 处理 node_upgrade 帧：失败只回 failed 不碰当前二进制，成功回 replacing 后退出交由 systemd 拉起
func (a *Agent) handleUpgrade(send func(tunnel.Envelope) error, env tunnel.Envelope) {
	var d tunnel.UpgradeDispatch
	if err := json.Unmarshal(env.Payload, &d); err != nil {
		logNode(a.cfg, "节点升级载荷非法: %v", err)
		a.sendUpgradeResult(send, env.ID, "", "", "failed", "升级载荷非法")
		return
	}
	logNode(a.cfg, "收到节点升级任务 %s，目标版本 %s", d.TaskID, d.Version)
	if err := a.performUpgrade(context.Background(), d); err != nil {
		logNode(a.cfg, "节点升级任务 %s 失败: %v", d.TaskID, err)
		a.sendUpgradeResult(send, env.ID, d.TaskID, d.NodeID, "failed", err.Error())
		return
	}
	a.sendUpgradeResult(send, env.ID, d.TaskID, d.NodeID, "replacing", "")
	// 等待结果帧写出后再退出，避免连接被提前关闭
	time.Sleep(upgradeFlushWait)
	a.exit(0)
}

// sendUpgradeResult 发送 node_upgrade_result 帧，版本号取退出前仍生效的 Version
func (a *Agent) sendUpgradeResult(send func(tunnel.Envelope) error, envID, taskID, nodeID, status, errMsg string) {
	payload, err := json.Marshal(tunnel.UpgradeResult{
		TaskID:        taskID,
		NodeID:        nodeID,
		Status:        status,
		VersionBefore: Version,
		Error:         errMsg,
	})
	if err != nil {
		logNode(a.cfg, "编码升级结果失败: %v", err)
		return
	}
	if err := send(tunnel.Envelope{Type: tunnel.TypeNodeUpgradeResult, ID: envID, Payload: payload}); err != nil {
		logNode(a.cfg, "发送升级结果失败: %v", err)
	}
}

// performUpgrade 执行完整升级流程；任何失败都不改动当前二进制并清理临时文件
func (a *Agent) performUpgrade(ctx context.Context, d tunnel.UpgradeDispatch) error {
	current, err := a.currentExecutable()
	if err != nil {
		return fmt.Errorf("获取当前二进制路径: %w", err)
	}
	dir := filepath.Dir(current)
	if err := checkWritableDir(dir); err != nil {
		return err
	}
	if d.DownloadPath == "" || !strings.HasPrefix(d.DownloadPath, "/") {
		return errors.New("升级包下载路径非法")
	}
	if len(d.SHA256) != 64 {
		return errors.New("升级包校验和非法")
	}
	if _, err := hex.DecodeString(d.SHA256); err != nil {
		return errors.New("升级包校验和非法")
	}
	if d.Size <= 0 {
		return errors.New("升级包大小非法")
	}
	downloadURL, err := centerURL(a.cfg.ServerURL, "https", d.DownloadPath)
	if err != nil {
		return err
	}
	newPath := filepath.Join(dir, upgradeNewFileName)
	if err := a.downloadPackage(ctx, downloadURL, newPath, d.SHA256, d.Size); err != nil {
		return err
	}
	replaced := false
	defer func() {
		if !replaced {
			_ = os.Remove(newPath)
		}
	}()
	if err := os.Chmod(newPath, 0o755); err != nil {
		return fmt.Errorf("设置新版本可执行权限: %w", err)
	}
	if err := selfCheckBinary(ctx, newPath, d.Version); err != nil {
		return err
	}
	if err := a.selfReplace(newPath); err != nil {
		return err
	}
	replaced = true
	return nil
}

// checkWritableDir 通过创建并删除临时文件自检二进制目录可写
func checkWritableDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return errBinaryDirNotWritable
	}
	f, err := os.CreateTemp(dir, ".coreops-node-check-*")
	if err != nil {
		return errBinaryDirNotWritable
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// downloadPackage 流式下载升级包到 dest，限制写入大小并校验长度与 sha256；失败时删除临时文件
func (a *Agent) downloadPackage(ctx context.Context, url, dest, wantSHA string, wantSize int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("构造升级包下载请求: %w", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   a.tlsConfig.Clone(),
			ForceAttemptHTTP2: false,
		},
		Timeout: upgradeDownloadTimeout,
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("下载升级包失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载升级包失败: HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("创建临时升级文件失败: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(dest)
	}
	// shortcut: 单次下载，失败由任务重试
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, wantSize+1))
	if err != nil {
		cleanup()
		return fmt.Errorf("下载升级包中断: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("写入升级包失败: %w", err)
	}
	if n != wantSize {
		_ = os.Remove(dest)
		return fmt.Errorf("升级包大小不一致: 期望 %d 实际 %d", wantSize, n)
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), wantSHA) {
		_ = os.Remove(dest)
		return errors.New("升级包校验和不一致")
	}
	return nil
}

// selfCheckBinary 执行新二进制 --version，去空白后必须严格等于 "coreops-node <version>"
func selfCheckBinary(ctx context.Context, path, wantVersion string) error {
	ctx, cancel := context.WithTimeout(ctx, upgradeSelfCheckTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").Output()
	if err != nil {
		return fmt.Errorf("新版本自检失败: %w", err)
	}
	got := strings.TrimSpace(string(out))
	if got != "coreops-node "+wantVersion {
		return fmt.Errorf("新版本自检版本不匹配: %q", got)
	}
	return nil
}

// selfReplace 用 newPath 替换当前二进制
func (a *Agent) selfReplace(newPath string) error {
	current, err := a.currentExecutable()
	if err != nil {
		return fmt.Errorf("获取当前二进制路径: %w", err)
	}
	return replaceBinary(current, newPath)
}

// replaceBinary 把 current 改名为 current+".prev"，再把 newPath 改名为 current；
// 第二步失败时尽力恢复旧二进制，避免节点无法启动
func replaceBinary(current, newPath string) error {
	prev := current + upgradePrevSuffix
	// Windows 下 Rename 不覆盖已存在文件，先清理上一次升级遗留的备份
	_ = os.Remove(prev)
	if err := os.Rename(current, prev); err != nil {
		return fmt.Errorf("备份当前二进制失败: %w", err)
	}
	if err := os.Rename(newPath, current); err != nil {
		if rerr := os.Rename(prev, current); rerr != nil {
			return fmt.Errorf("安装新版本失败: %w（恢复旧版本也失败: %v）", err, rerr)
		}
		return fmt.Errorf("安装新版本失败: %w", err)
	}
	return nil
}
