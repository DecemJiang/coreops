// 文件名: backupcleanup.go
// 描述: 节点备份保留期清理：启动与每日扫描删除超过保留期的备份目录
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// defaultBackupRetentionDays 默认备份保留天数
const defaultBackupRetentionDays = 7

// backupCleanupInterval 每日清理间隔
const backupCleanupInterval = 24 * time.Hour

// cleanupExpiredBackups 删除 <DataDir>/backups 下最晚修改时间早于保留期的备份目录并返回删除数量；
// 失败只记日志不阻塞调用方
func cleanupExpiredBackups(dataDir string, retentionDays int, now time.Time) int {
	if retentionDays <= 0 {
		retentionDays = defaultBackupRetentionDays
	}
	root := filepath.Join(dataDir, "backups")
	entries, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("扫描备份目录 %s 失败: %v", root, err)
		}
		return 0
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	removed := 0
	for _, entry := range entries {
		p := filepath.Join(root, entry.Name())
		newest, err := newestModTime(p)
		if err != nil {
			log.Printf("检查备份 %s 失败: %v", p, err)
			continue
		}
		if !newest.Before(cutoff) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			log.Printf("删除过期备份 %s 失败: %v", p, err)
			continue
		}
		log.Printf("删除过期备份: %s", p)
		removed++
	}
	return removed
}

// newestModTime 递归取目录或文件中最晚的修改时间
func newestModTime(root string) (time.Time, error) {
	var newest time.Time
	err := filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest, err
}

// backupCleanupLoop 每日执行一次过期备份清理，ctx 取消后退出
func backupCleanupLoop(ctx context.Context, dataDir string, retentionDays int) {
	ticker := time.NewTicker(backupCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupExpiredBackups(dataDir, retentionDays, time.Now())
		}
	}
}
