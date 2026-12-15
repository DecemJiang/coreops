// 文件名: deploy.go
// 描述: 节点文件分发：路径校验、覆盖前远端备份到本地、SFTP 写入与读回 sha256 校验
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodeagent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/coreops/coreops/internal/sftp"
	"github.com/coreops/coreops/internal/tunnel"
)

// deployFiles 逐文件分发到目标主机；任一步失败立即返回，已产生的备份条目照常返回
// backup 清单中的 Backup 为相对 <DataDir>/backups 的路径
func (a *Agent) deployFiles(client *ssh.Client, taskID, hostID string, files []tunnel.FileSpec, backup bool) ([]tunnel.BackupEntry, error) {
	// 任务/主机标识会拼进本地备份路径，拒绝路径分隔符与 ..
	if taskID == "" || hostID == "" || strings.ContainsAny(taskID+hostID, `/\`) || taskID == ".." || hostID == ".." {
		return nil, fmt.Errorf("任务或主机标识非法")
	}
	sc, err := pkgsftp.NewClient(client)
	if err != nil {
		return nil, fmt.Errorf("建立 SFTP 客户端: %w", err)
	}
	defer sc.Close()

	// 先检查是否有重复目标路径，避免写入部分文件后才发现；路径本身非法留给逐文件校验
	seen := make(map[string]struct{}, len(files))
	for _, spec := range files {
		dest, err := cleanDeployPath(spec.Path)
		if err != nil {
			continue
		}
		if _, dup := seen[dest]; dup {
			return nil, fmt.Errorf("文件目标路径重复: %s", dest)
		}
		seen[dest] = struct{}{}
	}

	var entries []tunnel.BackupEntry
	for i, spec := range files {
		dest, err := cleanDeployPath(spec.Path)
		if err != nil {
			return entries, fmt.Errorf("第 %d 个文件路径非法", i)
		}
		data, err := base64.StdEncoding.DecodeString(spec.DataB64)
		if err != nil {
			return entries, fmt.Errorf("第 %d 个文件内容非法", i)
		}
		// 先校验摘要格式，避免写入后才发现格式问题；未提供摘要时按内容计算并仍做读回校验
		wantSHA := strings.ToLower(spec.SHA256)
		if wantSHA == "" {
			digest := sha256.Sum256(data)
			wantSHA = hex.EncodeToString(digest[:])
		} else if len(wantSHA) != 64 {
			return entries, fmt.Errorf("第 %d 个文件校验和非法", i)
		} else if _, err := hex.DecodeString(wantSHA); err != nil {
			return entries, fmt.Errorf("第 %d 个文件校验和非法", i)
		}
		if err := a.deployOne(sc, taskID, hostID, i, dest, data, wantSHA, backup, &entries); err != nil {
			return entries, err
		}
	}
	return entries, nil
}

// deployOne 处理单个文件：Lstat 校验、按需备份、写入并读回校验
func (a *Agent) deployOne(sc *pkgsftp.Client, taskID, hostID string, idx int, dest string, data []byte, wantSHA string, backup bool, entries *[]tunnel.BackupEntry) error {
	info, err := sc.Lstat(dest)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) && !os.IsNotExist(err) {
		return fmt.Errorf("检查目标 %s 失败: %w", dest, err)
	}
	// 不跟随符号链接或覆盖目录等非普通文件
	if exists && !info.Mode().IsRegular() {
		return fmt.Errorf("目标 %s 不是普通文件", dest)
	}
	if exists && backup {
		rel := path.Join(taskID, hostID, fmt.Sprintf("%d-%s", idx, path.Base(dest)))
		local := filepath.Join(a.cfg.DataDir, "backups", filepath.FromSlash(rel))
		sum, err := backupRemote(sc, dest, local)
		if err != nil {
			return fmt.Errorf("备份 %s 失败: %w", dest, err)
		}
		*entries = append(*entries, tunnel.BackupEntry{Dest: dest, Backup: rel, SHA256: sum})
	}

	f, err := sc.Create(dest)
	if err != nil {
		return fmt.Errorf("创建目标 %s 失败: %w", dest, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("写入目标 %s 失败: %w", dest, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("关闭目标 %s 失败: %w", dest, err)
	}

	// 始终读回校验：wantSHA 为空时已在调用方按 data 计算，绝不跳过
	got, err := hashRemote(sc, dest)
	if err != nil {
		return fmt.Errorf("读回校验 %s 失败: %w", dest, err)
	}
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("目标 %s 校验和不一致", dest)
	}
	return nil
}

// cleanDeployPath 拒绝空路径、NUL、任意 .. 段与相对路径，返回清理后的绝对路径
func cleanDeployPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", errors.New("路径非法")
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", errors.New("路径含 .. 段")
		}
	}
	cleaned, err := sftp.CleanPath(raw)
	if err != nil {
		return "", err
	}
	if base := path.Base(cleaned); base == "." || base == ".." || base == "/" {
		return "", errors.New("目标路径不合法")
	}
	return cleaned, nil
}

// backupRemote 把远端原文件流式复制到本地并返回其 sha256
func backupRemote(sc *pkgsftp.Client, dest, local string) (string, error) {
	src, err := sc.Open(dest)
	if err != nil {
		return "", err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(local), 0o700); err != nil {
		return "", err
	}
	dst, err := os.Create(local)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(dst, h), src); err != nil {
		_ = dst.Close()
		_ = os.Remove(local)
		return "", err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(local)
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashRemote 流式读取远端文件并计算 sha256
func hashRemote(sc *pkgsftp.Client, dest string) (string, error) {
	f, err := sc.Open(dest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// rollbackFiles 按备份清单逐条校验本地备份并覆盖远端目标；任一条失败即中止
func (a *Agent) rollbackFiles(client *ssh.Client, entries []tunnel.BackupEntry) error {
	sc, err := pkgsftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("建立 SFTP 客户端: %w", err)
	}
	defer sc.Close()

	for i, entry := range entries {
		dest, err := cleanDeployPath(entry.Dest)
		if err != nil {
			return fmt.Errorf("第 %d 个回滚目标路径非法", i)
		}
		local, err := resolveBackupPath(a.cfg.DataDir, entry.Backup)
		if err != nil {
			return fmt.Errorf("第 %d 个备份路径非法: %w", i, err)
		}
		if err := restoreOne(sc, local, dest, entry.SHA256, i); err != nil {
			return err
		}
	}
	return nil
}

// resolveBackupPath 校验备份相对路径不越界且不含符号链接，返回本地绝对路径
func resolveBackupPath(dataDir, rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) {
		return "", errors.New("备份路径非法")
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", errors.New("备份路径必须为相对路径")
	}
	for _, seg := range strings.FieldsFunc(rel, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", errors.New("备份路径含 .. 段")
		}
	}
	root := filepath.Clean(filepath.Join(dataDir, "backups"))
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", fmt.Errorf("备份根目录不可用: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", errors.New("备份根目录非法")
	}
	local := filepath.Clean(filepath.Join(root, filepath.FromSlash(rel)))
	if !strings.HasPrefix(local, root+string(filepath.Separator)) {
		return "", errors.New("备份路径越界")
	}
	relToRoot, err := filepath.Rel(root, local)
	if err != nil || relToRoot == "." || strings.HasPrefix(relToRoot, "..") {
		return "", errors.New("备份路径越界")
	}
	// 逐段 Lstat，确保备份路径中没有符号链接；最终必须为普通文件
	cur := root
	parts := strings.Split(relToRoot, string(filepath.Separator))
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("备份文件不可用: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("备份路径含符号链接")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return "", errors.New("备份路径非法")
		}
		if i == len(parts)-1 && !info.Mode().IsRegular() {
			return "", errors.New("备份文件不是普通文件")
		}
	}
	return local, nil
}

// restoreOne 校验本地备份 sha256 后覆盖远端目标文件
func restoreOne(sc *pkgsftp.Client, local, dest, wantSHA string, idx int) error {
	f, err := os.Open(local)
	if err != nil {
		return fmt.Errorf("第 %d 个备份打开失败: %w", idx, err)
	}
	if wantSHA != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			_ = f.Close()
			return fmt.Errorf("第 %d 个备份读取失败: %w", idx, err)
		}
		if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), wantSHA) {
			_ = f.Close()
			return fmt.Errorf("第 %d 个备份校验和不一致", idx)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return fmt.Errorf("第 %d 个备份读取失败: %w", idx, err)
		}
	}
	defer f.Close()

	// 与分发一致：目标已存在时必须是普通文件，不跟随符号链接或覆盖目录
	info, err := sc.Lstat(dest)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("回滚目标 %s 不是普通文件", dest)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) && !os.IsNotExist(err) {
		return fmt.Errorf("检查回滚目标 %s 失败: %w", dest, err)
	}

	dst, err := sc.Create(dest)
	if err != nil {
		return fmt.Errorf("创建回滚目标 %s 失败: %w", dest, err)
	}
	if _, err := io.Copy(dst, f); err != nil {
		_ = dst.Close()
		return fmt.Errorf("写入回滚目标 %s 失败: %w", dest, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("关闭回滚目标 %s 失败: %w", dest, err)
	}
	return nil
}
