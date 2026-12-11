// 文件名: storage.go
// 描述: 录像存储抽象与本地磁盘实现，key 映射到 Root 下的相对路径并拒绝路径穿越
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Storage 录像对象存储；M1 只有本地磁盘实现，保留 S3 的替换点
type Storage interface {
	// Put 写入对象，覆盖同名对象
	Put(ctx context.Context, key string, r io.Reader) error
	// Get 读取对象，调用方负责关闭
	Get(ctx context.Context, key string) (io.ReadCloser, error)
}

// LocalStorage 把对象写到 Root 下的相对路径
type LocalStorage struct {
	Root string
}

// NewLocalStorage 构造本地存储
func NewLocalStorage(root string) *LocalStorage {
	return &LocalStorage{Root: root}
}

// Put 先写临时文件再 rename，避免读到写了一半的对象
func (s *LocalStorage) Put(ctx context.Context, key string, r io.Reader) error {
	p, err := s.resolve(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return fmt.Errorf("创建录像目录: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".put-*")
	if err != nil {
		return fmt.Errorf("创建录像临时文件: %w", err)
	}
	tmpName := tmp.Name()
	// 失败路径统一清理临时文件，成功 rename 后不再删除
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return fmt.Errorf("写入录像临时文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭录像临时文件: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("落盘录像: %w", err)
	}
	return nil
}

// Get 打开对象文件
func (s *LocalStorage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	p, err := s.resolve(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("打开录像: %w", err)
	}
	return f, nil
}

// resolve 把 key 解析为 Root 内的绝对路径，拒绝绝对路径与越出 Root 的相对路径
func (s *LocalStorage) resolve(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(key))
	// Windows 下 "\etc\passwd" 不算绝对路径，额外拒绝以分隔符开头与带盘符的 key
	if clean == "." || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" ||
		strings.HasPrefix(clean, string(os.PathSeparator)) ||
		clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("非法录像 key: %q", key)
	}
	p := filepath.Join(s.Root, clean)
	rel, err := filepath.Rel(s.Root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("录像 key 越界: %q", key)
	}
	return p, nil
}
