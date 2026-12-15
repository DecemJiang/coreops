// 文件名: store.go
// 描述: 节点升级包本地存储与元信息落库：临时文件原子改名、边写边算 sha256
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodepkg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrEmpty 上传的升级包为空
var ErrEmpty = errors.New("升级包为空")

// ErrNotFound 升级包不存在
var ErrNotFound = errors.New("升级包不存在")

// Package 升级包元信息
type Package struct {
	ID         uuid.UUID `json:"id"`
	Version    string    `json:"version"`
	Arch       string    `json:"arch"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size_bytes"`
	UploadedBy uuid.UUID `json:"uploaded_by"`
	CreatedAt  time.Time `json:"created_at"`
}

// Store 升级包存储；元信息存数据库，文件存本地目录
type Store struct {
	pool *pgxpool.Pool
	dir  string
}

// NewStore 构造升级包存储，dir 为包文件落盘目录
func NewStore(pool *pgxpool.Pool, dir string) *Store {
	return &Store{pool: pool, dir: dir}
}

// Save 把 r 流式写入临时文件并计算 sha256，原子改名后落库元信息；空文件返回 ErrEmpty
func (s *Store) Save(ctx context.Context, version, arch string, r io.Reader, uploadedBy uuid.UUID) (Package, error) {
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return Package{}, fmt.Errorf("创建升级包目录: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, ".pkg-*")
	if err != nil {
		return Package{}, fmt.Errorf("创建升级包临时文件: %w", err)
	}
	tmpName := tmp.Name()
	// 失败路径统一清理临时文件，成功 rename 后不再删除
	defer os.Remove(tmpName)

	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, hash), r)
	if err != nil {
		tmp.Close()
		return Package{}, fmt.Errorf("写入升级包临时文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Package{}, fmt.Errorf("关闭升级包临时文件: %w", err)
	}
	if size == 0 {
		return Package{}, ErrEmpty
	}

	id := uuid.New()
	objectKey := id.String()
	dest := filepath.Join(s.dir, objectKey)
	if err := os.Rename(tmpName, dest); err != nil {
		return Package{}, fmt.Errorf("落盘升级包: %w", err)
	}

	var uploadedByArg any
	if uploadedBy != uuid.Nil {
		uploadedByArg = uploadedBy
	}
	pkg := Package{
		ID:         id,
		Version:    version,
		Arch:       arch,
		SHA256:     hex.EncodeToString(hash.Sum(nil)),
		Size:       size,
		UploadedBy: uploadedBy,
	}
	err = s.pool.QueryRow(ctx,
		`insert into node_packages (id, version, arch, size_bytes, sha256, object_key, uploaded_by)
		 values ($1, $2, $3, $4, $5, $6, $7) returning created_at`,
		pkg.ID, pkg.Version, pkg.Arch, pkg.Size, pkg.SHA256, objectKey, uploadedByArg,
	).Scan(&pkg.CreatedAt)
	if err != nil {
		// 数据库写入失败时尽力删除已落盘文件，避免孤儿文件
		os.Remove(dest)
		return Package{}, fmt.Errorf("写入升级包元信息: %w", err)
	}
	return pkg, nil
}

// List 按上传时间倒序返回全部升级包元信息
func (s *Store) List(ctx context.Context) ([]Package, error) {
	rows, err := s.pool.Query(ctx,
		`select id, version, arch, sha256, size_bytes, uploaded_by, created_at
		 from node_packages order by created_at desc`)
	if err != nil {
		return nil, fmt.Errorf("查询升级包列表: %w", err)
	}
	defer rows.Close()

	pkgs := make([]Package, 0)
	for rows.Next() {
		var (
			pkg        Package
			uploadedBy *uuid.UUID
		)
		if err := rows.Scan(&pkg.ID, &pkg.Version, &pkg.Arch, &pkg.SHA256, &pkg.Size, &uploadedBy, &pkg.CreatedAt); err != nil {
			return nil, fmt.Errorf("扫描升级包: %w", err)
		}
		if uploadedBy != nil {
			pkg.UploadedBy = *uploadedBy
		}
		pkgs = append(pkgs, pkg)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历升级包列表: %w", err)
	}
	return pkgs, nil
}

// Get 按 ID 查询升级包元信息；不存在时返回 ErrNotFound
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Package, error) {
	var (
		pkg        Package
		uploadedBy *uuid.UUID
	)
	err := s.pool.QueryRow(ctx,
		`select id, version, arch, sha256, size_bytes, uploaded_by, created_at
		 from node_packages where id = $1`, id,
	).Scan(&pkg.ID, &pkg.Version, &pkg.Arch, &pkg.SHA256, &pkg.Size, &uploadedBy, &pkg.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Package{}, ErrNotFound
	}
	if err != nil {
		return Package{}, fmt.Errorf("查询升级包: %w", err)
	}
	if uploadedBy != nil {
		pkg.UploadedBy = *uploadedBy
	}
	return pkg, nil
}

// Open 返回升级包元信息与文件读取器；不存在时返回 ErrNotFound，调用方负责关闭
func (s *Store) Open(ctx context.Context, id uuid.UUID) (Package, io.ReadCloser, error) {
	var (
		pkg        Package
		objectKey  string
		uploadedBy *uuid.UUID
	)
	err := s.pool.QueryRow(ctx,
		`select id, version, arch, sha256, size_bytes, object_key, uploaded_by, created_at
		 from node_packages where id = $1`, id,
	).Scan(&pkg.ID, &pkg.Version, &pkg.Arch, &pkg.SHA256, &pkg.Size, &objectKey, &uploadedBy, &pkg.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Package{}, nil, ErrNotFound
	}
	if err != nil {
		return Package{}, nil, fmt.Errorf("查询升级包: %w", err)
	}
	if uploadedBy != nil {
		pkg.UploadedBy = *uploadedBy
	}
	p, err := s.resolve(objectKey)
	if err != nil {
		return Package{}, nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Package{}, nil, ErrNotFound
		}
		return Package{}, nil, fmt.Errorf("打开升级包文件: %w", err)
	}
	return pkg, f, nil
}

// resolve 把 object_key 解析为 dir 内的路径，拒绝越界路径
func (s *Store) resolve(key string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(key))
	if clean == "." || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" ||
		strings.HasPrefix(clean, string(os.PathSeparator)) ||
		clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("非法升级包 key: %q", key)
	}
	p := filepath.Join(s.dir, clean)
	rel, err := filepath.Rel(s.dir, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("升级包 key 越界: %q", key)
	}
	return p, nil
}
