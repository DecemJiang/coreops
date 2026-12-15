// 文件名: store_test.go
// 描述: 节点升级包存储测试：边写边算 sha256、落库元信息、读取与空文件拒绝
// 作者: 江超欢
// 创建日期: 2026-12-15
package nodepkg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/db"
)

// nodepkgTestPool 连接测试库并确保迁移完成，未配置时跳过
func nodepkgTestPool(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

// insertPackageTestUser 插入随机用户名用户供 uploaded_by 外键使用
func insertPackageTestUser(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := pool.QueryRow(context.Background(),
		`insert into users (username, display_name, source)
		 values ($1, $2, 'local') returning id`,
		fmt.Sprintf("pkg-test-%d", time.Now().UnixNano()), "升级包测试",
	).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, id)
	})
	return id
}

// TestUploadPackageComputesSHA256 校验上传时边写边算 sha256、元信息落库且可列表与读取
func TestUploadPackageComputesSHA256(t *testing.T) {
	ctx, pool := nodepkgTestPool(t)
	userID := insertPackageTestUser(t, pool)
	store := NewStore(pool, t.TempDir())
	content := []byte("coreops-node binary payload")
	sum := sha256.Sum256(content)
	wantSHA := hex.EncodeToString(sum[:])

	pkg, err := store.Save(ctx, "1.2.3", "amd64", bytes.NewReader(content), userID)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from node_packages where id = $1`, pkg.ID)
	})
	if pkg.ID == uuid.Nil || pkg.Version != "1.2.3" || pkg.Arch != "amd64" {
		t.Fatalf("unexpected package metadata: %+v", pkg)
	}
	if pkg.SHA256 != wantSHA {
		t.Fatalf("SHA256 = %q, want %q", pkg.SHA256, wantSHA)
	}
	if pkg.Size != int64(len(content)) {
		t.Fatalf("Size = %d, want %d", pkg.Size, len(content))
	}
	if pkg.UploadedBy != userID || pkg.CreatedAt.IsZero() {
		t.Fatalf("unexpected upload info: %+v", pkg)
	}

	onDisk, err := os.ReadFile(filepath.Join(store.dir, pkg.ID.String()))
	if err != nil {
		t.Fatalf("读取落盘文件: %v", err)
	}
	if !bytes.Equal(onDisk, content) {
		t.Fatal("落盘内容与上传内容不一致")
	}

	list, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, p := range list {
		if p.ID == pkg.ID && p.SHA256 == wantSHA {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("列表未包含新上传的包 %s", pkg.ID)
	}

	opened, rc, err := store.Open(ctx, pkg.ID)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("读取包内容: %v", err)
	}
	if opened.Version != "1.2.3" || !bytes.Equal(body, content) {
		t.Fatalf("Open 返回内容不一致: pkg=%+v body=%q", opened, body)
	}
}

// TestSaveRejectsEmpty 校验空文件被拒绝且不落库不留文件
func TestSaveRejectsEmpty(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(nil, dir)
	_, err := store.Save(context.Background(), "1.0.0", "", bytes.NewReader(nil), uuid.Nil)
	if !errors.Is(err, ErrEmpty) {
		t.Fatalf("err = %v, 期望 ErrEmpty", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取目录: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("空文件拒绝后仍残留文件: %d", len(entries))
	}
}
