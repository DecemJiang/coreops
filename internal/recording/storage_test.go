// 文件名: storage_test.go
// 描述: 本地录像存储与分块组装的测试：往返一致、路径穿越拒绝、乱序 seq 仍按序落盘
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLocalStorageRoundTrip 校验 Put 后可 Get 到相同内容，且 key 映射到跨目录的真实路径
func TestLocalStorageRoundTrip(t *testing.T) {
	root := t.TempDir()
	store := NewLocalStorage(root)
	key := "recordings/2026/12/abc.cast"
	content := "{\"version\":2}\n[0.1,\"o\",\"hi\"]\n"

	if err := store.Put(context.Background(), key, strings.NewReader(content)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// 跨目录 key 必须落到 Root 下的对应层级
	if _, err := os.Stat(filepath.Join(root, "recordings", "2026", "12", "abc.cast")); err != nil {
		t.Fatalf("文件未落在预期路径: %v", err)
	}

	rc, err := store.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("读取: %v", err)
	}
	if string(got) != content {
		t.Fatalf("内容 = %q, 期望 %q", got, content)
	}
}

// TestLocalStorageRejectsPathTraversal 校验含 .. 或绝对路径的 key 被拒绝
func TestLocalStorageRejectsPathTraversal(t *testing.T) {
	store := NewLocalStorage(t.TempDir())
	for _, key := range []string{"../escape.cast", "recordings/../../escape.cast", "/etc/passwd"} {
		if err := store.Put(context.Background(), key, strings.NewReader("x")); err == nil {
			t.Fatalf("key %q 不应写入成功", key)
		}
		if _, err := store.Get(context.Background(), key); err == nil {
			t.Fatalf("key %q 不应读取成功", key)
		}
	}
}

// TestRecordingUploadAssemblesChunksInOrder 校验乱序到达的分块最终按 seq 顺序拼成原始字节流
func TestRecordingUploadAssemblesChunksInOrder(t *testing.T) {
	dir := t.TempDir()
	asm := NewAssembler(dir)

	// 两个满块加一个尾块，模拟节点 64 KiB 分块
	chunk1 := bytes.Repeat([]byte("A"), UploadChunkSize)
	chunk2 := bytes.Repeat([]byte("B"), UploadChunkSize)
	chunk3 := []byte("tail")
	want := append(append(append([]byte{}, chunk1...), chunk2...), chunk3...)

	// 乱序：先 2，再最后一块 3，最后 1；只有 1 到达后才完成
	if _, done, err := asm.Chunk("sess-1", 2, false, chunk2); err != nil || done {
		t.Fatalf("块 2: done=%v err=%v", done, err)
	}
	if _, done, err := asm.Chunk("sess-1", 3, true, chunk3); err != nil || done {
		t.Fatalf("块 3: done=%v err=%v", done, err)
	}
	path, done, err := asm.Chunk("sess-1", 1, false, chunk1)
	if err != nil {
		t.Fatalf("块 1: %v", err)
	}
	if !done {
		t.Fatal("全部块到齐后应完成组装")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取组装结果: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("组装内容长度 = %d, 期望 %d 且字节一致", len(got), len(want))
	}
}

// TestAssemblerSweepsAbandonedPartial 校验超过空闲期的半成品被关闭并删除
func TestAssemblerSweepsAbandonedPartial(t *testing.T) {
	asm := NewAssembler(t.TempDir())
	// 只发首块，永远不结束，模拟节点放弃上传
	if _, done, err := asm.Chunk("sess-abandon", 1, false, []byte("half")); err != nil || done {
		t.Fatalf("首块: done=%v err=%v", done, err)
	}

	asm.mu.Lock()
	part := asm.parts["sess-abandon"]
	path := part.file.Name()
	asm.mu.Unlock()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("临时文件应存在: %v", err)
	}

	asm.Sweep(time.Now().Add(assemblyIdleTimeout + time.Minute))

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("超期半成品应被删除，stat err = %v", err)
	}
	// 文件句柄应已关闭：再次 Close 返回错误
	if err := part.file.Close(); err == nil {
		t.Fatal("超期半成品的文件句柄应已关闭")
	}
	asm.mu.Lock()
	_, still := asm.parts["sess-abandon"]
	asm.mu.Unlock()
	if still {
		t.Fatal("超期半成品应从组装表移除")
	}
}
