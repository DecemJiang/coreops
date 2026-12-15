// 文件名: upload_test.go
// 描述: 中心录像接收的集成测试：乱序分块组装后落存储与 recordings 行，非归属节点被拒
// 作者: 江超欢
// 创建日期: 2026-12-11
package recording

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/db"
)

// TestUploadSinkAssemblesAndStores 校验分块乱序上传后文件内容与录像行都正确
func TestUploadSinkAssemblesAndStores(t *testing.T) {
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

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var (
		userID, siteID, nodeID, hostID, sessionID uuid.UUID
	)
	if err := pool.QueryRow(ctx,
		`insert into users (username, source) values ($1, 'local') returning id`,
		"rec-"+suffix).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "录像站点-"+suffix).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, "录像节点-"+suffix).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into hosts (node_id, name, address, port) values ($1, $2, $3, 22) returning id`,
		nodeID, "录像主机-"+suffix, "10.1.2.3").Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	sessionID = uuid.New()
	if _, err := pool.Exec(ctx,
		`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, ended_at, status)
		 values ($1, $2, $3, $4, 'app', 80, 24, now() - interval '1 minute', now(), 'closed')`,
		sessionID, userID, hostID, nodeID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from recordings where terminal_session_id = $1`, sessionID)
		pool.Exec(b, `delete from terminal_sessions where id = $1`, sessionID)
		pool.Exec(b, `delete from hosts where id = $1`, hostID)
		pool.Exec(b, `delete from nodes where id = $1`, nodeID)
		pool.Exec(b, `delete from sites where id = $1`, siteID)
		pool.Exec(b, `delete from users where id = $1`, userID)
	})

	root := t.TempDir()
	store := NewLocalStorage(root)
	sink := NewUploadSink(pool, store, t.TempDir())

	first := bytes.Repeat([]byte("A"), UploadChunkSize)
	tail := []byte("[0.1,\"o\",\"hi\"]\n")
	want := append(append([]byte{}, first...), tail...)

	// 乱序：尾块先到，首块后到
	if err := sink.Upload(ctx, nodeID, sessionID.String(), 2, true, tail); err != nil {
		t.Fatalf("上传尾块: %v", err)
	}
	if err := sink.Upload(ctx, nodeID, sessionID.String(), 1, false, first); err != nil {
		t.Fatalf("上传首块: %v", err)
	}

	var key string
	var size, duration int64
	if err := pool.QueryRow(ctx,
		`select object_key, size_bytes, duration_ms from recordings where terminal_session_id = $1`,
		sessionID).Scan(&key, &size, &duration); err != nil {
		t.Fatalf("查询录像行: %v", err)
	}
	if size != int64(len(want)) {
		t.Fatalf("size_bytes = %d, 期望 %d", size, len(want))
	}
	if duration < 59000 || duration > 61000 {
		t.Fatalf("duration_ms = %d, 期望约 60000", duration)
	}

	rc, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("读取录像对象: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("读取: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("录像内容长度 = %d, 期望 %d", len(got), len(want))
	}

	// 另一节点为同一会话上传应被拒绝，不能伪造他人录像
	if err := sink.Upload(ctx, uuid.New(), sessionID.String(), 1, true, tail); err == nil {
		t.Fatal("非归属节点上传应被拒绝")
	}
}

// TestObjectKeyUsesUTC 校验对象 key 按 UTC 年月生成，不受传入时区影响
func TestObjectKeyUsesUTC(t *testing.T) {
	id := uuid.New()
	shanghai := time.FixedZone("UTC+8", 8*3600)
	// 2026-01-01 00:30 +08:00 对应 UTC 2025-12-31 16:30
	at := time.Date(2026, 1, 1, 0, 30, 0, 0, shanghai)
	want := fmt.Sprintf("recordings/2025/12/%s.cast", id)
	if got := objectKey(id, at); got != want {
		t.Fatalf("objectKey = %q, 期望 %q", got, want)
	}
}

// TestUploadIsIdempotentPerSession 校验同一会话重复上传只保留一行，且对象 key 使用会话开始时间
func TestUploadIsIdempotentPerSession(t *testing.T) {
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

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	var (
		userID, siteID, nodeID, hostID, sessionID uuid.UUID
	)
	if err := pool.QueryRow(ctx,
		`insert into users (username, source) values ($1, 'local') returning id`,
		"rec-idem-"+suffix).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into sites (name) values ($1) returning id`, "录像幂等站点-"+suffix).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, "录像幂等节点-"+suffix).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx,
		`insert into hosts (node_id, name, address, port) values ($1, $2, $3, 22) returning id`,
		nodeID, "录像幂等主机-"+suffix, "10.1.2.4").Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	sessionID = uuid.New()
	// 固定一个与当前年份不同的开始时间，验证 key 来自 started_at 而不是 now()
	startedAt := time.Date(2025, 3, 15, 10, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx,
		`insert into terminal_sessions (id, user_id, host_id, node_id, account_alias, cols, rows, started_at, ended_at, status)
		 values ($1, $2, $3, $4, 'app', 80, 24, $5::timestamptz, $5::timestamptz + interval '30 seconds', 'closed')`,
		sessionID, userID, hostID, nodeID, startedAt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b := context.Background()
		pool.Exec(b, `delete from recordings where terminal_session_id = $1`, sessionID)
		pool.Exec(b, `delete from terminal_sessions where id = $1`, sessionID)
		pool.Exec(b, `delete from hosts where id = $1`, hostID)
		pool.Exec(b, `delete from nodes where id = $1`, nodeID)
		pool.Exec(b, `delete from sites where id = $1`, siteID)
		pool.Exec(b, `delete from users where id = $1`, userID)
	})

	store := NewLocalStorage(t.TempDir())
	sink := NewUploadSink(pool, store, t.TempDir())

	// 同一会话完整上传两遍，第二遍内容更长，期望覆盖同一行
	first := []byte("AAAA")
	second := []byte("BBBBBB")
	for _, data := range [][]byte{first, second} {
		if err := sink.Upload(ctx, nodeID, sessionID.String(), 1, true, data); err != nil {
			t.Fatalf("上传录像: %v", err)
		}
	}

	var count int
	if err := pool.QueryRow(ctx,
		`select count(*) from recordings where terminal_session_id = $1`, sessionID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("recordings 行数 = %d, 期望 1", count)
	}
	var key string
	var size int64
	if err := pool.QueryRow(ctx,
		`select object_key, size_bytes from recordings where terminal_session_id = $1`,
		sessionID).Scan(&key, &size); err != nil {
		t.Fatal(err)
	}
	wantKey := fmt.Sprintf("recordings/2025/03/%s.cast", sessionID)
	if key != wantKey {
		t.Fatalf("object_key = %q, 期望 %q", key, wantKey)
	}
	if size != int64(len(second)) {
		t.Fatalf("size_bytes = %d, 期望 %d", size, len(second))
	}
}
