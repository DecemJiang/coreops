// 文件名: audit_test.go
// 描述: 审计哈希链的完整性、篡改检测与并发串行化测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package audit

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/db"
)

// testPool 连接测试库并确保表结构就绪，未配置时跳过
func testPool(t *testing.T) *pgxpool.Pool {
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
	return pool
}

// TestChainVerifies 校验连续写入 3 条后整链校验通过
func TestChainVerifies(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := svc.Log(ctx, Entry{
			Action:     "test.verify",
			TargetType: "test",
			TargetID:   strconv.Itoa(i),
			Detail:     map[string]any{"step": i},
		}); err != nil {
			t.Fatalf("写入第 %d 条审计失败: %v", i, err)
		}
	}

	if err := svc.Verify(ctx); err != nil {
		t.Fatalf("未篡改的审计链校验失败: %v", err)
	}
}

// auditTamperLockKey 跨包/跨进程串行化审计链篡改测试用的 advisory lock 常量键
const auditTamperLockKey int64 = 842026121

// TestChainDetectsTamper 校验改动中间一条的 detail 后校验失败并指出该行 id
func TestChainDetectsTamper(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	marker := fmt.Sprintf("tamper-%s", uuid.NewString())
	for i := 0; i < 3; i++ {
		if err := svc.Log(ctx, Entry{
			Action:     "test.tamper",
			TargetType: "test",
			TargetID:   marker,
			Detail:     map[string]any{"marker": marker, "step": i},
		}); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := pool.Query(ctx,
		`select id, detail from audit_logs where action = 'test.tamper' and detail->>'marker' = $1 order by id`, marker)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		id     int64
		detail []byte
	}
	var ours []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.detail); err != nil {
			t.Fatal(err)
		}
		ours = append(ours, r)
	}
	rows.Close()
	if len(ours) != 3 {
		t.Fatalf("找到 %d 条测试记录, 期望 3", len(ours))
	}
	target := ours[1]

	// 与其它包的篡改测试共用同一 advisory lock 串行化“篡改→Verify→还原”区间
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取篡改锁连接失败: %v", err)
	}
	if _, err := conn.Exec(ctx, `select pg_advisory_lock($1)`, auditTamperLockKey); err != nil {
		conn.Release()
		t.Fatalf("获取篡改 advisory lock 失败: %v", err)
	}
	defer func() {
		b := context.Background()
		if _, err := conn.Exec(b, `select pg_advisory_unlock($1)`, auditTamperLockKey); err != nil {
			t.Errorf("释放篡改 advisory lock 失败: %v", err)
		}
		conn.Release()
	}()

	// 篡改中间一条的 detail，但不更新 hash
	if _, err := pool.Exec(ctx,
		`update audit_logs set detail = jsonb_set(detail, '{step}', '999') where id = $1`, target.id); err != nil {
		t.Fatal(err)
	}
	verifyErr := svc.Verify(ctx)
	if verifyErr == nil {
		t.Fatal("篡改后审计链仍校验通过")
	}
	if !strings.Contains(verifyErr.Error(), strconv.FormatInt(target.id, 10)) {
		t.Fatalf("错误信息未指出被篡改的行 id %d: %v", target.id, verifyErr)
	}

	// 还原后整链应重新校验通过，避免污染后续测试
	if _, err := pool.Exec(ctx,
		`update audit_logs set detail = $1::jsonb where id = $2`, string(target.detail), target.id); err != nil {
		t.Fatal(err)
	}
	if err := svc.Verify(ctx); err != nil {
		t.Fatalf("还原后审计链仍校验失败: %v", err)
	}
}

// TestChainWithActorVerifies 校验非空 ActorID 经 bytea/NULL 往返后整链仍通过
func TestChainWithActorVerifies(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	actor := uuid.New()
	if err := svc.Log(ctx, Entry{
		ActorID:    &actor,
		Action:     "test.actor",
		TargetType: "user",
		TargetID:   actor.String(),
		Detail:     map[string]any{"ok": true},
	}); err != nil {
		t.Fatalf("写入带 ActorID 的审计失败: %v", err)
	}

	if err := svc.Verify(ctx); err != nil {
		t.Fatalf("带 ActorID 的审计链校验失败: %v", err)
	}
}

// TestChainConcurrentWrites 校验并发写入不会分叉，写完后整链校验通过
func TestChainConcurrentWrites(t *testing.T) {
	pool := testPool(t)
	svc := New(pool)
	ctx := context.Background()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- svc.Log(ctx, Entry{
				Action:   "test.concurrent",
				TargetID: strconv.Itoa(i),
				Detail:   map[string]any{"worker": i},
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发写入失败: %v", err)
		}
	}

	if err := svc.Verify(ctx); err != nil {
		t.Fatalf("并发写入后审计链校验失败: %v", err)
	}
}
