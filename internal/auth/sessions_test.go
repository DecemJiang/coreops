// 文件名: sessions_test.go
// 描述: 会话创建、查询、过期与删除的集成测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/db"
)

// TestSessionRoundTripAndExpiry 校验会话创建后可查询，过期后判定为无效
func TestSessionRoundTripAndExpiry(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// 直接插入测试用户，保持唯一用户名避免重复运行冲突
	username := fmt.Sprintf("sess-test-%d", time.Now().UnixNano())
	var userID uuid.UUID
	if err := pool.QueryRow(ctx,
		`insert into users (username, display_name, source) values ($1, $2, 'local') returning id`,
		username, "会话测试",
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Exec(context.Background(), `delete from users where id = $1`, userID)
	})

	s := NewSessions(pool, time.Hour)
	token, err := s.Create(ctx, userID)
	if err != nil {
		t.Fatalf("创建会话: %v", err)
	}
	if token == "" {
		t.Fatal("会话 token 不能为空")
	}

	user, err := s.Lookup(ctx, token)
	if err != nil {
		t.Fatalf("查询会话: %v", err)
	}
	if user.Username != username {
		t.Fatalf("用户名 = %q, 期望 %q", user.Username, username)
	}

	// 把过期时间改到过去，模拟会话过期
	if _, err := pool.Exec(ctx,
		`update sessions set expires_at = now() - interval '1 minute' where token_hash = $1`,
		hashToken(token),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("过期会话应返回 ErrSessionInvalid，实际 %v", err)
	}

	// 删除后同样不可查询
	if err := s.Delete(ctx, token); err != nil {
		t.Fatalf("删除会话: %v", err)
	}
	if _, err := s.Lookup(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("已删除会话应返回 ErrSessionInvalid，实际 %v", err)
	}
}
