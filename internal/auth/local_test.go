// 文件名: local_test.go
// 描述: 本地账号认证的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// fakeUserStore 内存版用户存储，供不依赖数据库的单元测试使用
type fakeUserStore struct {
	user User
	hash string
	err  error
}

// FindLocal 返回预置的用户与密码哈希
func (f fakeUserStore) FindLocal(context.Context, string) (User, string, error) {
	if f.err != nil {
		return User{}, "", f.err
	}
	return f.user, f.hash, nil
}

// TestLocalAuthRejectsWrongPassword 校验密码错误时返回 ErrInvalidCredentials
func TestLocalAuthRejectsWrongPassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	local := NewLocal(fakeUserStore{
		user: User{Username: "alice", Source: "local"},
		hash: string(hash),
	})

	if _, err := local.Authenticate(context.Background(), "alice", "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("错误密码应返回 ErrInvalidCredentials，实际 %v", err)
	}
}

// TestLocalAuthAcceptsCorrectPassword 校验正确密码返回对应主体信息
func TestLocalAuthAcceptsCorrectPassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	local := NewLocal(fakeUserStore{
		user: User{Username: "alice", DisplayName: "Alice", Source: "local"},
		hash: string(hash),
	})

	p, err := local.Authenticate(context.Background(), "alice", "correct-password")
	if err != nil {
		t.Fatalf("正确密码应通过认证: %v", err)
	}
	if p.Username != "alice" || p.DisplayName != "Alice" || p.Source != "local" {
		t.Fatalf("主体信息不符: %+v", p)
	}
}
