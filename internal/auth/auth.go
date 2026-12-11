// 文件名: auth.go
// 描述: 认证抽象与通用类型，位于认证模块的公共入口
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// Principal 认证通过后的主体信息，供上层建立会话
type Principal struct {
	ID          uuid.UUID
	Username    string
	DisplayName string
	Source      string
}

// Authenticator 认证器接口，本地账号与 LDAP 各自实现
type Authenticator interface {
	// Name 返回认证器名称
	Name() string
	// Authenticate 校验用户名与密码，成功返回主体信息
	Authenticate(ctx context.Context, username, password string) (Principal, error)
}

// User 平台用户
type User struct {
	ID              uuid.UUID
	Username        string
	DisplayName     string
	Source          string
	IsPlatformAdmin bool
}

// UserStore 本地用户存储，按用户名返回用户及其 bcrypt 密码哈希
type UserStore interface {
	// FindLocal 查询 source='local' 的用户；不存在时返回 ErrUserNotFound
	FindLocal(ctx context.Context, username string) (User, string, error)
}

// 认证与会话相关错误
var (
	// ErrInvalidCredentials 用户名或密码错误
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	// ErrAuthUnavailable 认证服务暂不可用，例如 LDAP 连接或搜索失败
	ErrAuthUnavailable = errors.New("认证服务不可用")
	// ErrUserNotFound 用户不存在
	ErrUserNotFound = errors.New("用户不存在")
	// ErrSessionInvalid 会话不存在、已过期或已删除
	ErrSessionInvalid = errors.New("会话无效")
)
