// 文件名: ldap.go
// 描述: LDAP 认证，先以服务账号绑定并搜索用户 DN，再用用户密码绑定校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package auth

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Binder 抽象 LDAP 绑定动作，便于单元测试替换为假实现
type Binder interface {
	// Bind 使用给定 DN 与密码绑定 LDAP 服务
	Bind(ctx context.Context, addr, bindDN, password string) error
}

// LDAPConfig LDAP 连接与搜索配置
type LDAPConfig struct {
	// URL LDAP 服务地址，例如 ldap://ldap.example.com:389
	URL string
	// BaseDN 用户搜索起点
	BaseDN string
	// BindDN 服务账号 DN
	BindDN string
	// BindPassword 服务账号密码
	BindPassword string
	// UserFilter 用户过滤条件，%s 处替换为转义后的用户名，例如 (uid=%s)
	UserFilter string
}

// userSearch 按过滤条件搜索唯一用户 DN；测试可替换
type userSearch func(ctx context.Context, baseDN, filter string) (string, error)

// LDAP 基于 LDAP 的认证器
type LDAP struct {
	cfg    LDAPConfig
	binder Binder
	search userSearch
}

// NewLDAP 构造 LDAP 认证器；未配置 URL 时返回 nil，表示不启用 LDAP
func NewLDAP(cfg LDAPConfig, binder Binder) *LDAP {
	if cfg.URL == "" {
		return nil
	}
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(uid=%s)"
	}
	// 缺少占位符会让所有用户名匹配同一条件，直接禁用以避免错误放行
	if !strings.Contains(cfg.UserFilter, "%s") {
		return nil
	}
	if binder == nil {
		binder = ldapBinder{}
	}
	l := &LDAP{cfg: cfg, binder: binder}
	l.search = l.searchUserDN
	return l
}

// Name 返回认证器名称
func (l *LDAP) Name() string {
	return "ldap"
}

// Authenticate 先用服务账号绑定并搜索用户 DN，再用用户密码绑定校验
func (l *LDAP) Authenticate(ctx context.Context, username, password string) (Principal, error) {
	if username == "" || password == "" {
		return Principal{}, ErrInvalidCredentials
	}

	// 服务账号绑定失败属于服务不可用，不能误报为密码错误
	if err := l.binder.Bind(ctx, l.cfg.URL, l.cfg.BindDN, l.cfg.BindPassword); err != nil {
		return Principal{}, fmt.Errorf("LDAP 服务绑定失败: %w", ErrAuthUnavailable)
	}

	filter := strings.Replace(l.cfg.UserFilter, "%s", EscapeFilter(username), 1)
	userDN, err := l.search(ctx, l.cfg.BaseDN, filter)
	if err != nil {
		return Principal{}, fmt.Errorf("LDAP 用户搜索失败: %w", ErrAuthUnavailable)
	}
	if userDN == "" {
		// 用户不存在与密码错误统一返回，避免用户名枚举
		return Principal{}, ErrInvalidCredentials
	}

	// 用户绑定失败视为凭据错误；不区分网络错误，避免泄露内部信息
	if err := l.binder.Bind(ctx, l.cfg.URL, userDN, password); err != nil {
		return Principal{}, ErrInvalidCredentials
	}

	return Principal{Username: username, DisplayName: username, Source: "ldap"}, nil
}

// searchUserDN 以服务账号绑定后使用 WholeSubtree 搜索唯一用户 DN
func (l *LDAP) searchUserDN(ctx context.Context, baseDN, filter string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	conn, err := dialLDAP(l.cfg.URL)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if err := conn.Bind(l.cfg.BindDN, l.cfg.BindPassword); err != nil {
		return "", err
	}
	result, err := conn.Search(ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		0,
		false,
		filter,
		[]string{"dn"},
		nil,
	))
	if err != nil {
		return "", err
	}
	// 结果不唯一时按认证失败处理，避免把账号错误地映射到他人
	if len(result.Entries) != 1 {
		return "", nil
	}
	return result.Entries[0].DN, nil
}

// EscapeFilter 按 RFC 4515 转义 LDAP 过滤条件中的特殊字符
func EscapeFilter(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case 0:
			b.WriteString(`\00`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ldapBinder 生产环境 Binder 实现，每次绑定使用独立连接
type ldapBinder struct{}

// Bind 连接 LDAP 服务并执行绑定
func (ldapBinder) Bind(ctx context.Context, addr, bindDN, password string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := dialLDAP(addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	return conn.Bind(bindDN, password)
}

// dialLDAP 建立 LDAP 连接并设置超时，避免认证请求无限等待
func dialLDAP(addr string) (*ldap.Conn, error) {
	conn, err := ldap.DialURL(addr, ldap.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(10 * time.Second)
	return conn, nil
}
