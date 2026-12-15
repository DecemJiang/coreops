// 文件名: service.go
// 描述: inventory 服务层，负责主机、账户与授权的入参校验
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/coreops/coreops/internal/rbac"
)

// Service 包装存储，在信任边界做校验并统一错误语义
type Service struct {
	store Store
}

// NewService 构造 inventory 服务
func NewService(store Store) *Service {
	return &Service{store: store}
}

// CreateHost 校验并创建主机
func (s *Service) CreateHost(ctx context.Context, h Host) (Host, error) {
	if err := validateHost(h); err != nil {
		return Host{}, err
	}
	h.OS = defaultOS(h.OS)
	host, err := s.store.CreateHost(ctx, h)
	if err != nil {
		return Host{}, fmt.Errorf("创建主机: %w", err)
	}
	return host, nil
}

// UpdateHost 校验并更新主机
func (s *Service) UpdateHost(ctx context.Context, h Host) (Host, error) {
	if err := validateHost(h); err != nil {
		return Host{}, err
	}
	h.OS = defaultOS(h.OS)
	host, err := s.store.UpdateHost(ctx, h)
	if err != nil {
		return Host{}, fmt.Errorf("更新主机: %w", err)
	}
	return host, nil
}

// UpsertHost 校验并幂等写入主机，供 CSV 导入复用同一套字段校验，资产变更历史记录 actorID
func (s *Service) UpsertHost(ctx context.Context, h Host, actorID uuid.UUID) (Host, error) {
	if err := validateHost(h); err != nil {
		return Host{}, err
	}
	h.OS = defaultOS(h.OS)
	host, err := s.store.UpsertHost(ctx, h, actorID)
	if err != nil {
		return Host{}, fmt.Errorf("导入主机: %w", err)
	}
	return host, nil
}

// ListHosts 校验筛选条件后查询主机
func (s *Service) ListHosts(ctx context.Context, f HostFilter) ([]Host, error) {
	if f.Tag != "" {
		if _, _, ok := splitTag(f.Tag); !ok {
			return nil, fmt.Errorf("%w: tag 需为 k=v", ErrInvalid)
		}
	}
	hosts, err := s.store.ListHosts(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("查询主机: %w", err)
	}
	return hosts, nil
}

// ValidateHostKeyFingerprint 校验主机密钥指纹格式：空串表示清除，非空须为 SHA256:<43 位 base64>
func ValidateHostKeyFingerprint(fingerprint string) error {
	if fingerprint == "" {
		return nil
	}
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		return fmt.Errorf("%w: 主机密钥指纹须以 SHA256: 开头", ErrInvalid)
	}
	rest := strings.TrimPrefix(fingerprint, "SHA256:")
	if len(rest) != 43 {
		return fmt.Errorf("%w: 主机密钥指纹须为 SHA256:<43 位 base64>", ErrInvalid)
	}
	for _, c := range rest {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return fmt.Errorf("%w: 主机密钥指纹含非法字符", ErrInvalid)
		}
	}
	return nil
}

// SetHostKey 校验并设置或清除主机 SSH 主机密钥指纹，空串表示清除
func (s *Service) SetHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error {
	if err := ValidateHostKeyFingerprint(fingerprint); err != nil {
		return err
	}
	if err := s.store.SetHostKey(ctx, id, fingerprint); err != nil {
		return fmt.Errorf("设置主机密钥指纹: %w", err)
	}
	return nil
}

// PinHostKey 仅在主机指纹为空时写入观察值（TOFU）
func (s *Service) PinHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error {
	if err := s.store.PinHostKey(ctx, id, fingerprint); err != nil {
		return fmt.Errorf("固定主机密钥指纹: %w", err)
	}
	return nil
}

// UpsertHostAccount 校验账户别名后写入或覆盖
func (s *Service) UpsertHostAccount(ctx context.Context, a HostAccount) error {
	if err := ValidateHostAccount(a); err != nil {
		return err
	}
	if err := s.store.UpsertHostAccount(ctx, a); err != nil {
		return fmt.Errorf("写入主机账户: %w", err)
	}
	return nil
}

// CreateGrant 校验授权边界后写入
func (s *Service) CreateGrant(ctx context.Context, g rbac.Grant) (rbac.Grant, error) {
	if err := s.ValidateGrant(g); err != nil {
		return rbac.Grant{}, err
	}
	if g.Effect == "" {
		g.Effect = "allow"
	}

	grant, err := s.store.CreateGrant(ctx, g)
	if err != nil {
		return rbac.Grant{}, fmt.Errorf("创建授权: %w", err)
	}
	return grant, nil
}

// ValidateGrant 校验授权入参，供创建与 HTTP 入口在授权判定前复用
// tag 范围必须带非空 scope_tags，避免存入任何资源都匹配不到的无效授权
func (s *Service) ValidateGrant(g rbac.Grant) error {
	if g.SubjectID == uuid.Nil {
		return fmt.Errorf("%w: subject_id 不能为空", ErrInvalid)
	}
	if g.SubjectType != "" && g.SubjectType != "user" && g.SubjectType != "group" {
		return fmt.Errorf("%w: 未知的 subject_type %q", ErrInvalid, g.SubjectType)
	}
	if len(g.Actions) == 0 && g.RoleID == nil {
		return fmt.Errorf("%w: actions 与 role_id 不能同时为空", ErrInvalid)
	}
	for _, a := range g.Actions {
		if !rbac.IsAssignableAction(a) {
			return fmt.Errorf("%w: 不允许分配动作 %q", ErrInvalid, a)
		}
	}
	switch g.ScopeType {
	case "global":
	case "domain", "host":
		if len(g.ScopeIDs) == 0 {
			return fmt.Errorf("%w: %s 范围需要 scope_ids", ErrInvalid, g.ScopeType)
		}
	case "tag":
		if len(g.ScopeTags) == 0 {
			return fmt.Errorf("%w: tag 范围需要 scope_tags", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: 未知的 scope_type %q", ErrInvalid, g.ScopeType)
	}
	// 空 effect 表示默认 allow，显式值只允许 allow / deny
	if g.Effect != "" && g.Effect != "allow" && g.Effect != "deny" {
		return fmt.Errorf("%w: 未知的 effect %q", ErrInvalid, g.Effect)
	}
	return nil
}

// ValidateSite 校验站点入参：名称去空白后非空且 ≤100 字符，描述 ≤500 字符
func ValidateSite(s Site) error {
	name := strings.TrimSpace(s.Name)
	if name == "" {
		return fmt.Errorf("%w: 站点名称不能为空", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > 100 {
		return fmt.Errorf("%w: 站点名称不能超过 100 个字符", ErrInvalid)
	}
	if utf8.RuneCountInString(s.Description) > 500 {
		return fmt.Errorf("%w: 站点描述不能超过 500 个字符", ErrInvalid)
	}
	return nil
}

// ValidateHost 校验主机入参，供 HTTP 入口在写审计前复用，避免为非法请求留下审计记录
func ValidateHost(h Host) error {
	return validateHost(h)
}

// hostReservedFields 不得经 PUT /api/hosts/{id} 写入的列；资产字段统一走 CMDB 接口，归档与主机密钥各有专用入口
var hostReservedFields = map[string]bool{
	"idc": true, "rack": true, "purpose": true, "owner": true, "env": true,
	"cpu_cores": true, "mem_mb": true, "disk_gb": true, "asset_no": true,
	"ssh_host_key": true, "archived_at": true,
}

// ValidateHostUpdateKeys 拒绝更新主机请求体中出现资产、归档或主机密钥字段，避免双写入口
func ValidateHostUpdateKeys(raw map[string]json.RawMessage) error {
	for k := range raw {
		if hostReservedFields[k] {
			return fmt.Errorf("%w: 字段 %s 需通过对应专用接口维护", ErrInvalid, k)
		}
	}
	return nil
}

// ValidateHostAccount 校验主机账户入参，供 HTTP 入口在写审计前复用
func ValidateHostAccount(a HostAccount) error {
	if strings.TrimSpace(a.Alias) == "" {
		return fmt.Errorf("%w: 账户别名不能为空", ErrInvalid)
	}
	if strings.TrimSpace(a.Username) == "" {
		return fmt.Errorf("%w: 用户名不能为空", ErrInvalid)
	}
	// M1 仅实现密码认证；key 保留字段类型但入口直接拒绝，避免存入无法使用的凭据
	switch a.AuthType {
	case "password":
	default:
		return fmt.Errorf("%w: M1 仅支持密码认证", ErrInvalid)
	}
	if len(a.CredentialCiphertext) == 0 {
		return fmt.Errorf("%w: 凭据密文不能为空", ErrInvalid)
	}
	return nil
}

// validateHost 校验主机必填字段：地址非空、端口 1–65535
func validateHost(h Host) error {
	if strings.TrimSpace(h.Address) == "" {
		return fmt.Errorf("%w: 地址不能为空", ErrInvalid)
	}
	if h.Port < 1 || h.Port > 65535 {
		return fmt.Errorf("%w: 端口需在 1-65535 之间", ErrInvalid)
	}
	return nil
}

// defaultOS 未指定操作系统时按 Linux 处理
func defaultOS(os string) string {
	if os == "" {
		return "linux"
	}
	return os
}

// splitTag 把 k=v 拆成键值，任一侧为空视为非法
func splitTag(tag string) (string, string, bool) {
	k, v, ok := strings.Cut(tag, "=")
	if !ok || k == "" || v == "" {
		return "", "", false
	}
	return k, v, true
}
