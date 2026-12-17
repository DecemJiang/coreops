// 文件名: model.go
// 描述: inventory 领域模型与存储接口
// 作者: 江超欢
// 创建日期: 2026-12-11
package inventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coreops/coreops/internal/rbac"
)

// inventory 相关错误
var (
	// ErrInvalid 入参校验失败
	ErrInvalid = errors.New("参数不合法")
	// ErrNotFound 资源不存在
	ErrNotFound = errors.New("资源不存在")
	// ErrConflict 唯一约束冲突
	ErrConflict = errors.New("资源已存在")
	// ErrHostArchived 主机已归档，禁止终端、SFTP 与账户写入
	ErrHostArchived = fmt.Errorf("%w: 主机已归档", ErrConflict)
)

// Site 站点
type Site struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
}

// Node 控制节点
type Node struct {
	ID         uuid.UUID  `json:"id"`
	SiteID     uuid.UUID  `json:"site_id"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	Version    string     `json:"version"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

// Host 主机元信息，含 CMDB 固定资产字段（自定义字段见 CMDB 接口）
type Host struct {
	ID       uuid.UUID         `json:"id"`
	NodeID   uuid.UUID         `json:"node_id"`
	Name     string            `json:"name"`
	Address  string            `json:"address"`
	Port     int               `json:"port"`
	OS       string            `json:"os"`
	DomainID *uuid.UUID        `json:"domain_id,omitempty"`
	Tags     map[string]string `json:"tags"`
	// SSHHostKey 固定的 SSH 主机密钥 SHA256 指纹，空表示尚未固定（TOFU）
	SSHHostKey string     `json:"ssh_host_key"`
	ArchivedAt *time.Time `json:"archived_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	// 资产固定字段，数值字段为 nil 表示未设置
	IDC      string `json:"idc"`
	Rack     string `json:"rack"`
	Purpose  string `json:"purpose"`
	Owner    string `json:"owner"`
	Env      string `json:"env"`
	AssetNo  string `json:"asset_no"`
	CPUCores *int   `json:"cpu_cores"`
	MemMB    *int   `json:"mem_mb"`
	DiskGB   *int   `json:"disk_gb"`
}

// HostAccount 主机账户元信息；凭据只存密文且不对外输出
type HostAccount struct {
	HostID               uuid.UUID `json:"host_id"`
	Alias                string    `json:"alias"`
	Username             string    `json:"username"`
	AuthType             string    `json:"auth_type"`
	CredentialCiphertext []byte    `json:"-"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// Domain 业务域
type Domain struct {
	ID     uuid.UUID  `json:"id"`
	Name   string     `json:"name"`
	SiteID *uuid.UUID `json:"site_id,omitempty"`
}

// HostFilter 主机筛选条件；Tag 为 k=v，Query 对名称、地址、负责人、用途与资产编号做大小写不敏感匹配。
// Limit <= 0 默认返回 100 条；Limit < 0 表示不分页返回全部（供任务目标展开等内部全量查询使用）
type HostFilter struct {
	NodeID          uuid.UUID
	DomainID        uuid.UUID
	Tag             string
	Query           string
	IDC             string
	Owner           string
	Env             string
	Purpose         string
	OS              string
	IncludeArchived bool
	Limit           int
	Offset          int
}

// Store inventory 持久化接口
type Store interface {
	// ListSites 列出全部站点
	ListSites(ctx context.Context) ([]Site, error)
	// CreateSite 创建站点
	CreateSite(ctx context.Context, name, desc string) (Site, error)
	// ListNodes 列出节点，siteID 为 uuid.Nil 时返回全部
	ListNodes(ctx context.Context, siteID uuid.UUID) ([]Node, error)
	// NodePublicKey 返回节点的凭据加密公钥 PEM，节点未注册公钥时返回空串
	NodePublicKey(ctx context.Context, nodeID uuid.UUID) (string, error)
	// CreateNode 在站点下创建节点
	CreateNode(ctx context.Context, siteID uuid.UUID, name string) (Node, error)
	// ListHosts 按筛选条件列出主机
	ListHosts(ctx context.Context, f HostFilter) ([]Host, error)
	// GetHost 按 ID 查询主机
	GetHost(ctx context.Context, id uuid.UUID) (Host, error)
	// GetHostByEndpoint 按 (node_id, address, port) 查询主机，不存在返回 ErrNotFound
	GetHostByEndpoint(ctx context.Context, nodeID uuid.UUID, address string, port int) (Host, error)
	// CreateHost 创建主机
	CreateHost(ctx context.Context, h Host) (Host, error)
	// UpdateHost 更新主机
	UpdateHost(ctx context.Context, h Host) (Host, error)
	// UpsertHost 按 (node_id, address, port) 幂等写入主机，资产变更以 actorID 记入 asset_history
	UpsertHost(ctx context.Context, h Host, actorID uuid.UUID) (Host, error)
	// ArchiveHost 归档主机（软删除）
	ArchiveHost(ctx context.Context, id uuid.UUID) error
	// RestoreHost 恢复已归档主机
	RestoreHost(ctx context.Context, id uuid.UUID) error
	// SetHostKey 设置或清除主机 SSH 主机密钥指纹，空串表示清除
	SetHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error
	// PinHostKey 仅在主机指纹为空时写入观察值（TOFU），已有值时不覆盖且不报错
	PinHostKey(ctx context.Context, id uuid.UUID, fingerprint string) error
	// UpsertHostAccount 写入或覆盖主机账户
	UpsertHostAccount(ctx context.Context, a HostAccount) error
	// GetHostAccount 按别名查询主机账户，返回含凭据密文，调用方不得记录密文
	GetHostAccount(ctx context.Context, hostID uuid.UUID, alias string) (HostAccount, error)
	// ListHostAccounts 列出主机账户；不返回凭据密文以外的敏感字段
	ListHostAccounts(ctx context.Context, hostID uuid.UUID) ([]HostAccount, error)
	// CreateHostWithAccount 在同一事务内创建主机（含 SSH 主机密钥）与账户，调用 auditFn 后提交；任一步失败回滚
	CreateHostWithAccount(ctx context.Context, h Host, a HostAccount, auditFn func(ctx context.Context, tx pgx.Tx) error) (Host, error)
	// ListDomains 列出全部业务域
	ListDomains(ctx context.Context) ([]Domain, error)
	// CreateDomain 创建业务域，siteID 可为空
	CreateDomain(ctx context.Context, name string, siteID *uuid.UUID) (Domain, error)
	// ListGrantsForUser 列出用户的有效授权（直接授权与所属用户组授权，合并角色动作）
	ListGrantsForUser(ctx context.Context, userID uuid.UUID) ([]rbac.Grant, error)
	// CreateGrant 创建授权
	CreateGrant(ctx context.Context, g rbac.Grant) (rbac.Grant, error)
	// SubjectExists 判断用户或用户组是否存在，未知主体类型返回 false,nil
	SubjectExists(ctx context.Context, subjectType string, id uuid.UUID) (bool, error)
	// RoleExists 判断角色是否存在
	RoleExists(ctx context.Context, id uuid.UUID) (bool, error)
}
