// 文件名: registry.go
// 描述: 节点注册令牌的生成与一次性消费，以及注册时的证书签发与公钥落库
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodes

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coreops/coreops/internal/audit"
	"github.com/coreops/coreops/internal/inventory"
)

// ErrTokenUsed 注册令牌无效、过期或已被使用；对外统一表现为 401，不区分原因
var ErrTokenUsed = errors.New("注册令牌无效或已使用")

// ErrInvalidCSR 节点提交的 CSR 无法解析或签名校验失败
var ErrInvalidCSR = errors.New("CSR 无效")

// ErrNodeNotFound 节点不存在
var ErrNodeNotFound = errors.New("节点不存在")

// ErrFingerprintMismatch 节点已固定其他证书指纹，首次连接写回被拒绝
var ErrFingerprintMismatch = errors.New("证书指纹不一致")

// tokenTTL 注册令牌有效期
const tokenTTL = 24 * time.Hour

// Registry 节点注册存储，负责令牌签发与消费
type Registry struct {
	pool    *pgxpool.Pool
	ca      *CA
	auditor *audit.Service
}

// NewRegistry 构造节点注册仓储；auditor 用于注册换证时在同一事务内写审计
func NewRegistry(pool *pgxpool.Pool, ca *CA, auditor *audit.Service) *Registry {
	return &Registry{pool: pool, ca: ca, auditor: auditor}
}

// NodeStatus 查询节点状态；节点不存在时返回 ErrNodeNotFound
func (r *Registry) NodeStatus(ctx context.Context, nodeID uuid.UUID) (string, error) {
	var status string
	err := r.pool.QueryRow(ctx, `select status from nodes where id = $1`, nodeID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNodeNotFound
	}
	if err != nil {
		return "", fmt.Errorf("查询节点状态: %w", err)
	}
	return status, nil
}

// NodeVersion 查询节点当前版本与状态；节点不存在时返回 ErrNodeNotFound
func (r *Registry) NodeVersion(ctx context.Context, nodeID uuid.UUID) (version, status string, err error) {
	err = r.pool.QueryRow(ctx, `select version, status from nodes where id = $1`, nodeID).Scan(&version, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNodeNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("查询节点版本: %w", err)
	}
	return version, status, nil
}

// CertFingerprint 查询节点的证书指纹；节点不存在时返回 ErrNodeNotFound
func (r *Registry) CertFingerprint(ctx context.Context, nodeID uuid.UUID) (string, error) {
	var fp string
	err := r.pool.QueryRow(ctx, `select cert_fingerprint from nodes where id = $1`, nodeID).Scan(&fp)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNodeNotFound
	}
	if err != nil {
		return "", fmt.Errorf("查询节点证书指纹: %w", err)
	}
	return fp, nil
}

// SetCertFingerprint 条件写回节点证书指纹（仅当为空时固定），并在同事务内写审计；
// 已固定其他指纹时返回 ErrFingerprintMismatch，节点不存在返回 ErrNodeNotFound，审计失败则回滚
func (r *Registry) SetCertFingerprint(ctx context.Context, nodeID uuid.UUID, fp string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启指纹固定事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	tag, err := tx.Exec(ctx,
		`update nodes set cert_fingerprint = $2 where id = $1 and cert_fingerprint = ''`, nodeID, fp)
	if err != nil {
		return fmt.Errorf("更新节点证书指纹: %w", err)
	}
	if tag.RowsAffected() == 0 {
		var existing string
		err := tx.QueryRow(ctx, `select cert_fingerprint from nodes where id = $1`, nodeID).Scan(&existing)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNodeNotFound
		}
		if err != nil {
			return fmt.Errorf("查询节点证书指纹: %w", err)
		}
		// 并发下已被固定为同一指纹视为幂等成功，否则拒绝
		if existing != fp {
			return ErrFingerprintMismatch
		}
		return nil
	}
	// 固定指纹与审计必须在同一事务内完成，审计失败则整体回滚
	if err := r.auditor.LogTx(ctx, tx, audit.Entry{
		Action:     "node.fingerprint_pin",
		TargetType: "node",
		TargetID:   nodeID.String(),
		Detail:     map[string]any{"node_id": nodeID.String(), "fingerprint": fp},
	}); err != nil {
		return fmt.Errorf("写入指纹固定审计: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交指纹固定事务: %w", err)
	}
	return nil
}

// CreateNodeWithToken 在站点下创建节点并签发一次性注册令牌，返回明文令牌（仅此一次）
func (r *Registry) CreateNodeWithToken(ctx context.Context, siteID uuid.UUID, name string) (uuid.UUID, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return uuid.Nil, "", fmt.Errorf("生成注册令牌: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("开启注册事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	var nodeID uuid.UUID
	if err := tx.QueryRow(ctx,
		`insert into nodes (site_id, name) values ($1, $2) returning id`, siteID, name,
	).Scan(&nodeID); err != nil {
		return uuid.Nil, "", fmt.Errorf("创建节点: %w", mapNodeErr(err))
	}
	// 只存令牌哈希，明文不落库
	if _, err := tx.Exec(ctx,
		`insert into node_registration_tokens (token_hash, node_id, expires_at) values ($1, $2, $3)`,
		hash[:], nodeID, time.Now().Add(tokenTTL),
	); err != nil {
		return uuid.Nil, "", fmt.Errorf("写入注册令牌: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, "", fmt.Errorf("提交注册事务: %w", err)
	}
	return nodeID, token, nil
}

// Enroll 用一次性令牌换发节点证书，单事务内消费令牌、签发证书并落库公钥与指纹
// 令牌不存在、过期或已使用时统一返回 ErrTokenUsed
func (r *Registry) Enroll(ctx context.Context, token string, csrPEM []byte, encPublicKeyPEM string) (uuid.UUID, []byte, error) {
	hash := sha256.Sum256([]byte(token))

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, nil, fmt.Errorf("开启注册事务: %w", err)
	}
	defer tx.Rollback(ctx) // 已提交时回滚为空操作

	var nodeID uuid.UUID
	err = tx.QueryRow(ctx,
		`update node_registration_tokens set used_at = now()
		 where token_hash = $1 and used_at is null and expires_at > now()
		 returning node_id`, hash[:],
	).Scan(&nodeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil, ErrTokenUsed
	}
	if err != nil {
		return uuid.Nil, nil, fmt.Errorf("消费注册令牌: %w", err)
	}

	var name string
	if err := tx.QueryRow(ctx, `select name from nodes where id = $1`, nodeID).Scan(&name); err != nil {
		return uuid.Nil, nil, fmt.Errorf("查询注册节点名称: %w", err)
	}

	der, err := r.ca.SignCSR(csrPEM, nodeID.String())
	if err != nil {
		return uuid.Nil, nil, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	fp := fingerprint(der)
	if _, err := tx.Exec(ctx,
		`update nodes set enc_public_key = $2, cert_fingerprint = $3, status = 'pending' where id = $1`,
		nodeID, encPublicKeyPEM, fp,
	); err != nil {
		return uuid.Nil, nil, fmt.Errorf("更新节点注册信息: %w", err)
	}
	// 注册换证与审计必须在同一事务内完成，审计失败则整体回滚
	if err := r.auditor.LogTx(ctx, tx, audit.Entry{
		Action:     "node.enroll",
		TargetType: "node",
		TargetID:   nodeID.String(),
		Detail:     map[string]any{"name": name, "fingerprint": fp},
	}); err != nil {
		return uuid.Nil, nil, fmt.Errorf("写入注册审计: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, nil, fmt.Errorf("提交注册事务: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return nodeID, certPEM, nil
}

// SetNodeOnline 节点注册后置在线，并记录版本与最后在线时间
func (r *Registry) SetNodeOnline(ctx context.Context, nodeID uuid.UUID, version string) error {
	if _, err := r.pool.Exec(ctx,
		`update nodes set status = 'online', version = $2, last_seen_at = now() where id = $1`,
		nodeID, version,
	); err != nil {
		return fmt.Errorf("更新节点在线状态: %w", err)
	}
	return nil
}

// TouchNodeSeen 心跳时刷新节点的最后在线时间
func (r *Registry) TouchNodeSeen(ctx context.Context, nodeID uuid.UUID) error {
	if _, err := r.pool.Exec(ctx,
		`update nodes set last_seen_at = now() where id = $1`, nodeID,
	); err != nil {
		return fmt.Errorf("更新节点最后在线时间: %w", err)
	}
	return nil
}

// SetNodeOffline 节点断线时置离线
func (r *Registry) SetNodeOffline(ctx context.Context, nodeID uuid.UUID) error {
	if _, err := r.pool.Exec(ctx,
		`update nodes set status = 'offline' where id = $1`, nodeID,
	); err != nil {
		return fmt.Errorf("更新节点离线状态: %w", err)
	}
	return nil
}

// mapNodeErr 把节点写入的唯一约束冲突映射为 inventory.ErrConflict，供 HTTP 层返回 409
func mapNodeErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return inventory.ErrConflict
	}
	return err
}
