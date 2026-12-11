// 文件名: enroll.go
// 描述: 控制节点首次注册：本地身份文件管理、CSR 生成与用注册令牌换发证书
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	// certFileName 节点 mTLS 证书文件名
	certFileName = "node.crt"
	// keyFileName 节点 mTLS 私钥文件名
	keyFileName = "node.key"
	// encFileName 节点凭据解密私钥文件名
	encFileName = "enc.key"
	// caFileName 中心 TLS 信任锚文件名
	caFileName = "ca.crt"
	// nodeCAFileName 注册响应中的节点客户端 CA 参考文件，信任锚被占用时使用
	nodeCAFileName = "node-ca.crt"
	// encKeyBits 凭据解密 RSA 密钥长度
	encKeyBits = 3072
	// enrollTimeout 注册 HTTP 请求超时
	enrollTimeout = 30 * time.Second
)

// identityFiles 节点身份文件的最终路径；Config 未显式指定时落在 DataDir 下
type identityFiles struct {
	cert string
	key  string
	enc  string
	ca   string
}

// resolveIdentity 解析身份文件路径，缺省值取 DataDir 下的约定文件名
func resolveIdentity(cfg Config) identityFiles {
	dir := cfg.DataDir
	if dir == "" {
		dir = "."
	}
	pick := func(path, name string) string {
		if path != "" {
			return path
		}
		return filepath.Join(dir, name)
	}
	return identityFiles{
		cert: pick(cfg.CertFile, certFileName),
		key:  pick(cfg.KeyFile, keyFileName),
		enc:  pick(cfg.EncKeyFile, encFileName),
		ca:   pick(cfg.CAFile, caFileName),
	}
}

// EnsureIdentity 确保凭据解密 RSA-3072 私钥与 TLS 私钥存在，已存在时原样复用
// TLS 证书由中心签发，不在本函数生成
func EnsureIdentity(cfg Config) (*rsa.PrivateKey, error) {
	files := resolveIdentity(cfg)
	enc, err := loadOrCreateEncKey(files.enc)
	if err != nil {
		return nil, err
	}
	if _, err := loadOrCreateTLSKey(files.key); err != nil {
		return nil, err
	}
	return enc, nil
}

// Enroll 用一次性注册令牌换取节点证书，并保存证书与中心 CA
func Enroll(ctx context.Context, cfg Config) error {
	// 先校验地址，避免无效（含明文）地址白白生成密钥或发出令牌
	endpoint, err := centerURL(cfg.ServerURL, "https", "/api/node/enroll")
	if err != nil {
		return err
	}
	if cfg.Token == "" {
		return fmt.Errorf("首次注册需要注册令牌")
	}
	files := resolveIdentity(cfg)
	enc, err := EnsureIdentity(cfg)
	if err != nil {
		return err
	}
	tlsKey, err := loadOrCreateTLSKey(files.key)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, tlsKey)
	if err != nil {
		return fmt.Errorf("生成 CSR: %w", err)
	}
	encPubDER, err := x509.MarshalPKIXPublicKey(&enc.PublicKey)
	if err != nil {
		return fmt.Errorf("编码加密公钥: %w", err)
	}

	body, err := json.Marshal(enrollRequest{
		Token:           cfg.Token,
		CSRPEM:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		EncPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encPubDER})),
		Version:         Version,
	})
	if err != nil {
		return fmt.Errorf("编码注册请求: %w", err)
	}

	// 与隧道一致：用配置的 CA 文件或系统根证书校验中心服务端证书
	pool, err := trustPool(files.ca, cfg.CAFile != "")
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: enrollTimeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("构造注册请求: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("请求中心注册接口: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("中心注册接口返回 %s", resp.Status)
	}
	var result enrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("解析注册响应: %w", err)
	}

	// 落盘前先确认证书与 CA 都能解析，避免存下损坏的身份文件
	if _, err := parseCertificate([]byte(result.CertPEM)); err != nil {
		return fmt.Errorf("解析中心签发的节点证书: %w", err)
	}
	if _, err := parseCertificate([]byte(result.CAPEM)); err != nil {
		return fmt.Errorf("解析中心 CA 证书: %w", err)
	}
	if err := writeFile(files.cert, []byte(result.CertPEM), 0o644); err != nil {
		return err
	}
	// 响应中的 CA 是签发节点客户端证书的 CA，不是中心 TLS 信任锚，只留存供运维参考
	if err := saveNodeCA(cfg, files, []byte(result.CAPEM)); err != nil {
		return err
	}
	logNode(cfg, "注册成功，节点证书已保存")
	return nil
}

// enrollRequest 节点注册请求体
type enrollRequest struct {
	Token           string `json:"token"`
	CSRPEM          string `json:"csr_pem"`
	EncPublicKeyPEM string `json:"enc_public_key_pem"`
	Version         string `json:"version"`
}

// enrollResponse 节点注册响应体
type enrollResponse struct {
	NodeID  string `json:"node_id"`
	CertPEM string `json:"cert_pem"`
	CAPEM   string `json:"ca_pem"`
}

// readEncKey 读取并解析已有的凭据解密私钥（PKCS#8 PEM）；只读，绝不创建文件
func readEncKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取加密私钥 %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("加密私钥 %s 不是合法 PEM", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析加密私钥: %w", err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("加密私钥 %s 不是 RSA 密钥", path)
	}
	return rsaKey, nil
}

// loadOrCreateEncKey 读取或生成 RSA-3072 凭据解密私钥（PKCS#8 PEM）
// 仅在首次初始化（EnsureIdentity）时允许生成；读取步骤复用只读的 readEncKey
func loadOrCreateEncKey(path string) (*rsa.PrivateKey, error) {
	key, err := readEncKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	key, err = rsa.GenerateKey(rand.Reader, encKeyBits)
	if err != nil {
		return nil, fmt.Errorf("生成加密私钥: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("编码加密私钥: %w", err)
	}
	if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// loadOrCreateTLSKey 读取或生成 ECDSA P-256 TLS 私钥（PKCS#8 PEM）
func loadOrCreateTLSKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, fmt.Errorf("TLS 私钥 %s 不是合法 PEM", path)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 TLS 私钥: %w", err)
		}
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("TLS 私钥 %s 不是 ECDSA 密钥", path)
		}
		return ecKey, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 TLS 私钥: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成 TLS 私钥: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("编码 TLS 私钥: %w", err)
	}
	if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// saveNodeCA 保存注册响应中的节点客户端 CA 供运维参考；它不是中心 TLS 信任锚，
// 因此不覆盖配置的信任锚路径，路径冲突时改存 node-ca.crt
func saveNodeCA(cfg Config, files identityFiles, caPEM []byte) error {
	dir := cfg.DataDir
	if dir == "" {
		dir = "."
	}
	ref := filepath.Join(dir, caFileName)
	if filepath.Clean(ref) == filepath.Clean(files.ca) {
		ref = filepath.Join(dir, nodeCAFileName)
	}
	return writeFile(ref, caPEM, 0o644)
}

// trustPool 读取中心 TLS 信任锚；显式配置但文件缺失时失败关闭（fail closed），
// 仅隐式默认路径缺失时返回 nil，交由系统根证书校验
func trustPool(path string, explicit bool) (*x509.CertPool, error) {
	pool, err := loadCertPool(path)
	if errors.Is(err, os.ErrNotExist) {
		if explicit {
			return nil, fmt.Errorf("中心 CA 文件 %s 不存在，请检查 COREOPS_NODE_CA_FILE", path)
		}
		return nil, nil
	}
	return pool, err
}

// loadCertPool 读取 PEM 证书文件构造证书池；文件不存在时返回 os.ErrNotExist
func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("CA 证书 %s 无法解析", path)
	}
	return pool, nil
}

// parseCertificate 解析 PEM 编码的单个证书
func parseCertificate(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("证书不是合法 PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// writeFile 创建父目录后写文件；私钥依赖 0600 权限收缩，Windows 上由 ACL 决定
func writeFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("创建身份文件目录: %w", err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return fmt.Errorf("写入 %s: %w", path, err)
	}
	return nil
}
