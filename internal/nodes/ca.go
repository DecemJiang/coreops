// 文件名: ca.go
// 描述: 节点 CA 的生成与持久化，以及为节点 CSR 签发客户端证书
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	// caCertFile CA 证书文件名
	caCertFile = "ca.crt"
	// caKeyFile CA 私钥文件名
	caKeyFile = "ca.key"
	// caValidity CA 根证书有效期
	caValidity = 10 * 365 * 24 * time.Hour
	// leafValidity 节点叶子证书有效期
	leafValidity = 365 * 24 * time.Hour
)

// CA 节点证书签发中心；cert 与 key 在进程生命周期内只读
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// LoadOrCreateCA 从 dir 加载 CA，文件不存在时生成 ECDSA P-256 自签根证书并落盘
// 只允许 ca.crt 与 ca.key 同时存在或同时缺失，避免用错配的密钥签发证书
func LoadOrCreateCA(dir string) (*CA, error) {
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		return parseCA(certPEM, keyPEM)
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 CA 文件: cert=%v key=%v", certErr, keyErr)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 CA 目录: %w", err)
	}
	ca, err := generateCA()
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		return nil, fmt.Errorf("编码 CA 私钥: %w", err)
	}
	// 私钥只允许属主读写，证书可公开分发
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, fmt.Errorf("写入 CA 私钥: %w", err)
	}
	if err := os.WriteFile(certPath, ca.PEM(), 0o644); err != nil {
		return nil, fmt.Errorf("写入 CA 证书: %w", err)
	}
	return ca, nil
}

// generateCA 生成自签根证书与私钥
func generateCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成 CA 私钥: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "CoreOps Node CA", Organization: []string{"CoreOps"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("签发 CA 证书: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 证书: %w", err)
	}
	return &CA{cert: cert, key: key}, nil
}

// parseCA 解析已落盘的 CA 证书与私钥，并校验二者匹配
func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("CA 证书不是合法 PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 证书: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("CA 私钥不是合法 PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 私钥: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("CA 证书与私钥不匹配")
	}
	return &CA{cert: cert, key: key}, nil
}

// SignCSR 校验 CSR 签名后用 CA 签发客户端证书，返回 DER 编码的证书
func (ca *CA) SignCSR(csrPEM []byte, commonName string) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, fmt.Errorf("CSR 不是合法 PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CSR: %w", err)
	}
	// 拒绝伪造或损坏的 CSR，防止用他人公钥冒领证书
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("校验 CSR 签名: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("签发节点证书: %w", err)
	}
	return der, nil
}

// CertPool 返回仅含本 CA 的证书池，供节点校验中心证书
func (ca *CA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// Fingerprint 返回 CA 证书 DER 的 SHA-256 小写十六进制指纹
func (ca *CA) Fingerprint() string {
	return fingerprint(ca.cert.Raw)
}

// PEM 返回 CA 证书的 PEM 编码，供注册响应下发给节点
func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

// randomSerial 生成 128 位随机证书序列号
func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号: %w", err)
	}
	return serial, nil
}

// fingerprint 计算 DER 证书的 SHA-256 小写十六进制指纹
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
