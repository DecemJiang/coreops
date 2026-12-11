// 文件名: main.go
// 描述: 生成自签名 CA 与服务端证书，供本地与冒烟环境启用 HTTPS，让节点可经 CA 文件信任中心
// 作者: 江超欢
// 创建日期: 2026-12-11
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// main 解析参数并写出 ca.crt、server.crt、server.key
func main() {
	dir := flag.String("dir", filepath.Join("data", "tls"), "证书输出目录")
	hosts := flag.String("hosts", "localhost,127.0.0.1", "服务端证书 SAN，逗号分隔")
	days := flag.Int("days", 365, "证书有效期（天）")
	flag.Parse()

	if err := generate(*dir, splitHosts(*hosts), time.Duration(*days)*24*time.Hour); err != nil {
		log.Fatalf("生成证书失败: %v", err)
	}
	fmt.Printf("证书已写入 %s\n", *dir)
}

// generate 生成 ECDSA P-256 的 CA 与服务端证书并写入目录
func generate(dir string, hosts []string, validity time.Duration) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("创建证书目录: %w", err)
	}
	now := time.Now()
	notAfter := now.Add(validity)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成 CA 私钥: %w", err)
	}
	caSerial, err := serial()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "CoreOps Dev CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("签发 CA 证书: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("解析 CA 证书: %w", err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成服务端私钥: %w", err)
	}
	serverSerial, err := serial()
	if err != nil {
		return err
	}
	serverTmpl := &x509.Certificate{
		SerialNumber: serverSerial,
		Subject:      pkix.Name{CommonName: "CoreOps Server"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			serverTmpl.IPAddresses = append(serverTmpl.IPAddresses, ip)
		} else {
			serverTmpl.DNSNames = append(serverTmpl.DNSNames, host)
		}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("签发服务端证书: %w", err)
	}

	if err := writePEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER, 0o644); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "server.crt"), "CERTIFICATE", serverDER, 0o644); err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return fmt.Errorf("编码服务端私钥: %w", err)
	}
	return writePEM(filepath.Join(dir, "server.key"), "PRIVATE KEY", keyDER, 0o600)
}

// splitHosts 去掉空白的 SAN 项，保持输入顺序
func splitHosts(raw string) []string {
	parts := strings.Split(raw, ",")
	hosts := make([]string, 0, len(parts))
	for _, p := range parts {
		if h := strings.TrimSpace(p); h != "" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// serial 生成随机证书序列号
func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号: %w", err)
	}
	return n, nil
}

// writePEM 把 DER 编码写成 PEM 文件
func writePEM(path, blockType string, der []byte, perm os.FileMode) error {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, perm); err != nil {
		return fmt.Errorf("写入 %s: %w", path, err)
	}
	return nil
}
