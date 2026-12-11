// 文件名: ca_test.go
// 描述: 节点 CA 的纯加密测试：证书签发、可验证性与持久化复用
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// statKey 返回 CA 私钥文件信息，供权限断言使用
func statKey(dir string) (os.FileInfo, error) {
	return os.Stat(filepath.Join(dir, "ca.key"))
}

// newTestCA 在临时目录构造 CA，测试结束随目录清理
func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	return ca
}

// pemOf 把 DER 编码为 PEM
func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// TestSignCSRProducesVerifiableClientCert 校验签发的叶子证书可被 CA 验证且用途为客户端认证
func TestSignCSRProducesVerifiableClientCert(t *testing.T) {
	ca := newTestCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}

	der, err := ca.SignCSR(pemOf(csr), "node-1")
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析证书: %v", err)
	}
	if err := cert.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatalf("证书未由 CA 签发: %v", err)
	}
	if cert.Subject.CommonName != "node-1" {
		t.Fatalf("CN = %q, 期望 node-1", cert.Subject.CommonName)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("ExtKeyUsage = %v, 期望 ClientAuth", cert.ExtKeyUsage)
	}
	// 有效期应为签发时刻起约 365 天
	if d := time.Until(cert.NotAfter); d < 364*24*time.Hour || d > 366*24*time.Hour {
		t.Fatalf("NotAfter 距现在 %v, 期望约 365 天", d)
	}
}

// TestLoadOrCreateCAReusesPersistedCA 校验二次加载返回同一 CA，且私钥文件权限为 0600
func TestLoadOrCreateCAReusesPersistedCA(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("首次加载: %v", err)
	}
	second, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatalf("二次加载: %v", err)
	}
	if first.Fingerprint() != second.Fingerprint() {
		t.Fatalf("指纹不一致: %s != %s", first.Fingerprint(), second.Fingerprint())
	}
	info, err := statKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Windows 不完整实现 POSIX 权限，仅在类 Unix 系统校验
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key 权限 = %v, 期望 0600", info.Mode().Perm())
	}
}
