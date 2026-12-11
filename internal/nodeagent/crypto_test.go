// 文件名: crypto_test.go
// 描述: 节点凭据解密链路的测试：OAEP-SHA256 加密后由 Agent 用 enc.key 还原
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDecryptCredentialRoundTrip 验证浏览器侧同款 OAEP-SHA256 密文可由节点解密
// 私钥在首次调用时从 DataDir/enc.key 懒加载，并在多次调用间复用
func TestDecryptCredentialRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key, err := loadOrCreateEncKey(filepath.Join(dir, encFileName))
	if err != nil {
		t.Fatalf("生成加密私钥: %v", err)
	}

	secret := `p@ss 密码 "x"`
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, []byte(secret), nil)
	if err != nil {
		t.Fatalf("加密明文: %v", err)
	}

	agent := &Agent{cfg: Config{DataDir: dir}}
	if agent.encPriv != nil {
		t.Fatal("构造后的 Agent 不应预先持有解密私钥")
	}
	got, err := agent.DecryptCredential(ciphertext)
	if err != nil {
		t.Fatalf("解密凭据: %v", err)
	}
	if got != secret {
		t.Fatalf("解密结果 = %q, 期望 %q", got, secret)
	}
	if agent.encPriv == nil {
		t.Fatal("解密后私钥应缓存到 Agent 中")
	}

	// 第二次调用复用内存中的私钥，结果仍然一致
	if got, err := agent.DecryptCredential(ciphertext); err != nil || got != secret {
		t.Fatalf("二次解密 = %q, %v", got, err)
	}
}

// TestDecryptCredentialRejectsOtherKey 验证由其他密钥加密的密文解密失败且不返回明文
func TestDecryptCredentialRejectsOtherKey(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateEncKey(filepath.Join(dir, encFileName)); err != nil {
		t.Fatalf("生成加密私钥: %v", err)
	}
	other, err := rsa.GenerateKey(rand.Reader, encKeyBits)
	if err != nil {
		t.Fatalf("生成另一把密钥: %v", err)
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &other.PublicKey, []byte("secret"), nil)
	if err != nil {
		t.Fatalf("加密明文: %v", err)
	}

	if _, err := (&Agent{cfg: Config{DataDir: dir}}).DecryptCredential(ciphertext); err == nil {
		t.Fatal("其他密钥的密文应解密失败")
	}
}

// TestDecryptCredentialMissingKeyIsReadOnly 验证解密路径缺 enc.key 时只报错，不生成文件
func TestDecryptCredentialMissingKeyIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, encFileName)

	_, err := (&Agent{cfg: Config{DataDir: dir}}).DecryptCredential([]byte("ciphertext"))
	if err == nil {
		t.Fatal("缺少 enc.key 时应解密失败")
	}
	if !strings.Contains(err.Error(), "加密私钥") {
		t.Fatalf("错误信息未说明缺失加密私钥: %v", err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("解密路径不应创建 enc.key，stat 结果: %v", statErr)
	}
}
