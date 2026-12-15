// 文件名: crypto.go
// 描述: 监控源只读 API Token 的 AES-256-GCM 加解密与密钥解析
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrNoSecretKey 表示未配置 COREOPS_SECRET_KEY，无法加解密监控源 Token
var ErrNoSecretKey = errors.New("未配置 COREOPS_SECRET_KEY")

// ParseSecretKey 解析 32 字节密钥：空串返回 nil,nil；支持 64 位 hex 或标准 base64
func ParseSecretKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}

	var key []byte
	var err error
	// 优先按 64 位 hex 解析（兼容大小写混合），否则按标准 base64
	if len(s) == 64 {
		if decoded, hexErr := hex.DecodeString(s); hexErr == nil {
			key = decoded
		}
	}
	if key == nil {
		key, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("密钥格式非法，需为 32 字节的 base64 或 64 位 hex")
		}
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("密钥长度必须为 32 字节")
	}
	return key, nil
}

// SealToken 用 AES-256-GCM 加密 Token，返回 nonce(12B) || ciphertext
func SealToken(key []byte, token string) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("密钥长度必须为 32 字节")
	}
	if token == "" {
		return nil, fmt.Errorf("Token 不能为空")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("生成随机 nonce 失败: %w", err)
	}
	// Seal 将密文追加到 nonce 之后，直接得到 nonce||ciphertext
	return gcm.Seal(nonce, nonce, []byte(token), nil), nil
}

// OpenToken 解密 nonce||ciphertext 形式的 Token 密文
func OpenToken(key []byte, blob []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("密钥长度必须为 32 字节")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(blob) < nonceSize+gcm.Overhead() {
		return "", fmt.Errorf("Token 密文长度非法")
	}
	nonce, ciphertext := blob[:nonceSize], blob[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("Token 解密失败: %w", err)
	}
	return string(plain), nil
}

// newGCM 按 32 字节密钥构造 AES-GCM 实例
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化 GCM 失败: %w", err)
	}
	return gcm, nil
}
