// 文件名: crypto_test.go
// 描述: 监控源 Token 加解密与密钥解析的单元测试
// 作者: 江超欢
// 创建日期: 2026-12-15
package monitor

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// TestParseSecretKey 校验 base64/hex/空串/非法输入的密钥解析行为，且错误不泄露输入
func TestParseSecretKey(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	got, err := ParseSecretKey(base64.StdEncoding.EncodeToString(key))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("base64 解析失败: got=%x err=%v", got, err)
	}

	// 大小写混合的 hex 也能解析
	hexKey := strings.ToUpper(hex.EncodeToString(key[:16])) + hex.EncodeToString(key[16:])
	got, err = ParseSecretKey(hexKey)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("hex 解析失败: got=%x err=%v", got, err)
	}

	got, err = ParseSecretKey("")
	if err != nil || got != nil {
		t.Fatalf("空串应返回 nil, nil: got=%x err=%v", got, err)
	}

	badInputs := []string{
		base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"not-valid-base64!!!",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
	}
	for _, raw := range badInputs {
		_, err := ParseSecretKey(raw)
		if err == nil {
			t.Fatalf("非法密钥 %q 应返回错误", raw)
		}
		if strings.Contains(err.Error(), raw) {
			t.Fatalf("错误信息不应包含原始密钥: %v", err)
		}
	}
}

// TestSealOpenTokenRoundTrip 校验加密再解密得到原文，且随机 nonce 使两次密文不同
func TestSealOpenTokenRoundTrip(t *testing.T) {
	key, err := ParseSecretKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	token := "zabbix-api-token-123"
	blob1, err := SealToken(key, token)
	if err != nil {
		t.Fatalf("SealToken: %v", err)
	}
	blob2, err := SealToken(key, token)
	if err != nil {
		t.Fatalf("SealToken: %v", err)
	}
	if bytes.Equal(blob1, blob2) {
		t.Fatal("两次加密结果不应相同（随机 nonce）")
	}

	plain, err := OpenToken(key, blob1)
	if err != nil {
		t.Fatalf("OpenToken: %v", err)
	}
	if plain != token {
		t.Fatalf("解密结果 = %q, 期望 %q", plain, token)
	}
}

// TestOpenTokenWrongKeyAndTampered 校验错误密钥、篡改密文与截断密文均解密失败
func TestOpenTokenWrongKeyAndTampered(t *testing.T) {
	key1 := bytes.Repeat([]byte{1}, 32)
	key2 := bytes.Repeat([]byte{2}, 32)
	blob, err := SealToken(key1, "secret-token")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := OpenToken(key2, blob); err == nil {
		t.Fatal("错误密钥应解密失败")
	}

	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := OpenToken(key1, tampered); err == nil {
		t.Fatal("篡改密文应解密失败")
	}

	if _, err := OpenToken(key1, blob[:len(blob)-1]); err == nil {
		t.Fatal("截断密文应解密失败")
	}

	if _, err := OpenToken(key1, nil); err == nil {
		t.Fatal("空密文应解密失败")
	}

	if _, err := OpenToken(key1, blob[:5]); err == nil {
		t.Fatal("短于 nonce 的密文应解密失败")
	}
}

// TestSealTokenRejectsEmptyToken 校验空 Token 与非法密钥长度返回错误
func TestSealTokenRejectsEmptyToken(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	if _, err := SealToken(key, ""); err == nil {
		t.Fatal("空 token 应返回错误")
	}
	if _, err := SealToken(key[:16], "token"); err == nil {
		t.Fatal("密钥长度非 32 应返回错误")
	}
	if _, err := OpenToken(key[:16], make([]byte, 40)); err == nil {
		t.Fatal("OpenToken 密钥长度非 32 应返回错误")
	}
}
