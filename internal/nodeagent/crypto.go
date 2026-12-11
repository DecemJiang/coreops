// 文件名: crypto.go
// 描述: 节点凭据解密：用 enc.key 私钥解开浏览器以 RSA-OAEP SHA-256 加密的密文
// 作者: 江超欢
// 创建日期: 2026-12-11
package nodeagent

import (
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

// DecryptCredential 解密浏览器用节点公钥加密的凭据密文，返回 UTF-8 明文
// 私钥优先用 Agent 已加载的那把，缺失时从配置文件路径懒加载并缓存
func (a *Agent) DecryptCredential(ciphertext []byte) (string, error) {
	key, err := a.encryptionKey()
	if err != nil {
		return "", err
	}
	plaintext, err := rsa.DecryptOAEP(sha256.New(), nil, key, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("解密凭据: %w", err)
	}
	return string(plaintext), nil
}

// encryptionKey 返回内存中的凭据解密私钥，未加载时从 enc.key 只读加载并缓存
// 缺失或无法解析时返回明确错误，不生成新密钥，避免与中心登记的公钥错配
func (a *Agent) encryptionKey() (*rsa.PrivateKey, error) {
	a.encOnce.Do(func() {
		if a.encPriv != nil {
			return
		}
		a.encPriv, a.encErr = readEncKey(resolveIdentity(a.cfg).enc)
		if a.encErr != nil {
			a.encErr = fmt.Errorf("加载凭据解密私钥: %w", a.encErr)
		}
	})
	return a.encPriv, a.encErr
}
