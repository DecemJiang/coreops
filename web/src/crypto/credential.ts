// 文件名: credential.ts
// 描述: 浏览器侧凭据加密：用节点公钥做 RSA-OAEP SHA-256，输出 base64 密文
// 作者: 江超欢
// 创建日期: 2026-12-11

/**
 * encryptCredential 用节点上报的公钥 PEM 加密凭据明文
 *
 * 参数:
 *   publicKeyPEM: 节点加密公钥，SPKI PEM
 *   secret: 凭据明文
 *
 * 返回:
 *   base64 编码的 RSA-OAEP（SHA-256）密文，中心原样存储
 */
export async function encryptCredential(publicKeyPEM: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "spki",
    pemToDER(publicKeyPEM),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  )
  const ciphertext = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, new TextEncoder().encode(secret))
  return toBase64(new Uint8Array(ciphertext))
}

// pemToDER 去掉 PEM 头尾与空白后把 base64 正文解码为 DER 字节
function pemToDER(pem: string): ArrayBuffer {
  const body = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")
  const binary = atob(body)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes.buffer
}

// toBase64 把字节编码为 base64，密文只有几百字节，无需分块
function toBase64(bytes: Uint8Array): string {
  let binary = ""
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary)
}
