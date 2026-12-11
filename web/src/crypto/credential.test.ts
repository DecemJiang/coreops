// 文件名: credential.test.ts
// 描述: 浏览器凭据加密测试：用 WebCrypto 私钥验证 RSA-OAEP SHA-256 往返
// 作者: 江超欢
// 创建日期: 2026-12-11
// @ts-expect-error 项目未启用 @types/node，测试用 Node 的 WebCrypto
import { webcrypto } from "node:crypto"
import { afterEach, describe, expect, it, vi } from "vitest"

import { encryptCredential } from "./credential"

// jsdom 的 crypto 只有 getRandomValues，用 Node 的 WebCrypto 提供 subtle
vi.stubGlobal("crypto", webcrypto)

afterEach(() => {
  vi.unstubAllGlobals()
  vi.stubGlobal("crypto", webcrypto)
})

// toPEM 把 SPKI DER 编码为公钥 PEM，模拟节点上报的公钥
function toPEM(der: ArrayBuffer): string {
  const body = btoa(String.fromCharCode(...new Uint8Array(der)))
  const lines = body.match(/.{1,64}/g)?.join("\n") ?? ""
  return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n`
}

// fromBase64 把 base64 字符串还原为字节
function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (c) => c.charCodeAt(0))
}

describe("encryptCredential", () => {
  it("encrypts so that RSA-OAEP SHA-256 can decrypt", async () => {
    const pair = (await webcrypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    )) as CryptoKeyPair

    const spki = await webcrypto.subtle.exportKey("spki", pair.publicKey)
    const secret = `p@ss 密码 "x"`
    const b64 = await encryptCredential(toPEM(spki), secret)
    const ciphertext = fromBase64(b64)

    // RSA-3072 的密文固定 384 字节
    expect(ciphertext).toHaveLength(384)

    const plain = await webcrypto.subtle.decrypt({ name: "RSA-OAEP" }, pair.privateKey, ciphertext)
    expect(new TextDecoder().decode(plain)).toBe(secret)
  })

  it("每次加密使用随机填充，同一明文得到不同密文", async () => {
    const pair = (await webcrypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    )) as CryptoKeyPair
    const spki = await webcrypto.subtle.exportKey("spki", pair.publicKey)
    const pem = toPEM(spki)

    const first = await encryptCredential(pem, "same-secret")
    const second = await encryptCredential(pem, "same-secret")
    expect(first).not.toBe(second)
  })
})
