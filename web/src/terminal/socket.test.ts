// 文件名: socket.test.ts
// 描述: 终端 WebSocket 封装单元测试，覆盖 base64 编解码、错误上抛与窗口调整
// 作者: 江超欢
// 创建日期: 2026-12-11
import { describe, expect, it, vi } from "vitest"

import { TerminalSocket, type WebSocketLike } from "./socket"

// FakeWebSocket 记录发出的帧，并允许测试注入服务端消息
class FakeWebSocket implements WebSocketLike {
  sent: string[] = []
  closed = false
  onmessage: ((ev: MessageEvent) => void) | null = null
  onerror: ((ev: Event) => void) | null = null
  onclose: ((ev: CloseEvent) => void) | null = null

  // readyState 默认 OPEN；测试可传 0 模拟连接尚未建立
  constructor(public readyState = 1) {}

  send(data: string): void {
    this.sent.push(data)
  }

  close(): void {
    this.closed = true
  }

  // receive 模拟中心下发一帧 JSON
  receive(frame: unknown): void {
    this.onmessage?.({ data: JSON.stringify(frame) } as MessageEvent)
  }
}

// connect 建立带假连接的 TerminalSocket，便于断言两个方向
function connect() {
  const ws = new FakeWebSocket()
  const socket = new TerminalSocket("ws://example/api/hosts/1/terminal?account=root", () => ws)
  return { ws, socket }
}

describe("TerminalSocket", () => {
  it("把 base64 终端数据解码为字符串", () => {
    const { ws, socket } = connect()
    const onData = vi.fn()
    socket.onData(onData)

    // "ls\n" 的 base64
    ws.receive({ type: "terminal_data", payload: { data: "bHMK" } })

    expect(onData).toHaveBeenCalledWith("ls\n")
  })

  it("把输入编码为 base64 的 terminal_data 帧", () => {
    const { ws, socket } = connect()

    socket.send("a")

    expect(ws.sent).toHaveLength(1)
    expect(JSON.parse(ws.sent[0])).toEqual({ type: "terminal_data", payload: { data: "YQ==" } })
  })

  it("从 payload.code 上抛 node_offline 错误", () => {
    const { ws, socket } = connect()
    const onError = vi.fn()
    socket.onError(onError)

    ws.receive({ type: "error", payload: { code: "node_offline" } })

    expect(onError).toHaveBeenCalledWith("node_offline")
  })

  it("从帧顶层 code 上抛 node_offline 错误", () => {
    const { ws, socket } = connect()
    const onError = vi.fn()
    socket.onError(onError)

    ws.receive({ type: "error", code: "node_offline" })

    expect(onError).toHaveBeenCalledWith("node_offline")
  })

  it("尺寸变化发送 terminal_resize 帧", () => {
    const { ws, socket } = connect()

    socket.resize(120, 40)

    expect(JSON.parse(ws.sent[0])).toEqual({ type: "terminal_resize", payload: { cols: 120, rows: 40 } })
  })

  it("跨帧的多字节字符拼接后渲染为完整字符", () => {
    const { ws, socket } = connect()
    const chunks: string[] = []
    socket.onData((data) => chunks.push(data))

    // "你" = 5L2g，按字节拆分后编码为 5L0= 与 oA== 两帧，模拟 UTF-8 序列被帧边界截断
    ws.receive({ type: "terminal_data", payload: { data: "5L0=" } })
    ws.receive({ type: "terminal_data", payload: { data: "oA==" } })

    expect(chunks.join("")).toBe("你")
    expect(chunks.join("")).not.toContain("\uFFFD")
  })

  it("连接尚未 OPEN 时发送输入与尺寸不抛错", () => {
    const ws = new FakeWebSocket(0)
    const socket = new TerminalSocket("ws://example/api/hosts/1/terminal?account=root", () => ws)

    expect(() => socket.send("a")).not.toThrow()
    expect(() => socket.resize(80, 24)).not.toThrow()
    expect(ws.sent).toHaveLength(0)
  })

  it("出错后不再发送输入，且只上报一次错误", () => {
    const { ws, socket } = connect()
    const onError = vi.fn()
    socket.onError(onError)

    ws.receive({ type: "error", payload: { code: "node_offline" } })
    socket.send("a")
    ws.onclose?.({} as CloseEvent)

    expect(ws.sent).toHaveLength(0)
    expect(onError).toHaveBeenCalledTimes(1)
  })

  it("emits danger event and sends confirm frame", () => {
    const { ws, socket } = connect()
    const onDanger = vi.fn()
    const onError = vi.fn()
    socket.onDanger(onDanger)
    socket.onError(onError)

    ws.receive({
      type: "terminal_danger",
      payload: { request_id: "r1", action: "confirm", rule_id: "id1", rule_name: "重启", description: "确认重启" },
    })

    expect(onDanger).toHaveBeenCalledWith({
      requestId: "r1",
      action: "confirm",
      ruleId: "id1",
      ruleName: "重启",
      description: "确认重启",
    })
    expect(ws.closed).toBe(false)
    expect(onError).not.toHaveBeenCalled()

    socket.confirmDanger("r1", true)

    expect(JSON.parse(ws.sent[0])).toEqual({ type: "terminal_confirm", payload: { request_id: "r1", approve: true } })
  })

  it("emits danger_expired and notice without closing", () => {
    const { ws, socket } = connect()
    const onExpired = vi.fn()
    const onNotice = vi.fn()
    const onError = vi.fn()
    socket.onDangerExpired(onExpired)
    socket.onNotice(onNotice)
    socket.onError(onError)

    ws.receive({ type: "terminal_danger_expired", payload: { request_id: "r1" } })
    ws.receive({
      type: "terminal_notice",
      payload: { code: "danger_rule_unavailable", message: "危险命令规则暂不可用，输入未执行" },
    })

    expect(onExpired).toHaveBeenCalledWith("r1")
    expect(onNotice).toHaveBeenCalledWith({
      code: "danger_rule_unavailable",
      message: "危险命令规则暂不可用，输入未执行",
    })
    expect(ws.closed).toBe(false)
    expect(onError).not.toHaveBeenCalled()
  })
})
