// 文件名: socket.ts
// 描述: 浏览器终端 WebSocket 封装，负责 base64 数据帧编解码、错误上抛与窗口调整
// 作者: 江超欢
// 创建日期: 2026-12-11

/**
 * WebSocketLike 终端所需的最小连接能力
 * 抽成接口便于单元测试注入假连接，不依赖 jsdom 的 WebSocket
 */
export interface WebSocketLike {
  send(data: string): void
  close(): void
  onmessage: ((ev: MessageEvent) => void) | null
  onerror: ((ev: Event) => void) | null
  onclose: ((ev: CloseEvent) => void) | null
  // readyState 用于在握手完成前拦截发送，避免 InvalidStateError
  readyState: number
}

// DangerEvent 危险命令命中事件，字段由服务端 snake_case 转换为 camelCase
export interface DangerEvent {
  requestId?: string
  action: "block" | "confirm"
  ruleId: string
  ruleName: string
  description: string
}

// TerminalNotice 非致命提示事件，会话保持可用
export interface TerminalNotice {
  code: string
  message: string
}

// TerminalFrame 中心转发的隧道帧；错误码可能在 payload.code 或帧顶层 code
interface TerminalFrame {
  type?: string
  code?: string
  payload?: {
    data?: string
    code?: string
    request_id?: string
    action?: string
    rule_id?: string
    rule_name?: string
    description?: string
    message?: string
  }
}

// defaultError 服务端未给出错误码时的兜底提示
const defaultError = "connection_error"

// wsOpen 对应 WebSocket.OPEN；握手完成前不发送任何帧
const wsOpen = 1

/**
 * TerminalSocket 终端连接封装
 * 输入以 terminal_data 帧发送，尺寸变化以 terminal_resize 帧发送；
 * 首次出错后主动断开并停止收发，避免残留的节点会话继续占用资源
 */
export class TerminalSocket {
  private readonly socket: WebSocketLike
  // decoder 复用同一实例，避免每次解码新建对象
  private readonly decoder = new TextDecoder()
  private dataHandler: (data: string) => void = () => {}
  private errorHandler: (code: string) => void = () => {}
  private dangerHandler: (event: DangerEvent) => void = () => {}
  private dangerExpiredHandler: (requestId: string) => void = () => {}
  private noticeHandler: (notice: TerminalNotice) => void = () => {}
  private failed = false

  // factory 默认用浏览器 WebSocket；同源地址会自动携带会话 Cookie
  constructor(url: string, factory: (url: string) => WebSocketLike = (u) => new WebSocket(u)) {
    this.socket = factory(url)
    this.socket.onmessage = (ev) => this.handleMessage(String(ev.data))
    this.socket.onerror = () => this.fail(defaultError)
    this.socket.onclose = () => this.fail("connection_closed")
  }

  // onData 注册终端输出回调，收到 UTF-8 文本
  onData(cb: (data: string) => void): void {
    this.dataHandler = cb
  }

  // onError 注册错误回调，参数为服务端错误码
  onError(cb: (code: string) => void): void {
    this.errorHandler = cb
  }

  // onDanger 注册危险命令命中回调
  onDanger(cb: (event: DangerEvent) => void): void {
    this.dangerHandler = cb
  }

  // onDangerExpired 注册确认请求超时回调
  onDangerExpired(cb: (requestId: string) => void): void {
    this.dangerExpiredHandler = cb
  }

  // onNotice 注册非致命提示回调
  onNotice(cb: (notice: TerminalNotice) => void): void {
    this.noticeHandler = cb
  }

  // confirmDanger 向中心发送二次确认结果，网关处理且不转发节点
  confirmDanger(requestId: string, approve: boolean): void {
    this.write("terminal_confirm", { request_id: requestId, approve })
  }

  // send 把键盘输入编码为 base64 后发出
  send(data: string): void {
    this.write("terminal_data", { data: encodeBase64(data) })
  }

  // resize 发送终端窗口尺寸
  resize(cols: number, rows: number): void {
    this.write("terminal_resize", { cols, rows })
  }

  // close 主动断开；组件卸载时调用，不上报错误
  close(): void {
    this.failed = true
    this.socket.close()
  }

  // handleMessage 解析中心下发的 JSON 帧并分发
  private handleMessage(raw: string): void {
    let frame: TerminalFrame
    try {
      frame = JSON.parse(raw) as TerminalFrame
    } catch {
      // 非 JSON 帧（如心跳）直接忽略
      return
    }
    if (frame.type === "terminal_data" && frame.payload?.data) {
      // stream: true 保留帧尾不完整的 UTF-8 序列，与下一帧拼接后再输出
      this.dataHandler(this.decoder.decode(decodeBase64(frame.payload.data), { stream: true }))
      return
    }
    if (frame.type === "terminal_danger" && frame.payload) {
      const payload = frame.payload
      if (payload.action === "block" || payload.action === "confirm") {
        this.dangerHandler({
          requestId: payload.request_id,
          action: payload.action,
          ruleId: payload.rule_id ?? "",
          ruleName: payload.rule_name ?? "",
          description: payload.description ?? "",
        })
      }
      return
    }
    if (frame.type === "terminal_danger_expired" && frame.payload?.request_id) {
      this.dangerExpiredHandler(frame.payload.request_id)
      return
    }
    if (frame.type === "terminal_notice" && frame.payload) {
      this.noticeHandler({
        code: frame.payload.code ?? "",
        message: frame.payload.message ?? "",
      })
      return
    }
    if (frame.type === "error") {
      this.fail(frame.payload?.code ?? frame.code ?? defaultError)
      return
    }
    // 终端正常退出同样结束输入，交由页面展示提示
    if (frame.type === "terminal_exit") {
      this.fail("terminal_exit")
    }
  }

  // write 统一的帧组装与发送；连接未 OPEN 或已失败时丢弃
  private write(type: string, payload: unknown): void {
    if (this.failed || this.socket.readyState !== wsOpen) {
      return
    }
    this.socket.send(JSON.stringify({ type, payload }))
  }

  // fail 首次错误生效：上报并断开，后续错误与输入都被忽略
  private fail(code: string): void {
    if (this.failed) {
      return
    }
    this.failed = true
    this.errorHandler(code)
    this.socket.close()
  }
}

// encodeBase64 UTF-8 文本编码为 base64，终端帧只走 JSON
function encodeBase64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ""
  for (const byte of bytes) {
    binary += String.fromCharCode(byte)
  }
  return btoa(binary)
}

// decodeBase64 base64 解码为 UTF-8 字节
function decodeBase64(data: string): Uint8Array {
  const binary = atob(data)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}
