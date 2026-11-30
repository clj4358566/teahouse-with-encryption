import type { RemoteInfo } from 'node:dgram'
import { createConnection } from 'node:net'
import { EventEmitter } from 'node:events'
import {
  CAPS,
  MSG_TYPES,
  TIMINGS,
  UDP_MAX_PAYLOAD,
  type AckPayload,
  type Envelope,
  type MsgPayload,
  type StoredTextResult,
  type Timings
} from '../../shared/protocol'
import { decodeTcpEnvelopeObject, encode, makeEnvelope } from './codec'
import { encodeFrame, FrameReader } from './frame'
import type { UdpChannel } from './udp'
import type { PeerRegistry } from './peer-registry'
import type { MessageProtection } from '../../shared/ipc'
import {
  feedTcpPlain,
  makeEnvelopeDecryptor,
  peerEncPub,
  sealIfNeeded,
  ENCRYPTED_TYPES,
  startTcpClientEncryption,
  type EncIdentity
} from './e2e'

// 可靠消息通道（protocol §7.2）：msg + ack、退避重传、离线补发、持久化去重。
// 存储经接口注入：生产用 SQLite repo，测试用内存实现 —— 本模块保持零 Electron / 零 native 依赖。

export interface QueueStore {
  enqueue(msgId: string, peerId: string, envelopeJson: string, created: number): void
  listByPeer(peerId: string): Array<{ msgId: string; envelopeJson: string }>
  listRecipients?(msgId: string): string[]
  /** 复合键删除：群消息同一 msgId 会给多个收件人各排一条（§7.4） */
  remove(msgId: string, peerId: string): void
  /** 清理过期与超限条目，返回被裁剪的 (msgId, peerId) 对 */
  prune(ttlMs: number, maxPerPeer: number): Array<{ msgId: string; peerId: string }>
}

export interface DedupStore {
  has(msgId: string): boolean
  add(msgId: string, recvTs: number): void
  prune(ttlMs: number): void
}

export type SendOutcome = 'sent' | 'stored' | 'queued' | 'failed'
type TransportResult = StoredTextResult | 'sent' | 'unreachable' | 'blocked' | 'receipt-unavailable'

function needsReceiptRetry(result: TransportResult): boolean {
  return result === 'group-state-pending' || result === 'storage-failed' || result === 'receipt-unavailable'
}

function isTextMessage(env: Envelope): boolean {
  if (env.type !== MSG_TYPES.msg) return false
  const kind = (env.payload as MsgPayload).kind
  return kind === 'text' || kind === 'group-text'
}

interface PendingEntry {
  timer: ReturnType<typeof setTimeout> | null
  expected: { ip: string; udpPort: number } | null
  settle: (result: TransportResult) => void
}

export class Messenger extends EventEmitter {
  private readonly screenSeen = new Map<string, number>()
  private readonly udp: UdpChannel
  private readonly registry: PeerRegistry
  private readonly selfId: string
  private readonly queue: QueueStore
  private readonly dedup: DedupStore
  private readonly t: Timings
  private readonly e2e?: EncIdentity
  private readonly requireEncryption?: () => boolean
  private readonly requirePeerAuthentication?: () => boolean
  private readonly peerKeyAllowed?: (peerId: string) => boolean
  private readonly pending = new Map<string, PendingEntry>()
  private readonly flushing = new Set<string>()
  private readonly cancelledQueued = new Set<string>()
  private readonly receiptRetries = new Map<string, { delay: number; timer?: ReturnType<typeof setTimeout> }>()
  private stopped = false

  constructor(opts: {
    udp: UdpChannel
    registry: PeerRegistry
    selfId: string
    queue: QueueStore
    dedup: DedupStore
    timings?: Partial<Timings>
    e2e?: EncIdentity
    requireEncryption?: () => boolean
    requirePeerAuthentication?: () => boolean
    peerKeyAllowed?: (peerId: string) => boolean
  }) {
    super()
    this.udp = opts.udp
    this.registry = opts.registry
    this.selfId = opts.selfId
    this.queue = opts.queue
    this.dedup = opts.dedup
    this.t = { ...TIMINGS, ...opts.timings }
    this.e2e = opts.e2e
    this.requireEncryption = opts.requireEncryption
    this.requirePeerAuthentication = opts.requirePeerAuthentication
    this.peerKeyAllowed = opts.peerKeyAllowed

    this.udp.on('envelope', (env: Envelope, known: boolean, rinfo: RemoteInfo) => {
      if (known) this.handle(env, rinfo)
    })
    // 对端上线（发现层判定）→ 补发发车
    this.registry.on('online', (nodeId: string) => {
      this.flushQueueSafely(nodeId)
    })
  }

  canSendEncryptedContent(peerId: string): boolean {
    return this.messageProtection(peerId) !== 'blocked'
  }

  messageProtection(peerId: string): MessageProtection {
    if (this.peerKeyAllowed?.(peerId) === false) return 'blocked'
    const profile = this.registry.get(peerId)?.profile
    const canEncrypt = Boolean(this.e2e && peerEncPub(profile))
    if (this.e2e && profile?.caps.includes(CAPS.authenticatedText)) return canEncrypt ? 'authenticated' : 'blocked'
    if (this.requirePeerAuthentication?.()) return 'blocked'
    if (canEncrypt) return 'encrypted'
    return this.requireEncryption?.() ? 'blocked' : 'plaintext'
  }

  private canSendEnvelope(peerId: string, env: Envelope): boolean {
    return !ENCRYPTED_TYPES.has(env.type) || this.canSendEncryptedContent(peerId)
  }

  private usesAuthenticatedMessages(peerId: string, env: Envelope): boolean {
    return env.type === MSG_TYPES.msg && this.e2e !== undefined &&
      this.registry.get(peerId)?.profile.caps.includes(CAPS.authenticatedText) === true
  }

  /** 只有通信不可达才将对端标为离线。认证后的暂时拒绝按退避补发。 */
  async sendUserMessage(peerId: string, env: Envelope): Promise<SendOutcome> {
    if (this.stopped || !this.canSendEnvelope(peerId, env)) return 'failed'
    const key = this.queueKey(peerId, env.id)
    const result = await this.sendAwaitAck(peerId, env)
    if (result === 'sent' || result === 'stored') {
      this.cancelledQueued.delete(key)
      return result
    }
    if (this.cancelledQueued.delete(key)) return 'queued'
    if (this.stopped || !this.canSendEnvelope(peerId, env) ||
        (result !== 'unreachable' && !needsReceiptRetry(result))) return 'failed'
    this.queue.enqueue(env.id, peerId, JSON.stringify(env), Date.now())
    if (result === 'unreachable') this.registry.markOffline(peerId)
    else this.scheduleReceiptRetry(peerId)
    return 'queued'
  }

  /** 可靠发送但不入队（文件控制报文用——对方离线时直接失败，决议 #4） */
  async sendReliable(peerId: string, env: Envelope, signal?: AbortSignal, options?: { tcpFirst?: boolean }): Promise<boolean> {
    if (!this.canSendEnvelope(peerId, env)) return false
    const acked = await this.sendAwaitAck(peerId, env, signal, options?.tcpFirst)
    if (acked === 'unreachable' && !signal?.aborted && this.canSendEnvelope(peerId, env)) this.registry.markOffline(peerId)
    return acked === 'sent' || acked === 'stored'
  }

  /** 尽力而为单发：不重试、不等 ACK、不改在线状态，丢失由对端超时兜底。
   *  供 avatar miss 等提示型报文使用（决议 #249）——旧端整包忽略且不回 ACK，
   *  走可靠通道会把对端误判为离线，故必须用本方法。仅限 UDP 单包大小。 */
  sendBestEffort(peerId: string, env: Envelope): void {
    if (!this.canSendEnvelope(peerId, env)) return
    const record = this.registry.get(peerId)
    if (!record) return
    const buf = this.outboundBuffer(peerId, env)
    if (!buf || buf.length > UDP_MAX_PAYLOAD) return
    this.udp.sendBuffer(buf, record.ip, record.udpPort)
  }

  /** 逐项补发；单条消息等待资料或存储恢复时让后续消息继续发送。 */
  async flushQueue(peerId: string): Promise<void> {
    if (this.stopped || this.flushing.has(peerId)) return
    const retry = this.receiptRetries.get(peerId)
    if (retry?.timer) {
      clearTimeout(retry.timer)
      retry.timer = undefined
    }
    let needsRetry = false
    this.flushing.add(peerId)
    try {
      for (const item of this.queue.listByPeer(peerId)) {
        const key = this.queueKey(peerId, item.msgId)
        if (this.cancelledQueued.delete(key)) continue
        let env: Envelope
        try {
          env = JSON.parse(item.envelopeJson) as Envelope
        } catch {
          this.queue.remove(item.msgId, peerId) // 损坏条目直接清掉
          continue
        }
        ;(env.payload as { resend?: boolean }).resend = true
        const result = await this.sendAwaitAck(peerId, env)
        if (this.stopped) return
        if (this.cancelledQueued.delete(key)) continue
        if (result === 'unreachable') {
          needsRetry = false
          this.registry.markOffline(peerId)
          break
        }
        if (needsReceiptRetry(result)) {
          needsRetry = true
          continue
        }
        if (result === 'blocked') continue
        this.queue.remove(item.msgId, peerId)
        this.emit('status', item.msgId, result === 'sent' || result === 'stored' ? result : 'failed', peerId)
      }
    } finally {
      this.flushing.delete(peerId)
      if (needsRetry) this.scheduleReceiptRetry(peerId)
      else if (!this.receiptRetries.get(peerId)?.timer) this.receiptRetries.delete(peerId)
    }
  }

  private scheduleReceiptRetry(peerId: string): void {
    if (this.stopped) return
    const retry = this.receiptRetries.get(peerId) ?? { delay: this.t.storedTextRetryDelay }
    if (retry.timer) return
    retry.timer = setTimeout(() => {
      retry.timer = undefined
      if (this.flushing.has(peerId)) this.scheduleReceiptRetry(peerId)
      else if (this.registry.get(peerId)) this.flushQueueSafely(peerId)
      else this.receiptRetries.delete(peerId)
    }, retry.delay)
    retry.delay = Math.min(retry.delay * 2, 60_000)
    retry.timer.unref?.()
    this.receiptRetries.set(peerId, retry)
  }

  stop(): void {
    this.stopped = true
    for (const { timer } of this.receiptRetries.values()) if (timer) clearTimeout(timer)
    this.receiptRetries.clear()
    for (const entry of this.pending.values()) entry.settle('blocked')
  }

  /** 周期清理（启动 + 每小时）：返回被裁剪的 (msgId, peerId) 供上层标 failed */
  prune(): Array<{ msgId: string; peerId: string }> {
    this.dedup.prune(this.t.dedupTtl)
    const removed = this.queue.prune(this.t.queueTtl, this.t.queueMaxPerPeer)
    for (const { msgId, peerId } of removed) this.emit('queue-expired', msgId, peerId)
    return removed
  }

  /** 上层撤回原消息后，补发队列里不能再保留原文信封。 */
  queuedRecipients(msgId: string): string[] {
    return this.queue.listRecipients?.(msgId) ?? []
  }

  dropQueuedMessage(msgId: string, peerIds: string[]): void {
    for (const peerId of peerIds) {
      const key = this.queueKey(peerId, msgId)
      const pending = this.pending.get(key)
      if (pending || this.flushing.has(peerId)) this.cancelledQueued.add(key)
      pending?.settle('blocked')
      this.queue.remove(msgId, peerId)
    }
  }

  /** TCP 控制帧入口：复用同一套入站白名单、去重和事件分发。 */
  acceptTcpEnvelope(raw: Envelope, remoteAddress?: string, authenticatedPeer?: string): boolean {
    const result = decodeTcpEnvelopeObject(raw)
    if (!result.ok || !result.known) return false
    const env = result.env
    if (env.from === this.selfId) return false
    if (!this.canSendEnvelope(env.from, env)) return false
    if (this.usesAuthenticatedMessages(env.from, env) && (authenticatedPeer !== env.from || isTextMessage(env))) return false
    if (!isReliableControlType(env.type)) {
      return false
    }
    if (env.type === MSG_TYPES.screen) {
      if (!this.isScreenSource(env.from, remoteAddress)) return false
      if (!this.seenScreen(env)) this.emit('incoming', env, { address: remoteAddress })
      return true
    }
    if (this.dedup.has(env.id)) return true
    this.dedup.add(env.id, Date.now())
    this.emit('incoming', env, { address: remoteAddress, transport: 'tcp' })
    return true
  }

  acceptStoredText(env: Envelope, authenticatedPeer: string, store?: (env: Envelope) => StoredTextResult): StoredTextResult {
    if (authenticatedPeer !== env.from || env.from === this.selfId || !isTextMessage(env) ||
        !this.usesAuthenticatedMessages(env.from, env) || !this.canSendEnvelope(env.from, env)) return 'rejected'
    return store?.(env) ?? 'storage-failed'
  }

  /** 发送并等待 ACK：按 ackRetrySchedule 退避重发，每次重发都重读对端最新地址。
   *  等待表按 (收件人, 信封 id) 复合键——群消息同一信封并发发往多个成员互不串线（§7.4） */
  private sendAwaitAck(peerId: string, env: Envelope, signal?: AbortSignal, tcpFirst = false): Promise<TransportResult> {
    if (this.stopped || signal?.aborted || !this.canSendEnvelope(peerId, env)) return Promise.resolve('blocked')
    return new Promise((resolve) => {
      const key = this.queueKey(peerId, env.id)
      const old = this.pending.get(key)
      old?.settle('blocked') // 同键重入（手动重发）：先了结旧等待
      const tcpAbort = new AbortController()

      const entry: PendingEntry = {
        timer: null,
        expected: null,
        settle: (result: TransportResult) => {
          if (this.pending.get(key) !== entry) return
          this.pending.delete(key)
          if (entry.timer) clearTimeout(entry.timer)
          signal?.removeEventListener('abort', abort)
          if (result === 'blocked') tcpAbort.abort()
          resolve(result)
        }
      }
      this.pending.set(key, entry)
      const abort = (): void => entry.settle('blocked')
      signal?.addEventListener('abort', abort, { once: true })

      const delays = this.t.ackRetrySchedule
      let attempt = 0
      const step = (): void => {
        if (!this.canSendEnvelope(peerId, env)) {
          queueMicrotask(() => entry.settle('blocked'))
          return
        }
        if (this.usesAuthenticatedMessages(peerId, env)) {
          entry.expected = null
          void this.sendTcpAwaitAck(peerId, env, tcpAbort.signal, true).then(entry.settle)
          return
        }
        const buf = this.outboundBuffer(peerId, env)
        if (!buf) {
          queueMicrotask(() => entry.settle('blocked'))
          return
        }
        if (attempt === delays.length || buf.length > UDP_MAX_PAYLOAD) {
          entry.expected = null
          void this.sendTcpAwaitAck(peerId, env, tcpAbort.signal).then(entry.settle)
          return
        }
        const record = this.registry.get(peerId)
        if (!record) {
          queueMicrotask(() => entry.settle('unreachable'))
          return
        }
        entry.expected = { ip: record.ip, udpPort: record.udpPort }
        this.udp.sendBuffer(buf, record.ip, record.udpPort)
        entry.timer = setTimeout(step, delays[attempt])
        attempt += 1
      }
      if (tcpFirst && !this.usesAuthenticatedMessages(peerId, env)) {
        void this.sendTcpAwaitAck(peerId, env, tcpAbort.signal).then((result) => {
          if (result === 'unreachable' && this.pending.get(key) === entry) step()
          else entry.settle(result)
        })
      } else step()
    })
  }

  private sendTcpAwaitAck(peerId: string, env: Envelope, signal?: AbortSignal, authenticated = false): Promise<TransportResult> {
    if (signal?.aborted || !this.canSendEnvelope(peerId, env)) return Promise.resolve('blocked')
    const record = this.registry.get(peerId)
    if (!record) return Promise.resolve('unreachable')
    const stored = authenticated && isTextMessage(env)
    const sealed = authenticated ? env : this.sealEnvelope(peerId, env)
    if (!sealed) return Promise.resolve('blocked')
    return new Promise((resolve) => {
      let settled = false
      let connected = false
      const socket = createConnection({ host: record.ip, port: record.profile.tcpPort })
      let timer: ReturnType<typeof setTimeout>
      const settle = (result: TransportResult): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        signal?.removeEventListener('abort', abort)
        socket.destroy()
        resolve(result)
      }
      const unavailable = (): void => settle(stored && connected ? 'receipt-unavailable' : 'unreachable')
      timer = setTimeout(unavailable, 7_000)
      const abort = (): void => settle('blocked')
      signal?.addEventListener('abort', abort, { once: true })
      const reader = new FrameReader(
        (frame) => {
          if (frame.type === (stored ? 'msg-stored' : 'msg-ack') && frame.ackFor === env.id) {
            settle(stored ? 'stored' : 'sent')
            return
          }
          if (frame.type !== 'err') return
          if (!stored) { unavailable(); return }
          switch (frame.reason) {
            case 'group-state-pending':
            case 'storage-failed':
            case 'not-member':
            case 'rejected': settle(frame.reason); break
            case 'not-stored': settle('storage-failed'); break
            default: unavailable()
          }
        },
        () => undefined,
        unavailable,
        this.decryptor()
      )

      socket.setNoDelay(true)
      const attachData = (): void => {
        socket.on('data', (chunk) => {
          try {
            for (const plain of feedTcpPlain(socket, chunk)) reader.feed(plain)
          } catch {
            unavailable()
          }
        })
      }
      socket.on('connect', () => {
        connected = true
        if (!this.canSendEnvelope(peerId, env)) { settle('blocked'); return }
        const pub = this.e2e ? peerEncPub(record.profile) : null
        if (this.e2e && pub) {
          startTcpClientEncryption(socket, { identity: this.e2e, peerId, peerPub: pub })
            .then(() => {
              if (settled) return
              if (!this.canSendEnvelope(peerId, env)) { settle('blocked'); return }
              attachData()
              socket.write(encodeFrame({ type: stored ? 'msg-store' : 'msg', envelope: sealed }))
            })
            .catch(unavailable)
          return
        }
        if (authenticated) { settle('blocked'); return }
        attachData()
        socket.write(encodeFrame({ type: 'msg', envelope: sealed }))
      })
      socket.on('error', unavailable)
      socket.on('close', unavailable)
    })
  }

  private outboundBuffer(peerId: string, env: Envelope): Buffer | null {
    const sealed = this.sealEnvelope(peerId, env)
    return sealed && encode(sealed)
  }

  fitsUdpEnvelope(peerId: string, env: Envelope): boolean {
    const buffer = this.outboundBuffer(peerId, env)
    return buffer !== null && buffer.length <= UDP_MAX_PAYLOAD
  }

  private sealEnvelope(peerId: string, env: Envelope): Envelope | null {
    if (!this.e2e) return env
    try {
      return sealIfNeeded(env, peerId, this.registry.get(peerId)?.profile, this.e2e)
    } catch {
      return null
    }
  }

  private decryptor() {
    return this.e2e ? makeEnvelopeDecryptor(this.e2e) : undefined
  }

  private queueKey(peerId: string, msgId: string): string {
    return `${peerId}|${msgId}`
  }

  private flushQueueSafely(peerId: string): void {
    this.flushQueue(peerId).catch((err) => {
      if (isDatabaseClosedError(err)) return
      console.warn('[messenger] 补发队列刷新失败：', err)
    })
  }

  private handle(env: Envelope, rinfo: RemoteInfo): void {
    if (env.from === this.selfId) return
    if (!this.canSendEnvelope(env.from, env)) return
    if (this.usesAuthenticatedMessages(env.from, env)) return

    if (env.type === MSG_TYPES.ack) {
      const ackFor = (env.payload as AckPayload).ackFor
      const entry = this.pending.get(`${env.from}|${ackFor}`)
      if (entry?.expected?.ip === rinfo.address && entry.expected.udpPort === rinfo.port) {
        entry.settle('sent')
      }
      return
    }

    // 可靠类型：无条件回 ACK（含重复），让对端停止重传
    if (isReliableControlType(env.type)) {
      // 屏幕授权绑定原有地址；不能先 touch 把不可信来源变成当前地址。
      if (env.type === MSG_TYPES.screen && !this.isScreenSource(env.from, rinfo.address)) return
      if (env.type !== MSG_TYPES.screen && this.registry.get(env.from)) {
        const record = this.registry.touch(env.from, rinfo.address, rinfo.port)
        if (!record) return
      }
      const ack = makeEnvelope<AckPayload>(MSG_TYPES.ack, this.selfId, { ackFor: env.id })
      this.udp.send(ack, rinfo.address, rinfo.port)

      if (env.type === MSG_TYPES.screen) {
        if (!this.seenScreen(env)) this.emit('incoming', env, rinfo)
        return
      }

      if (this.dedup.has(env.id)) return // 补发/重传造成的重复，只应答不重复处理
      this.dedup.add(env.id, Date.now())
      this.emit('incoming', env, rinfo)
    }
  }
  private isScreenSource(peerId: string, ip?: string): boolean {
    const peer = this.registry.get(peerId)
    return Boolean(peer && ip && peer.ip === ip.replace(/^::ffff:/, ''))
  }

  private seenScreen(env: Envelope): boolean {
    const now = Date.now()
    for (const [key, time] of this.screenSeen) if (now - time > 120_000) this.screenSeen.delete(key)
    const key = `${env.from}|${env.id}`
    if (this.screenSeen.has(key)) return true
    if (this.screenSeen.size >= 256) this.screenSeen.delete(this.screenSeen.keys().next().value!)
    this.screenSeen.set(key, now)
    return false
  }
}

function isDatabaseClosedError(err: unknown): boolean {
  return err instanceof Error && /database connection is not open/i.test(err.message)
}

function isReliableControlType(type: string): boolean {
  return (
    type === MSG_TYPES.msg ||
    type === MSG_TYPES.fileCtl ||
    type === MSG_TYPES.group ||
    type === MSG_TYPES.avatar ||
    type === MSG_TYPES.update ||
    // 共享文件柜控制面（§8.2）：list-ok 常超 UDP 上限，必须能走 TCP 控制帧兜底
    type === MSG_TYPES.share || type === MSG_TYPES.screen
  )
}
