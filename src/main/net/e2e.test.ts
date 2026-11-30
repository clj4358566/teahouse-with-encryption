import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createConnection, createServer, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { once } from 'node:events'
import { CAPS, MSG_TYPES, UDP_MAX_PAYLOAD, type Envelope, type MsgPayload, type Profile, type StoredTextResult } from '../../shared/protocol'
import { decode, encode, makeEnvelope } from './codec'
import { Messenger, type DedupStore, type QueueStore } from './messenger'
import { PeerRegistry } from './peer-registry'
import { UdpChannel } from './udp'
import {
  encryptPayload,
  encryptWriteBuffer,
  feedTcpPlain,
  generateEncIdentity,
  loadEncIdentity,
  makeEnvelopeDecryptor,
  RecordDecoder,
  sealIfNeeded,
  startTcpClientEncryption,
  acceptTcpServerEncryption
} from './e2e'
import { decodeTcpFrameObject, encodeFrame, FrameReader } from './frame'
import { TransferServer } from './transfer'

function waitClose(socket: Socket): Promise<void> {
  return new Promise((resolve) => socket.once('close', () => resolve()))
}

describe('e2e 信封加密', () => {
  it('往返解密后得到原文，线路上没有明文 payload', () => {
    const alice = generateEncIdentity('alice')
    const bob = generateEncIdentity('bob')
    const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text: '你好茶话间' })
    const profile: Profile = {
      nodeId: 'bob',
      nick: 'bob',
      company: '',
      dept: '',
      team: '',
      avatar: -1,
      profileRev: 1,
      host: 'bob-host',
      platform: 'linux',
      tcpPort: 17879,
      ver: '0.65-encryption',
      caps: [CAPS.e2e],
      encPub: bob.publicB64
    }
    const sealed = sealIfNeeded(env, 'bob', profile, alice)
    expect(sealed.enc).toBeDefined()
    expect(sealed.payload).toBeUndefined()
    const wire = JSON.parse(encode(sealed).toString('utf8')) as Record<string, unknown>
    expect(wire.payload).toBeUndefined()
    expect(JSON.stringify(wire)).not.toContain('你好茶话间')

    const result = decode(encode(sealed), makeEnvelopeDecryptor(bob))
    expect(result).toMatchObject({ ok: true, known: true, env: { type: 'msg', payload: { kind: 'text', text: '你好茶话间' } } })
  })

  it('翻转密文一位即失败，且不抛异常', () => {
    const alice = generateEncIdentity('alice')
    const bob = generateEncIdentity('bob')
    const enc = encryptPayload(
      { kind: 'text', text: 'secret' },
      { id: 'id-1', from: 'alice', type: MSG_TYPES.msg, ts: 1, to: 'bob' },
      Buffer.from(bob.publicB64, 'base64')
    )
    void alice
    const raw = Buffer.from(enc.ct, 'base64')
    raw[0] ^= 0x01
    enc.ct = raw.toString('base64')
    const env: Envelope = { v: 1, type: MSG_TYPES.msg, id: 'id-1', from: 'alice', ts: 1, payload: undefined as unknown as object, enc }
    delete (env as { payload?: unknown }).payload
    expect(decode(encode(env), makeEnvelopeDecryptor(bob))).toEqual({ ok: false, reason: 'bad-enc' })
  })

  it('用错误的收件人密钥无法解密', () => {
    const alice = generateEncIdentity('alice')
    const bob = generateEncIdentity('bob')
    const carol = generateEncIdentity('carol')
    const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text: 'secret' })
    const sealed = sealIfNeeded(env, 'bob', {
      nodeId: 'bob',
      nick: 'b',
      company: '',
      dept: '',
      team: '',
      avatar: -1,
      profileRev: 1,
      host: 'h',
      platform: 'linux',
      tcpPort: 1,
      ver: '0',
      caps: [CAPS.e2e],
      encPub: bob.publicB64
    }, alice)
    expect(decode(encode(sealed), makeEnvelopeDecryptor(carol))).toEqual({ ok: false, reason: 'bad-enc' })
  })

  it('未声明 enc1 或缺少公钥时仍走明文', () => {
    const alice = generateEncIdentity('alice')
    const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text: 'plain' })
    const legacy: Profile = {
      nodeId: 'bob',
      nick: 'bob',
      company: '',
      dept: '',
      team: '',
      avatar: -1,
      profileRev: 1,
      host: 'h',
      platform: 'linux',
      tcpPort: 1,
      ver: '0',
      caps: []
    }
    expect(sealIfNeeded(env, 'bob', legacy, alice).enc).toBeUndefined()
    expect(sealIfNeeded(env, 'bob', { ...legacy, caps: [CAPS.e2e] }, alice).enc).toBeUndefined()
    expect(decode(encode(env))).toMatchObject({ ok: true, env: { payload: { text: 'plain' } } })
  })

  it('加密开销被计入后，临界长度应改走 TCP 而不是丢包', () => {
    const alice = generateEncIdentity('alice')
    const bob = generateEncIdentity('bob')
    const text = 'x'.repeat(900)
    const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text })
    const plainLen = encode(env).length
    expect(plainLen).toBeLessThanOrEqual(UDP_MAX_PAYLOAD)
    const sealed = sealIfNeeded(env, 'bob', {
      nodeId: 'bob',
      nick: 'bob',
      company: '',
      dept: '',
      team: '',
      avatar: -1,
      profileRev: 1,
      host: 'h',
      platform: 'linux',
      tcpPort: 1,
      ver: '0',
      caps: [CAPS.e2e],
      encPub: bob.publicB64
    }, alice)
    const sealedLen = encode(sealed).length
    expect(sealedLen).toBeGreaterThan(plainLen)
    expect(sealedLen - plainLen).toBeGreaterThan(100)
    expect(encode(sealed).toString('utf8')).not.toContain(text)
  })

  it('enc 与明文 payload 同时出现会被拒绝', () => {
    const alice = generateEncIdentity('alice')
    const bob = generateEncIdentity('bob')
    const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text: 'leak' })
    const sealed = sealIfNeeded(env, 'bob', {
      nodeId: 'bob',
      nick: 'b',
      company: '',
      dept: '',
      team: '',
      avatar: -1,
      profileRev: 1,
      host: 'h',
      platform: 'linux',
      tcpPort: 1,
      ver: '0',
      caps: [CAPS.e2e],
      encPub: bob.publicB64
    }, alice)
    const raw = JSON.parse(encode(sealed).toString('utf8')) as Record<string, unknown>
    raw.payload = { kind: 'text', text: 'leak' }
    expect(decode(Buffer.from(JSON.stringify(raw), 'utf8'), makeEnvelopeDecryptor(bob))).toEqual({
      ok: false,
      reason: 'bad-enc'
    })
  })
})

describe('e2e 身份持久化', () => {
  const dirs: string[] = []
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true })
  })

  it('首次生成并按 nodeId 复用，nodeId 变化则换新密钥', () => {
    const dir = join(tmpdir(), `teahouse-enc-${Date.now()}-${Math.random().toString(16).slice(2)}`)
    mkdirSync(dir, { recursive: true })
    dirs.push(dir)
    const first = loadEncIdentity(dir, 'node-a')
    expect(first.created).toBe(true)
    expect(existsSync(join(dir, 'enc-identity.json'))).toBe(true)
    const stored = JSON.parse(readFileSync(join(dir, 'enc-identity.json'), 'utf8')) as { nodeId: string }
    expect(stored.nodeId).toBe('node-a')
    const again = loadEncIdentity(dir, 'node-a')
    expect(again.created).toBe(false)
    expect(again.identity.publicB64).toBe(first.identity.publicB64)
    const rotated = loadEncIdentity(dir, 'node-b')
    expect(rotated.created).toBe(true)
    expect(rotated.identity.publicB64).not.toBe(first.identity.publicB64)
  })

  it('迁移已有身份时保留公钥，密钥存储不可用时保留原文件', () => {
    const dir = mkdtempSync(join(tmpdir(), 'teahouse-enc-protected-'))
    dirs.push(dir)
    const path = join(dir, 'enc-identity.json')
    const legacy = loadEncIdentity(dir, 'node-a')
    let secret = ''
    const protection = {
      encryptString(value: string): Buffer { secret = value; return Buffer.from('protected-value') },
      decryptString(ciphertext: Buffer): string {
        if (!ciphertext.equals(Buffer.from('protected-value'))) throw new Error('cannot decrypt')
        return secret
      }
    }
    expect(loadEncIdentity(dir, 'node-a', protection).identity.publicB64).toBe(legacy.identity.publicB64)
    const protectedFile = readFileSync(path, 'utf8')
    expect(JSON.parse(protectedFile)).toHaveProperty('protectedSecret')
    expect(JSON.parse(protectedFile)).not.toHaveProperty('secret')
    expect(loadEncIdentity(dir, 'node-a', protection).identity.publicB64).toBe(legacy.identity.publicB64)
    expect(() => loadEncIdentity(dir, 'node-a')).toThrow('protected-identity-unavailable')
    expect(readFileSync(path, 'utf8')).toBe(protectedFile)
  })
})

describe('e2e TCP 记录层', () => {
  it('认证回执区分暂缓、写库失败、无群权限和网络不可达，补发跳过单条失败', async () => {
    const sender = generateEncIdentity('sender')
    const receiver = generateEncIdentity('receiver')
    const profile = (identity: typeof sender, tcpPort: number): Profile => ({
      nodeId: identity.nodeId, nick: identity.nodeId, company: '', dept: '', team: '', avatar: -1,
      profileRev: 1, host: '', platform: 'linux', tcpPort, ver: '0', caps: [CAPS.e2e, CAPS.authenticatedText], encPub: identity.publicB64
    })
    const senderReg = new PeerRegistry(sender.nodeId)
    const receiverReg = new PeerRegistry(receiver.nodeId)
    const senderUdp = new UdpChannel({ port: 0 })
    const receiverUdp = new UdpChannel({ port: 0 })
    const outbox = new MemQueue()
    const sending = new Messenger({ udp: senderUdp, registry: senderReg, selfId: sender.nodeId, queue: outbox,
      dedup: new MemDedup(), e2e: sender, requirePeerAuthentication: () => true, timings: { storedTextRetryDelay: 250 } })
    const receiving = new Messenger({ udp: receiverUdp, registry: receiverReg, selfId: receiver.nodeId,
      queue: new MemQueue(), dedup: new MemDedup(), e2e: receiver, requirePeerAuthentication: () => true })
    const stored = new Set<string>()
    const failures = new Map<string, StoredTextResult | Error>()
    const persist = vi.fn((env: Envelope): StoredTextResult => {
      const failure = failures.get(env.id)
      if (failure instanceof Error) throw failure
      if (failure) return failure
      stored.add(env.id)
      return 'stored'
    })
    const server = new TransferServer(0, { resolve: () => null,
      e2e: { identity: receiver, lookupPeer: (id) => receiverReg.get(id)?.profile },
      receiveStoredText: (env, peer) => receiving.acceptStoredText(env, peer, persist)
    }, '127.0.0.1')
    await server.start()
    try {
      receiverReg.touch(sender.nodeId, '127.0.0.1', 1, profile(sender, 1))
      senderReg.touch(receiver.nodeId, '127.0.0.1', 1, profile(receiver, server.port))
      expect(sending.messageProtection(receiver.nodeId)).toBe('authenticated')
      const text = (body: string) => makeEnvelope<MsgPayload>(MSG_TYPES.msg, sender.nodeId, { kind: 'text', text: body })
      const groupText = (groupId: string) => makeEnvelope<MsgPayload>(MSG_TYPES.msg, sender.nodeId, { kind: 'group-text', groupId, groupRev: 2, text: 'group message' })
      const waiting = groupText('sync-in-progress')
      const database = text('needs persistence')
      const removed = groupText('no-longer-member')
      const later = text('later message')
      expect(receiving.acceptStoredText(database, 'another-peer', persist)).toBe('rejected')
      expect(receiving.acceptTcpEnvelope(database, '127.0.0.1', sender.nodeId)).toBe(false)
      expect(persist).not.toHaveBeenCalled()
      const status = vi.fn()
      sending.on('status', status)

      failures.set(waiting.id, 'group-state-pending')
      failures.set(database.id, new Error('database unavailable'))
      failures.set(removed.id, 'group-state-pending')
      for (const env of [waiting, database, removed]) {
        await expect(sending.sendUserMessage(receiver.nodeId, env)).resolves.toBe('queued')
        expect(senderReg.get(receiver.nodeId)?.online).toBe(true)
      }
      expect(stored.size).toBe(0)
      expect(status).not.toHaveBeenCalled()
      failures.set(removed.id, 'not-member')
      outbox.enqueue(later.id, receiver.nodeId, JSON.stringify(later), Date.now())
      await sending.flushQueue(receiver.nodeId)
      expect(senderReg.get(receiver.nodeId)?.online).toBe(true)
      expect(status.mock.calls).toEqual([[removed.id, 'failed', receiver.nodeId], [later.id, 'stored', receiver.nodeId]])
      expect([...stored]).toEqual([later.id])
      expect(outbox.items.map((item) => item.msgId)).toEqual([waiting.id, database.id])
      await expect(sending.sendUserMessage(receiver.nodeId, removed)).resolves.toBe('failed')
      expect(senderReg.get(receiver.nodeId)?.online).toBe(true)

      failures.clear()
      // 没有重新上线事件，仍由退避定时器重试暂缓的两条消息。
      await vi.waitFor(() => expect(status).toHaveBeenCalledWith(database.id, 'stored', receiver.nodeId), { timeout: 2500 })
      expect(status).toHaveBeenCalledWith(waiting.id, 'stored', receiver.nodeId)
      expect(outbox.items).toHaveLength(0)

      await server.stop()
      await expect(sending.sendUserMessage(receiver.nodeId, text('network down'))).resolves.toBe('queued')
      expect(senderReg.get(receiver.nodeId)?.online).toBe(false)
    } finally {
      sending.stop()
      receiving.stop()
      await server.stop()
    }
  })

  it('仅加密的 TCP 服务拒绝明文，并按握手身份分派首个屏幕帧', async () => {
    const sender = generateEncIdentity('sender')
    const receiver = generateEncIdentity('receiver')
    const openScreen = vi.fn(() => () => undefined)
    const resolve = vi.fn(() => null)
    const server = new TransferServer(0, {
      resolve,
      openScreen,
      requireEncryption: () => true,
      e2e: {
        identity: sender,
        lookupPeer: (id) => id === receiver.nodeId ? { caps: [CAPS.e2e], encPub: receiver.publicB64 } : undefined
      }
    }, '127.0.0.1')
    await server.start()
    const clients: Socket[] = []
    try {
      const connect = async (encrypted: boolean): Promise<Socket> => {
        const socket = createConnection({ host: '127.0.0.1', port: server.port })
        clients.push(socket)
        await once(socket, 'connect')
        if (encrypted) await startTcpClientEncryption(socket, {
          identity: receiver, peerId: sender.nodeId, peerPub: Buffer.from(sender.publicB64, 'base64')
        })
        return socket
      }
      const plain = await connect(false)
      const plainClosed = waitClose(plain)
      plain.write(encodeFrame({ type: 'pull', from: receiver.nodeId, fileId: 'file', transferId: 'transfer', offset: 0 }))
      await plainClosed
      expect(resolve).not.toHaveBeenCalled()

      const sessionId = '12345678-1234-4234-8234-123456789abc'
      const screenOpen = { type: 'screen-open' as const, sessionId, token: 'a'.repeat(32), from: receiver.nodeId }
      const mismatch = await connect(true)
      const mismatchClosed = waitClose(mismatch)
      mismatch.write(encodeFrame({ ...screenOpen, from: 'another-peer' }))
      await mismatchClosed
      expect(openScreen).not.toHaveBeenCalled()

      const matching = await connect(true)
      matching.write(encodeFrame(screenOpen))
      await viWait(() => openScreen.mock.calls.length > 0)
      expect(openScreen).toHaveBeenCalledOnce()
    } finally {
      for (const client of clients) client.destroy()
      await server.stop()
    }
  })

  it('分块加密往返，密文不是合法 JSON', () => {
    const key = Buffer.alloc(32, 7)
    const plain = Buffer.from('{"type":"pull","from":"n"}')
    const wire = encryptWriteBuffer(plain, key)
    expect(wire.subarray(4).toString('utf8')).not.toContain('pull')
    expect(() => JSON.parse(wire.toString('utf8'))).toThrow()
    const decoder = new RecordDecoder(key)
    expect(Buffer.concat(decoder.feed(wire)).equals(plain)).toBe(true)
  })

  it('篡改记录后解密失败', () => {
    const key = Buffer.alloc(32, 9)
    const wire = encryptWriteBuffer(Buffer.from('hello-record'), key)
    wire[10] ^= 0x10
    const decoder = new RecordDecoder(key)
    expect(() => decoder.feed(wire)).toThrow()
  })

  it('127.0.0.1 上完成握手后记录层可双向收发', async () => {
    const clientId = generateEncIdentity('client')
    const serverId = generateEncIdentity('server')
    const server = createServer()
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
    const port = (server.address() as AddressInfo).port
    const accepted = new Promise<{ socket: Socket; frameType: string }>((resolve, reject) => {
      server.once('connection', (socket) => {
        const reader = new FrameReader(
          (frame) => {
            if (frame.type === 'enc-hello') {
              const ok = acceptTcpServerEncryption(frame, socket, {
                identity: serverId,
                lookupPeer: (id) =>
                  id === 'client' ? { encPub: clientId.publicB64, caps: [CAPS.e2e] } : undefined
              })
              expect(ok).toBe(true)
              return
            }
            resolve({ socket, frameType: frame.type })
          },
          () => undefined,
          (reason) => reject(new Error(reason))
        )
        socket.on('data', (chunk) => {
          try {
            for (const plain of feedTcpPlain(socket, chunk)) reader.feed(plain)
          } catch (err) {
            reject(err)
          }
        })
      })
    })
    const client = createConnection({ host: '127.0.0.1', port })
    await new Promise<void>((resolve, reject) => {
      client.once('error', reject)
      client.once('connect', () => resolve())
    })
    await startTcpClientEncryption(client, {
      identity: clientId,
      peerId: 'server',
      peerPub: Buffer.from(serverId.publicB64, 'base64')
    })
    const replies: Buffer[] = []
    client.on('data', (chunk) => {
      for (const plain of feedTcpPlain(client, chunk)) replies.push(plain)
    })
    client.write(encodeFrame({ type: 'wait' }))
    const got = await accepted
    expect(got.frameType).toBe('wait')
    got.socket.write(encodeFrame({ type: 'wait' }))
    await viWait(() => replies.length > 0)
    const frame = decodeTcpFrameObject(JSON.parse(replies[0]!.subarray(4).toString('utf8')))
    expect(frame).toEqual({ type: 'wait' })
    client.destroy()
    got.socket.destroy()
    await Promise.all([waitClose(client), waitClose(got.socket)])
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })
})

function viWait(pred: () => boolean, timeout = 3000): Promise<void> {
  const started = Date.now()
  return new Promise((resolve, reject) => {
    const tick = (): void => {
      if (pred()) return resolve()
      if (Date.now() - started > timeout) return reject(new Error('timeout'))
      setTimeout(tick, 15)
    }
    tick()
  })
}

class MemQueue implements QueueStore {
  items: Array<{ msgId: string; peerId: string; envelopeJson: string; created: number }> = []
  enqueue(msgId: string, peerId: string, envelopeJson: string, created: number): void {
    this.items.push({ msgId, peerId, envelopeJson, created })
  }
  listByPeer(peerId: string): Array<{ msgId: string; envelopeJson: string }> {
    return this.items.filter((i) => i.peerId === peerId).map((i) => ({ msgId: i.msgId, envelopeJson: i.envelopeJson }))
  }
  remove(msgId: string, peerId: string): void {
    this.items = this.items.filter((i) => !(i.msgId === msgId && i.peerId === peerId))
  }
  prune(): Array<{ msgId: string; peerId: string }> { return [] }
}

class MemDedup implements DedupStore {
  private readonly seen = new Set<string>()
  has(msgId: string): boolean { return this.seen.has(msgId) }
  add(msgId: string, _recvTs?: number): void { this.seen.add(msgId) }
  prune(_ttlMs?: number): void { /* noop */ }
}

describe('e2e messenger 回环', () => {
  it('仅加密时拒收明文、拒发给旧端，并保留无法加密的旧补发记录', async () => {
    const alice = generateEncIdentity('alice')
    const a = new UdpChannel({ port: 0, bindAddress: '127.0.0.1', requireEncryption: () => true })
    const b = new UdpChannel({ port: 0, bindAddress: '127.0.0.1' })
    const registry = new PeerRegistry('alice')
    const queue = new MemQueue()
    const messenger = new Messenger({ udp: a, registry, selfId: 'alice', queue, dedup: new MemDedup(),
      e2e: alice, requireEncryption: () => true })
    const outgoing = vi.spyOn(a, 'sendBuffer')
    const incoming = vi.fn()
    const dropped = vi.fn()
    messenger.on('incoming', incoming)
    a.on('drop', dropped)
    await a.start()
    await b.start()
    try {
      registry.touch('bob', '127.0.0.1', b.port, {
        nodeId: 'bob', nick: 'bob', company: '', dept: '', team: '', avatar: -1, profileRev: 1,
        host: 'b', platform: 'linux', tcpPort: 1, ver: '0', caps: []
      })
      const message = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'alice', { kind: 'text', text: 'private' })
      await expect(messenger.sendUserMessage('bob', message)).resolves.toBe('failed')
      queue.enqueue(message.id, 'bob', JSON.stringify(message), Date.now())
      await messenger.flushQueue('bob')
      expect(queue.items).toHaveLength(1)
      expect(outgoing).not.toHaveBeenCalled()
      b.send(makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'bob', { kind: 'text', text: 'legacy' }), '127.0.0.1', a.port)
      await viWait(() => dropped.mock.calls.length > 0)
      expect(dropped.mock.calls[0][0]).toBe('encryption-required')
      expect(incoming).not.toHaveBeenCalled()
      expect(outgoing).not.toHaveBeenCalled()
    } finally {
      await a.stop()
      await b.stop()
    }
  })

  it('enc1 旧端兼容收发，但开启要求对端认证后不能回退或补发', async () => {
    const aliceId = generateEncIdentity('node-alice')
    const bobId = generateEncIdentity('node-bob')
    const aliceProfile: Profile = {
      nodeId: 'node-alice', nick: 'alice', company: '', dept: '', team: '', avatar: -1, profileRev: 1,
      host: 'a', platform: 'linux', tcpPort: 1, ver: '0', caps: [CAPS.e2e], encPub: aliceId.publicB64
    }
    const bobProfile: Profile = {
      nodeId: 'node-bob', nick: 'bob', company: '', dept: '', team: '', avatar: -1, profileRev: 1,
      host: 'b', platform: 'linux', tcpPort: 1, ver: '0', caps: [CAPS.e2e], encPub: bobId.publicB64
    }
    const aUdp = new UdpChannel({ port: 0, bindAddress: '127.0.0.1', broadcastTargets: [], decrypt: makeEnvelopeDecryptor(aliceId) })
    const bUdp = new UdpChannel({ port: 0, bindAddress: '127.0.0.1', broadcastTargets: [], decrypt: makeEnvelopeDecryptor(bobId), requireEncryption: () => true })
    const aReg = new PeerRegistry('node-alice')
    const bReg = new PeerRegistry('node-bob')
    const queue = new MemQueue()
    let peerKeyAllowed = true
    let authenticationRequired = false
    const aMsg = new Messenger({ udp: aUdp, registry: aReg, selfId: 'node-alice', queue, dedup: new MemDedup(), e2e: aliceId,
      peerKeyAllowed: () => peerKeyAllowed, requirePeerAuthentication: () => authenticationRequired, timings: { ackRetrySchedule: [200, 200, 200] } })
    const bMsg = new Messenger({ udp: bUdp, registry: bReg, selfId: 'node-bob', queue: new MemQueue(), dedup: new MemDedup(), e2e: bobId,
      requirePeerAuthentication: () => authenticationRequired, timings: { ackRetrySchedule: [200, 200, 200] } })
    const incoming: Envelope[] = []
    bMsg.on('incoming', (env: Envelope) => incoming.push(env))
    const sniffed: string[] = []
    const receiveAck = vi.spyOn(bUdp, 'sendBuffer')
    // sniff inbound by wrapping Alice's send
    const aSend = aUdp.sendBuffer.bind(aUdp)
    aUdp.sendBuffer = (buf: Buffer, address: string, port: number) => {
      sniffed.push(buf.toString('utf8'))
      aSend(buf, address, port)
    }
    await aUdp.start()
    await bUdp.start()
    try {
      aReg.touch('node-bob', '127.0.0.1', bUdp.port, bobProfile)
      bReg.touch('node-alice', '127.0.0.1', aUdp.port, aliceProfile)
      expect(aMsg.messageProtection('node-bob')).toBe('encrypted')
      expect(aMsg.messageProtection('unknown')).toBe('plaintext')
      const env = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'node-alice', { kind: 'text', text: '加密你好' })
      await expect(aMsg.sendUserMessage('node-bob', env)).resolves.toBe('sent')
      expect(incoming).toHaveLength(1)
      expect(incoming[0]?.payload).toEqual({ kind: 'text', text: '加密你好' })
      expect(sniffed.some((s) => s.includes('加密你好'))).toBe(false)
      expect(sniffed.some((s) => s.includes('"enc"'))).toBe(true)

      const waiting = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'node-alice', { kind: 'text', text: '待补发' })
      queue.enqueue(waiting.id, 'node-bob', JSON.stringify(waiting), Date.now())
      peerKeyAllowed = false
      await aMsg.flushQueue('node-bob')
      expect(incoming).toHaveLength(1)
      expect(queue.items).toHaveLength(1)
      peerKeyAllowed = true
      await aMsg.flushQueue('node-bob')
      expect(incoming).toHaveLength(2)
      expect(queue.items).toHaveLength(0)

      authenticationRequired = true
      expect(aMsg.messageProtection('node-bob')).toBe('blocked')
      const legacy = makeEnvelope<MsgPayload>(MSG_TYPES.msg, 'node-alice', { kind: 'text', text: '被安全策略拦截' })
      const previousPacketCount = sniffed.length
      await expect(aMsg.sendUserMessage('node-bob', legacy)).resolves.toBe('failed')
      queue.enqueue(legacy.id, 'node-bob', JSON.stringify(legacy), Date.now())
      await aMsg.flushQueue('node-bob')
      expect(queue.items).toHaveLength(1)
      expect(sniffed).toHaveLength(previousPacketCount)
      expect(bMsg.acceptTcpEnvelope(legacy, '127.0.0.1', 'node-alice')).toBe(false)
      receiveAck.mockClear()
      const receivedLegacy = once(bUdp, 'envelope')
      aUdp.send(sealIfNeeded(legacy, 'node-bob', bobProfile, aliceId), '127.0.0.1', bUdp.port)
      await receivedLegacy
      expect(incoming).toHaveLength(2)
      expect(receiveAck).not.toHaveBeenCalled()
      expect(aReg.get('node-bob')?.online).toBe(true)

      authenticationRequired = false
      await aMsg.flushQueue('node-bob')
      expect(incoming).toHaveLength(3)
      expect(queue.items).toHaveLength(0)
    } finally {
      aMsg.stop()
      bMsg.stop()
      await aUdp.stop()
      await bUdp.stop()
    }
  })
})
