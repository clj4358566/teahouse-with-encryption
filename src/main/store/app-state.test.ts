import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir, type NetworkInterfaceInfo } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { addLocalScanRanges, addSharedScanRanges, importScanRanges, loadAppState, saveAppSettings, saveProfile, saveProfileCaps, saveVerifiedPeerFingerprint, type ProfilePatch } from './app-state'

const directories: string[] = []

function makeState() {
  const directory = mkdtempSync(join(tmpdir(), 'pantry-profile-'))
  directories.push(directory)
  return loadAppState(directory, '0.0.0-test')
}

afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true })
})

describe('批量添加扫描网段', () => {
  it('按当前状态合并，保留预览后同步到的网段和来源，重启后仍存在', () => {
    const state = makeState()
    saveAppSettings(state, { scanRanges: ['10.1.0.0/24'] })
    addSharedScanRanges(state, [{ cidr: '10.2.0.0/24', addedAt: Date.now() }], { nodeId: 'peer', name: '同事' })
    const source = { ...state.config.scanRangeSources['10.2.0.0/24'] }
    expect(importScanRanges(state, '10.1.0.88/24\n10.3.0.88/24')).toEqual({ ok: true, added: 1 })
    expect(state.config.scanRanges).toEqual(['10.1.0.0/24', '10.2.0.0/24', '10.3.0.0/24'])
    expect(state.config.scanRangeSources['10.2.0.0/24']).toEqual(source)
    expect(state.config.scanRangeSources['10.3.0.0/24'].source).toBe('self')
    expect(loadAppState(directories[0], '0.0.0-test').config.scanRanges).toEqual(state.config.scanRanges)
  })

  it('发现非法输入或总额度已被同期同步占用时整批拒绝，不改变内存或磁盘', () => {
    const state = makeState()
    saveAppSettings(state, { scanRanges: Array.from({ length: 20 }, (_, i) => `10.${i}.0.0/24`) })
    const before = JSON.stringify(state.config)
    const saved = readFileSync(state.configPath, 'utf8')
    expect(importScanRanges(state, '10.40.0.0/24')).toEqual({ ok: false, reason: 'too-many' })
    expect(importScanRanges(state, '10.40.0.0/24\ninvalid')).toEqual({ ok: false, reason: 'invalid' })
    expect(importScanRanges(state, ['10.40.0.0/24'])).toEqual({ ok: false, reason: 'invalid' })
    expect(JSON.stringify(state.config)).toBe(before)
    expect(readFileSync(state.configPath, 'utf8')).toBe(saved)
  })

  it('重新手动导入会清除移除忽略标记，不改变已有来源', () => {
    const state = makeState()
    saveAppSettings(state, { scanRanges: ['10.1.0.0/24'] })
    saveAppSettings(state, { scanRanges: [] })
    expect(state.config.ignoredScanRanges['10.1.0.0/24']).toBeGreaterThan(0)
    expect(importScanRanges(state, '10.1.0.1/24')).toEqual({ ok: true, added: 1 })
    expect(state.config.ignoredScanRanges['10.1.0.0/24']).toBeUndefined()
  })
})

describe('自动保存本机扫描网段', () => {
  function ipv4(address: string, prefix = 24, internal = false): NetworkInterfaceInfo {
    return { address, cidr: `${address}/${prefix}`, netmask: '', family: 'IPv4', mac: '', internal }
  }

  it('同网段续租不重复写入，切换网段按真实前缀追加，旧来源和重启后的列表均保留', () => {
    const state = makeState()
    addSharedScanRanges(state, [{ cidr: '10.1.0.0/24', addedAt: 1 }], { nodeId: 'peer', name: '同事' })
    expect(addLocalScanRanges(state, { en0: [ipv4('192.168.1.37')] })).toBe(true)
    const saved = readFileSync(state.configPath, 'utf8')
    expect(addLocalScanRanges(state, { en0: [ipv4('192.168.1.99')] })).toBe(false)
    expect(readFileSync(state.configPath, 'utf8')).toBe(saved)
    expect(addLocalScanRanges(state, { en0: [ipv4('10.5.5.42', 23)], en1: [ipv4('10.5.4.2', 23)] })).toBe(true)
    const reloaded = loadAppState(directories[0], '0.0.0-test')
    expect(reloaded.config.scanRanges).toEqual(['10.1.0.0/24', '192.168.1.0/24', '10.5.4.0/23'])
    expect(reloaded.config.scanRangeSources['10.1.0.0/24'].source).toBe('remote')
    expect(reloaded.config.scanRangeSources['10.5.4.0/23'].source).toBe('self')
    expect(reloaded.config.scanRangeSources['10.5.4.0/23'].localOnly).toBe(true)
    expect(reloaded.config.shareScanRanges).toBe(false)
  })

  it('跳过已移除、回环、链路本地和超过扫描限制的网段', () => {
    const state = makeState()
    saveAppSettings(state, { scanRanges: ['192.168.1.0/24'] })
    saveAppSettings(state, { scanRanges: [] })
    expect(addLocalScanRanges(state, { en0: [
      ipv4('192.168.1.37'), ipv4('127.0.0.1', 24, true), ipv4('169.254.1.8'), ipv4('10.0.1.7', 16),
      { ...ipv4('10.9.0.1'), cidr: null },
      { ...ipv4('10.8.0.1'), family: 'IPv6', scopeid: 0 }
    ] })).toBe(false)
    expect(state.config.scanRanges).toEqual([])
  })

  it('达到 20 段上限时保留已保存网段', () => {
    const state = makeState()
    const ranges = Array.from({ length: 19 }, (_, i) => `10.${i}.0.0/24`)
    saveAppSettings(state, { scanRanges: ranges })
    expect(addLocalScanRanges(state, { en0: [ipv4('192.168.1.8'), ipv4('192.168.2.9')] })).toBe(true)
    expect(state.config.scanRanges).toEqual([...ranges, '192.168.1.0/24'])
  })
})

describe('资料版本与持久化', () => {
  it('核验指纹和网络安全设置跨重启保留', () => {
    const state = makeState()
    saveAppSettings(state, { requireEncryption: true, requirePeerAuthentication: true, autoAddLocalScanRanges: false, shareScanRanges: true })
    saveVerifiedPeerFingerprint(state, 'peer-1', 'a'.repeat(64))
    saveVerifiedPeerFingerprint(state, 'peer-2', 'b'.repeat(64))
    saveVerifiedPeerFingerprint(state, 'peer-1', 'c'.repeat(64))
    expect(loadAppState(directories[0], '0.0.0-test').config).toMatchObject({
      requireEncryption: true, requirePeerAuthentication: true, autoAddLocalScanRanges: false, shareScanRanges: true,
      verifiedPeerFingerprints: { 'peer-1': 'c'.repeat(64), 'peer-2': 'b'.repeat(64) }
    })
  })
  it('能力变化持久化递增版本，保留向导状态，重启后继续递增', () => {
    const state = makeState()
    expect(saveProfileCaps(state, ['rv1', 'rvs1'])).toBe(true)
    expect(state.profile.profileRev).toBe(2)
    expect(state.config.setupDone).toBe(false)
    const saved = readFileSync(state.configPath, 'utf8')
    expect(JSON.parse(saved)).toMatchObject({ profileRev: 2, setupDone: false })
    expect(saveProfileCaps(state, ['rv1', 'rvs1'])).toBe(false)
    expect(readFileSync(state.configPath, 'utf8')).toBe(saved)

    saveProfile(state, { ...state.config, company: '新公司' })
    expect(state.profile).toMatchObject({ company: '新公司', profileRev: 3, caps: ['rv1', 'rvs1'] })
    const reloaded = loadAppState(directories[0], '0.0.0-test')
    expect(reloaded.profile.profileRev).toBe(3)
    expect(saveProfileCaps(reloaded, ['rv1'])).toBe(true)
    expect(reloaded.profile.profileRev).toBe(4)
    expect(JSON.parse(readFileSync(reloaded.configPath, 'utf8')).profileRev).toBe(4)
  })

  it.each<Partial<ProfilePatch>>([
    { company: '新公司' }, { dept: '新部门' }, { team: '新团队' },
    { avatar: 3 }, { avatarHash: 'a'.repeat(64) }, { nick: '新昵称' }
  ])('运行中版本领先时，独立修改 %j 仍递增并保存', (patch) => {
    const state = makeState()
    const liveProfile = state.profile
    // 复现旧版能力更新仅推进运行中版本的状态。
    state.profile.profileRev += 2
    const previousRev = state.profile.profileRev

    saveProfile(state, { ...state.config, ...patch })

    expect(state.profile).toBe(liveProfile)
    expect(state.profile).toMatchObject({ ...patch, profileRev: previousRev + 1 })
    expect(JSON.parse(readFileSync(state.configPath, 'utf8')).profileRev).toBe(previousRev + 1)
    expect(loadAppState(directories[0], '0.0.0-test').profile).toMatchObject(state.profile)
  })

  it('只改保存目录或重复保存时保留运行中版本，不回退也不额外递增', () => {
    const state = makeState()
    state.profile.profileRev += 2
    const previousRev = state.profile.profileRev
    saveProfile(state, { ...state.config, fileDir: '/tmp/profile-files' })
    saveProfile(state, { ...state.config })
    expect(state.profile.profileRev).toBe(previousRev)
    expect(state.config.profileRev).toBe(previousRev)
    expect(JSON.parse(readFileSync(state.configPath, 'utf8')).profileRev).toBe(previousRev)
  })
})
