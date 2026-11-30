import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { parseUpdatePublicKey } from '../util/update-public-key'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { afterEach, describe, it, expect } from 'vitest'
import {
  findLocalUpdatePackages,
  updateManifestBytes,
  updatePackageName,
  updatePackageHashMatches,
  pickUpdateSource,
  shouldServeUpdateRequest,
  UpdateRequestGate
} from './updater'
import type { SourceCandidate } from './updater'
import type { Profile, UpdateManifest } from '../../shared/protocol'

const tmpDirs: string[] = []
const publisher = generateKeyPairSync('ed25519')
const otherPublisher = generateKeyPairSync('ed25519')
const signScript = fileURLToPath(new URL('../../../scripts/sign-lan-update.mjs', import.meta.url))
const { version: packageVersion }: { version: string } = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8'))
const linuxRelease = { version: '0.28.0', platform: 'linux', arch: 'x64' } as const
const linuxName = 'Teahouse-0.28.0-linux-amd64.deb'

function signed(overrides: Partial<Omit<UpdateManifest, 'signature'>> = {}, privateKey = publisher.privateKey): UpdateManifest {
  const manifest = {
    ...linuxRelease, fileName: linuxName, size: 3, sha256: createHash('sha256').update('deb').digest('hex'),
    ...overrides
  }
  return {
    ...manifest,
    signature: sign(null, Buffer.from(updateManifestBytes(manifest)), privateKey).toString('base64')
  }
}

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'pantry-update-pkg-'))
  tmpDirs.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of tmpDirs.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function prof(over: Partial<Profile>): Profile {
  return {
    nodeId: 'n',
    nick: '某人',
    company: '',
    dept: '',
    team: '',
    avatar: -1,
    profileRev: 1,
    host: 'h',
    platform: 'win',
    tcpPort: 17879,
    ver: '0.26.5',
    caps: [],
    ...over
  }
}

function cand(over: Partial<Profile>, online = true, displayName = ''): SourceCandidate {
  return { profile: prof(over), online, displayName }
}

describe('pickUpdateSource', () => {
  const self = { version: '0.26.5', platform: 'win' as const }

  it('挑同平台 + 更高版本 + upd2 + 在线', () => {
    const src = pickUpdateSource(self, [cand({ nodeId: 'a', ver: '0.27.0', caps: ['upd2'] })])
    expect(src?.nodeId).toBe('a')
    expect(src?.version).toBe('0.27.0')
  })

  it('跳过同/低版本、不支持签名、离线或异平台的节点', () => {
    expect(pickUpdateSource(self, [cand({ ver: '0.26.5', caps: ['upd2'] })])).toBeNull() // 同版本
    expect(pickUpdateSource(self, [cand({ ver: '0.26.4', caps: ['upd2'] })])).toBeNull() // 更低
    expect(pickUpdateSource(self, [cand({ ver: '0.27.0', caps: ['upd1'] })])).toBeNull() // 旧端无签名
    expect(pickUpdateSource(self, [cand({ ver: '0.27.0', caps: ['upd2'] }, false)])).toBeNull() // 离线
    expect(pickUpdateSource(self, [cand({ ver: '0.27.0', caps: ['upd2'], platform: 'linux' })])).toBeNull() // 异平台
  })

  it('从预发布版升级时优先选择同补丁号正式版', () => {
    const self = { version: '0.65.1-rc.2', platform: 'win' as const }
    const candidates = ['0.65.0-encryption', '0.65.1-rc.10', '0.65.1']
      .map((ver) => cand({ ver, caps: ['upd2'] }))
    expect(pickUpdateSource(self, candidates)?.version).toBe('0.65.1')
    expect(pickUpdateSource({ ...self, version: '0.65.1' }, candidates)).toBeNull()
  })

  it('使用发现报文中的完整版本择源，保留预发布版本顺序', () => {
    const source = cand({ ver: '0.65.1', releaseVer: '0.65.1-encryption', caps: ['upd2'] })
    expect(pickUpdateSource({ version: '0.65.1', platform: 'win' }, [source])).toBeNull()
    expect(pickUpdateSource({ version: '0.65.0', platform: 'win' }, [source])?.version).toBe('0.65.1-encryption')
  })

  it('多候选取最高版本', () => {
    const src = pickUpdateSource(self, [
      cand({ nodeId: 'a', ver: '0.27.0', caps: ['upd2'] }),
      cand({ nodeId: 'b', ver: '0.28.1', caps: ['upd2'] }),
      cand({ nodeId: 'c', ver: '0.27.5', caps: ['upd2'] })
    ])
    expect(src?.nodeId).toBe('b')
    expect(src?.version).toBe('0.28.1')
  })

  it('显示名优先 displayName、回退 nick', () => {
    expect(
      pickUpdateSource(self, [cand({ nodeId: 'a', ver: '0.27.0', caps: ['upd2'], nick: '张三' }, true, '备注名')])
        ?.fromName
    ).toBe('备注名')
    expect(
      pickUpdateSource(self, [cand({ nodeId: 'a', ver: '0.27.0', caps: ['upd2'], nick: '张三' }, true, '')])?.fromName
    ).toBe('张三')
  })
})

describe('自更新请求复核与本地包查找', () => {
  it('只响应同平台、在线、且本机版本更高的请求方', () => {
    const self = { version: '0.28.0', platform: 'linux' as const }
    const requester = { profile: prof({ platform: 'linux', ver: '0.27.5' }), online: true }
    expect(shouldServeUpdateRequest(self, requester, 'linux')).toBe(true)
    expect(shouldServeUpdateRequest(self, { ...requester, online: false }, 'linux')).toBe(false)
    expect(shouldServeUpdateRequest(self, requester, 'win')).toBe(false)
    expect(
      shouldServeUpdateRequest(self, { profile: prof({ platform: 'win', ver: '0.27.5' }), online: true }, 'linux')
    ).toBe(false)
    expect(
      shouldServeUpdateRequest(self, { profile: prof({ platform: 'linux', ver: '0.28.0' }), online: true }, 'linux')
    ).toBe(false)
  })

  it('仅查找带有可信发布者签名且与版本、平台、架构和大小匹配的本地包', () => {
    const dir = makeDir()
    const path = join(dir, linuxName)
    writeFileSync(path, 'deb')
    const search = { dirs: [dir], publicKey: publisher.publicKey, ...linuxRelease }
    expect([...findLocalUpdatePackages(search)]).toEqual([])

    const manifest = signed()
    writeFileSync(`${path}.manifest.json`, JSON.stringify(signed({}, otherPublisher.privateKey)))
    expect([...findLocalUpdatePackages(search)]).toEqual([])
    writeFileSync(`${path}.manifest.json`, JSON.stringify(manifest))
    expect([...findLocalUpdatePackages(search)]).toEqual([{ path, manifest }])
    expect([...findLocalUpdatePackages({ ...search, publicKey: null })]).toEqual([])
    expect([...findLocalUpdatePackages({ ...search, arch: 'arm64' })]).toEqual([])
    expect([...findLocalUpdatePackages({ ...search, version: '0.29.0' })]).toEqual([])
    expect([...findLocalUpdatePackages({ ...search, platform: 'win' })]).toEqual([])
    writeFileSync(path, 'invalid size')
    expect([...findLocalUpdatePackages(search)]).toEqual([])
  })

  it('安装包名精确匹配当前 Windows 和 Linux 构建产物及目标架构', () => {
    expect(updatePackageName('0.28.0', 'win', 'x64')).toBe('Teahouse-0.28.0-win-x64-setup.exe')
    expect(updatePackageName('0.28.0', 'win', 'ia32')).toBe('Teahouse-0.28.0-win-ia32-setup.exe')
    expect(updatePackageName('0.28.0', 'linux', 'x64')).toBe(linuxName)
    expect(updatePackageName('0.28.0', 'linux', 'arm64')).toBe('Teahouse-0.28.0-linux-arm64.deb')
    expect(updatePackageName('0.28.0', 'linux', 'ia32')).toBeNull()
    expect(updatePackageName('0.28.0', 'mac', 'arm64')).toBeNull()
    expect(updatePackageName('0../a', 'win', 'x64')).toBeNull()
    expect(updatePackageName('0.65.1-rc.2', 'win', 'x64')).toBe('Teahouse-0.65.1-rc.2-win-x64-setup.exe')
    expect(updatePackageName('0.65.1-encryption', 'linux', 'arm64')).toBe('Teahouse-0.65.1-encryption-linux-arm64.deb')
  })

  it.each([packageVersion, '0.65.1-encryption', '0.65.1-rc.2'])('版本 %s 的 Windows 与 Linux 安装包可签名并由应用验签', async (version) => {
    const dir = makeDir()
    const keyPath = join(dir, 'signer.pem')
    const script = join(dir, 'scripts', 'sign-lan-update.mjs')
    mkdirSync(dirname(script))
    copyFileSync(signScript, script)
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ version }))
    writeFileSync(keyPath, publisher.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
    const pin = publisher.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
    const publicKey = parseUpdatePublicKey(pin)
    expect(publicKey).not.toBeNull()
    const expected = [
      { version, platform: 'win', arch: 'ia32' },
      { version, platform: 'linux', arch: 'arm64' }
    ] as const
    const packages = expected.map(({ version, platform, arch }) => join(dir, updatePackageName(version, platform, arch)!))
    for (const path of packages) writeFileSync(path, 'test package')
    execFileSync(process.execPath, [script, keyPath, ...packages])

    for (const [index, target] of expected.entries()) {
      const [pkg] = [...findLocalUpdatePackages({ ...target, dirs: [dir], publicKey })]
      expect(pkg?.path).toBe(packages[index])
      expect(await updatePackageHashMatches(pkg.path, pkg.manifest)).toBe(true)
    }
  })
})

describe('GitHub Release 自动签名', () => {
  function artifacts() {
    const root = makeDir()
    const targets = [
      { folder: 'pantry-win7-x64', platform: 'win', arch: 'x64' },
      { folder: 'pantry-win7-ia32', platform: 'win', arch: 'ia32' },
      { folder: 'pantry-debian10-uos20-x64', platform: 'linux', arch: 'x64' },
      { folder: 'pantry-debian10-uos20-arm64', platform: 'linux', arch: 'arm64' }
    ] as const
    const packages = targets.map((target) => {
      const fileName = updatePackageName(packageVersion, target.platform, target.arch)!
      const path = join(root, target.folder, fileName)
      mkdirSync(dirname(path))
      writeFileSync(path, fileName)
      return { ...target, path, manifestPath: `${path}.manifest.json` }
    })
    return { root, packages }
  }

  const pin = publisher.publicKey.export({ type: 'spki', format: 'der' }).toString('base64')
  const testPem = publisher.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  function run(root: string, overrides: NodeJS.ProcessEnv = {}) {
    return spawnSync(process.execPath, [signScript, '--release-artifacts', root], {
      encoding: 'utf8',
      env: { ...process.env, PANTRY_UPDATE_PUBLIC_KEY: pin, PANTRY_UPDATE_SIGNING_KEY: testPem, ...overrides }
    })
  }

  it('仅为四个受支持的安装包生成清单，全部可由客户端验签', async () => {
    const { root, packages } = artifacts()
    const portable = packages[0].path.replace('-setup.exe', '-portable.exe')
    const appImage = join(dirname(packages[2].path), 'Teahouse-linux-x86_64.AppImage')
    const dmg = join(root, 'Teahouse-mac-arm64.dmg')
    for (const path of [portable, appImage, dmg]) writeFileSync(path, 'fixture')
    const result = run(root)
    expect(result.stderr).toBe('')
    expect(result.status).toBe(0)
    expect(result.stdout.trim().split('\n')).toEqual(packages.map(({ manifestPath }) => manifestPath))
    for (const path of [portable, appImage, dmg]) expect(existsSync(`${path}.manifest.json`)).toBe(false)

    for (const { path, platform, arch } of packages) {
      const [pkg] = [...findLocalUpdatePackages({ dirs: [dirname(path)], version: packageVersion,
        platform, arch, publicKey: parseUpdatePublicKey(pin) })]
      expect(pkg?.path).toBe(path)
      expect(await updatePackageHashMatches(pkg.path, pkg.manifest)).toBe(true)
    }
  })

  it.each([
    ['缺少公钥', { PANTRY_UPDATE_PUBLIC_KEY: '' }, 'PANTRY_UPDATE_PUBLIC_KEY is required'],
    ['缺少私钥', { PANTRY_UPDATE_SIGNING_KEY: '' }, 'PANTRY_UPDATE_SIGNING_KEY is required'],
    ['私钥格式无效', { PANTRY_UPDATE_SIGNING_KEY: 'invalid-secret-fixture' }, 'must contain an Ed25519 private key'],
    ['公私钥不匹配', { PANTRY_UPDATE_SIGNING_KEY: otherPublisher.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }, 'does not match']
  ] as const)('%s 时拒绝签名且不会输出私钥', (_label, overrides, expectedError) => {
    const { root, packages } = artifacts()
    const result = run(root, overrides)
    expect(result.status).toBe(1)
    expect(result.stdout).toBe('')
    expect(result.stderr).toContain(expectedError)
    expect(result.stderr).not.toMatch(/PRIVATE KEY|invalid-secret-fixture/)
    expect(packages.some(({ manifestPath }) => existsSync(manifestPath))).toBe(false)
  })

  it('缺少任一个发布安装包时拒绝整批签名', () => {
    const { root, packages } = artifacts()
    rmSync(packages[3].path)
    expect(run(root).status).toBe(1)
    expect(packages.some(({ manifestPath }) => existsSync(manifestPath))).toBe(false)
  })

  it('遇到已有清单时回滚本批新文件并保留原文件', () => {
    const { root, packages } = artifacts()
    const { manifestPath } = packages[3]
    writeFileSync(manifestPath, 'existing')
    expect(run(root).status).toBe(1)
    expect(readFileSync(manifestPath, 'utf8')).toBe('existing')
    expect(packages.slice(0, 3).some((pkg) => existsSync(pkg.manifestPath))).toBe(false)
  })
})

describe('UpdateRequestGate', () => {
  it('只消费有效期内来源、清单签名、版本、平台、架构、文件名和大小均匹配的一次 offer', () => {
    const gate = new UpdateRequestGate(publisher.publicKey)
    const request = { nodeId: 'node-a', ...linuxRelease }
    const manifest = signed()
    gate.begin(request, 1_000)

    expect(gate.consume('node-b', linuxName, 3, manifest, 1_100)).toBe(false)
    expect(gate.consume('node-a', 'renamed.deb', 3, manifest, 1_100)).toBe(false)
    expect(gate.consume('node-a', linuxName, 4, manifest, 1_100)).toBe(false)
    expect(gate.consume('node-a', linuxName, 3, undefined, 1_100)).toBe(false)
    expect(gate.consume('node-a', linuxName, 3, signed({}, otherPublisher.privateKey), 1_100)).toBe(false)
    for (const field of [
      { version: '0.28.1' }, { platform: 'win' }, { arch: 'arm64' },
      { fileName: 'renamed.deb' }, { size: 4 }, { sha256: 'f'.repeat(64) }
    ] as const) {
      expect(gate.consume('node-a', linuxName, 3, { ...manifest, ...field }, 1_100)).toBe(false)
    }
    for (const release of [
      { ...linuxRelease, version: '0.29.0' },
      { ...linuxRelease, platform: 'win' },
      { ...linuxRelease, arch: 'arm64' }
    ] as const) {
      const fileName = updatePackageName(release.version, release.platform, release.arch)!
      expect(gate.consume('node-a', fileName, 3, signed({ ...release, fileName }), 1_100)).toBe(false)
    }
    expect(gate.consume('node-a', linuxName, 3, manifest, 1_100)).toBe(true)
    expect(gate.consume('node-a', linuxName, 3, manifest, 1_100)).toBe(false)
  })

  it('未预置公钥时拒绝更新', () => {
    const gate = new UpdateRequestGate(null)
    gate.begin({ ...linuxRelease, nodeId: 'node-a' }, 1_000)
    expect(gate.consume('node-a', linuxName, 3, signed(), 1_100)).toBe(false)
    expect(parseUpdatePublicKey('invalid key')).toBeNull()
    expect(parseUpdatePublicKey(publisher.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'))).toBeNull()
  })

  it('授权过期，且旧请求取消不会清掉新请求', () => {
    const gate = new UpdateRequestGate(publisher.publicKey)
    const request = { nodeId: 'node-b', ...linuxRelease }
    const oldToken = gate.begin({ ...request, nodeId: 'node-a' }, 1_000)
    gate.begin(request, 2_000)
    gate.cancel(oldToken)
    expect(gate.consume('node-b', linuxName, 3, signed(), 2_100)).toBe(true)

    gate.begin(request, 3_000)
    expect(gate.consume('node-b', linuxName, 3, signed(), 123_000)).toBe(false)

    const canceled = gate.begin(request, 4_000)
    gate.cancel(canceled)
    expect(gate.consume('node-b', linuxName, 3, signed(), 4_100)).toBe(false)
  })
})
