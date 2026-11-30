// 局域网 P2P 自更新编排（决议 #166）。
import { createHash, verify, type KeyObject } from 'node:crypto'
import { createReadStream, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import type { Platform, Profile, RuntimeArch, UpdateManifest } from '../../shared/protocol'
import { CAPS, isUpdateManifest, LIMITS, profileReleaseVersion } from '../../shared/protocol'
import { compareSemver } from '../util/semver'

export interface UpdateSource {
  nodeId: string
  /** 来源节点展示名（备注优先，其次昵称） */
  fromName: string
  /** 来源节点的应用版本 */
  version: string
  platform: Platform
}

export interface SelfRelease {
  version: string
  platform: Platform
}

/** 择源候选：节点资料 + 在线态 + 展示名（由 main 层从 PeerRegistry 投影）。 */
export interface SourceCandidate {
  profile: Profile
  online: boolean
  displayName: string
}

export interface UpdateRequester {
  profile: Profile
  online: boolean
}

export interface UpdateRequestAuthorization {
  nodeId: string
  version: string
  platform: Platform
  arch: RuntimeArch
}

interface PendingUpdateRequest extends UpdateRequestAuthorization {
  token: number
  expiresAt: number
}

const UPDATE_REQUEST_TTL_MS = 120_000
const MANIFEST_SUFFIX = '.manifest.json'
const MANIFEST_MAX_BYTES = 2048
const STAGING_PREFIX = '.incoming-'
export const STAGED_UPDATE_FILE = 'package.download'

export function updateManifestBytes(manifest: Omit<UpdateManifest, 'signature'>): string {
  const { version, platform, arch, fileName, size, sha256 } = manifest
  return JSON.stringify(['teahouse-lan-update-v1', version, platform, arch, fileName, size, sha256])
}

function verifyUpdateManifest(value: unknown, key: KeyObject | null): value is UpdateManifest {
  if (key?.asymmetricKeyType !== 'ed25519' || !isUpdateManifest(value)) return false
  const signature = Buffer.from(value.signature, 'base64')
  return signature.toString('base64') === value.signature &&
    verify(null, Buffer.from(updateManifestBytes(value)), key, signature)
}

/** 用户确认后的短期一次性授权，只允许匹配来源与安装包进入隐藏传输。 */
export class UpdateRequestGate {
  private sequence = 0
  private pending: PendingUpdateRequest | null = null

  constructor(private readonly publicKey: KeyObject | null) {}

  begin(request: UpdateRequestAuthorization, now = Date.now()): number {
    const token = ++this.sequence
    this.pending = { ...request, token, expiresAt: now + UPDATE_REQUEST_TTL_MS }
    return token
  }

  cancel(token: number): void {
    if (this.pending?.token === token) this.pending = null
  }

  consume(peerId: string, name: string, size: number, manifest: unknown, now = Date.now()): boolean {
    const pending = this.pending
    if (!pending) return false
    if (now >= pending.expiresAt) {
      this.pending = null
      return false
    }
    if (peerId !== pending.nodeId || !verifyUpdateManifest(manifest, this.publicKey)) return false
    if (!matchesRelease(manifest, pending) || manifest.fileName !== name || manifest.size !== size) return false
    this.pending = null
    return true
  }
}

/**
 * 从候选里挑「同平台、声明可作更新源、版本严格高于本机」的最高版本在线节点。
 * 具体安装包架构在 update req / 本地包匹配阶段复核，避免 Linux x64/arm64 混用。
 * 无合适来源返回 null。
 */
export function pickUpdateSource(self: SelfRelease, candidates: SourceCandidate[]): UpdateSource | null {
  let best: UpdateSource | null = null
  for (const c of candidates) {
    if (!c.online) continue
    if (c.profile.platform !== self.platform) continue
    if (!Array.isArray(c.profile.caps) || !c.profile.caps.includes(CAPS.updateSource)) continue
    const version = profileReleaseVersion(c.profile)
    if (compareSemver(version, self.version) <= 0) continue
    if (best && compareSemver(version, best.version) <= 0) continue
    best = {
      nodeId: c.profile.nodeId,
      fromName: c.displayName || c.profile.nick,
      version,
      platform: c.profile.platform
    }
  }
  return best
}

/** A 端收到 B 的 update req 后的最小安全复核：同平台、在线、本机版本更高；安装包查找再按请求架构筛选。 */
export function shouldServeUpdateRequest(
  self: SelfRelease,
  requester: UpdateRequester | null | undefined,
  requestedPlatform: Platform
): boolean {
  if (!requester?.online) return false
  if (requestedPlatform !== self.platform) return false
  if (requester.profile.platform !== self.platform) return false
  return compareSemver(self.version, profileReleaseVersion(requester.profile)) > 0
}

export interface LocalUpdatePackage {
  path: string
  manifest: UpdateManifest
}

export function* findLocalUpdatePackages(opts: {
  dirs: string[]
  version: string
  platform: Platform
  arch: RuntimeArch
  publicKey: KeyObject | null
}): Generator<LocalUpdatePackage> {
  if (!opts.publicKey) return
  const name = updatePackageName(opts.version, opts.platform, opts.arch)
  if (!name) return
  for (const dir of opts.dirs) {
    const verifiedDir = join(dir, 'verified')
    const receivedDirs = listEntries(verifiedDir)
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
      .map((entry) => join(verifiedDir, entry.name))
    for (const sourceDir of [dir, ...receivedDirs]) {
      const path = join(sourceDir, name)
      try {
        const manifestPath = `${path}${MANIFEST_SUFFIX}`
        const sidecar = statSync(manifestPath)
        if (!sidecar.isFile() || sidecar.size > MANIFEST_MAX_BYTES) continue
        const manifest: unknown = JSON.parse(readFileSync(manifestPath, 'utf8'))
        if (!verifyUpdateManifest(manifest, opts.publicKey) || !matchesRelease(manifest, opts)) continue
        const pkg = statSync(path)
        if (pkg.isFile() && pkg.size === manifest.size) yield { path, manifest }
      } catch {
        // 忽略缺少签名、损坏或扫描期间消失的文件。
      }
    }
  }
}

function listEntries(dir: string) {
  try { return readdirSync(dir, { withFileTypes: true }) } catch { return [] }
}

function matchesRelease(manifest: UpdateManifest, release: SelfRelease & { arch: RuntimeArch }): boolean {
  return manifest.version === release.version &&
    manifest.platform === release.platform && manifest.arch === release.arch &&
    manifest.fileName === updatePackageName(release.version, release.platform, release.arch)
}

export function updatePackageName(
  version: string,
  platform: Platform,
  arch: RuntimeArch
): string | null {
  // 版本来自发现报文时同样不能进入路径拼接，除非它符合安装包命名规则。
  if (version.length > LIMITS.ver || !/^[0-9][0-9A-Za-z.+-]*$/.test(version)) return null
  if (platform === 'win') {
    return `Teahouse-${version}-win-${arch}-setup.exe`
  }
  if (platform === 'linux') {
    const debArch = arch === 'x64' ? 'amd64' : arch === 'arm64' ? 'arm64' : null
    if (debArch) return `Teahouse-${version}-linux-${debArch}.deb`
  }
  return null
}

export async function updatePackageHashMatches(path: string, manifest: UpdateManifest): Promise<boolean> {
  const hash = createHash('sha256')
  let size = 0
  for await (const chunk of createReadStream(path)) {
    size += chunk.length
    if (size > manifest.size) return false
    hash.update(chunk)
  }
  return size === manifest.size && hash.digest('hex') === manifest.sha256
}

export function stageUpdatePackage(updateDir: string): string {
  const verifiedDir = join(updateDir, 'verified')
  mkdirSync(verifiedDir, { recursive: true })
  return mkdtempSync(join(verifiedDir, STAGING_PREFIX))
}

/** 仅在安装包通过哈希校验后调用。原子改名让安装包与清单同时可见。 */
export function publishUpdatePackage(stagingDir: string, manifest: UpdateManifest): string {
  const stageName = basename(stagingDir)
  writeFileSync(join(stagingDir, `${manifest.fileName}${MANIFEST_SUFFIX}`), JSON.stringify(manifest), { flag: 'wx' })
  renameSync(join(stagingDir, STAGED_UPDATE_FILE), join(stagingDir, manifest.fileName))
  const published = join(dirname(stagingDir), stageName.slice(STAGING_PREFIX.length))
  renameSync(stagingDir, published)
  return join(published, manifest.fileName)
}
