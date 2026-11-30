import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { open, readFile, rm } from 'node:fs/promises'
import { basename, join } from 'node:path'

function releasePackages(artifactsDir, packageVersion) {
  return [
    join(artifactsDir, 'pantry-win7-x64', `Teahouse-${packageVersion}-win-x64-setup.exe`),
    join(artifactsDir, 'pantry-win7-ia32', `Teahouse-${packageVersion}-win-ia32-setup.exe`),
    join(artifactsDir, 'pantry-debian10-uos20-x64', `Teahouse-${packageVersion}-linux-amd64.deb`),
    join(artifactsDir, 'pantry-debian10-uos20-arm64', `Teahouse-${packageVersion}-linux-arm64.deb`)
  ]
}

function releaseSigningKey() {
  const configuredPublicKey = process.env.PANTRY_UPDATE_PUBLIC_KEY?.trim()
  if (!configuredPublicKey) throw new Error('PANTRY_UPDATE_PUBLIC_KEY is required to publish LAN updates')
  const pem = process.env.PANTRY_UPDATE_SIGNING_KEY
  if (!pem) throw new Error('PANTRY_UPDATE_SIGNING_KEY is required to publish LAN updates')
  let key
  try { key = createPrivateKey(pem) } catch {
    throw new Error('PANTRY_UPDATE_SIGNING_KEY must contain an Ed25519 private key in PEM format')
  }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('An Ed25519 private key is required')
  const derivedPublicKey = createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64')
  if (derivedPublicKey !== configuredPublicKey) {
    throw new Error('PANTRY_UPDATE_SIGNING_KEY does not match PANTRY_UPDATE_PUBLIC_KEY')
  }
  return key
}

async function createManifest(path, key, version) {
  const fileName = basename(path)
  const win = /^Teahouse-(.+)-win-(x64|ia32|arm64)-setup\.exe$/.exec(fileName)
  const linux = /^Teahouse-(.+)-linux-(amd64|arm64)\.deb$/.exec(fileName)
  const platform = win?.[1] === version ? 'win' : linux?.[1] === version ? 'linux' : null
  if (!platform) throw new Error(`Installer filename does not match this release: ${fileName}`)
  const arch = platform === 'win' ? win[2] : linux[2] === 'amd64' ? 'x64' : 'arm64'

  const hash = createHash('sha256')
  let size = 0
  for await (const chunk of createReadStream(path)) {
    size += chunk.length
    if (size > 512 * 1024 * 1024) throw new Error(`Installer exceeds 512 MiB: ${fileName}`)
    hash.update(chunk)
  }
  if (size === 0) throw new Error(`Installer is empty: ${fileName}`)
  const sha256 = hash.digest('hex')
  const signed = JSON.stringify(['teahouse-lan-update-v1', version, platform, arch, fileName, size, sha256])
  const signature = sign(null, Buffer.from(signed), key).toString('base64')
  return { version, platform, arch, fileName, size, sha256, signature }
}

async function main() {
  const [keyPath, ...packages] = process.argv.slice(2)
  const release = keyPath === '--release-artifacts'
  if (!keyPath || !packages.length || (release && packages.length !== 1)) {
    throw new Error('Usage: node scripts/sign-lan-update.mjs <private key PEM> <installer> [...] or --release-artifacts <dir>')
  }
  const key = release ? releaseSigningKey() : createPrivateKey(await readFile(keyPath))
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('An Ed25519 private key is required')

  const { version } = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'))
  if (version.length > 64 || !/^[0-9][0-9A-Za-z.+-]*$/.test(version)) throw new Error('Invalid protocol version')
  const inputs = release ? releasePackages(packages[0], version) : packages
  const manifests = []
  for (const path of inputs) {
    const manifest = await createManifest(path, key, version)
    manifests.push({ path: `${path}.manifest.json`, manifest })
  }

  const written = []
  try {
    for (const { path, manifest } of manifests) {
      const file = await open(path, 'wx')
      written.push(path)
      try { await file.writeFile(`${JSON.stringify(manifest)}\n`) } finally { await file.close() }
    }
  } catch (err) {
    await Promise.allSettled(written.map((path) => rm(path, { force: true })))
    throw err
  }
  for (const path of written) console.log(path)
}

main().catch((err) => {
  console.error(err.message)
  process.exitCode = 1
})
