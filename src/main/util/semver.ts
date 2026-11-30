// 缺省的补丁位按 0 处理，以兼容仍在通告短版本的旧客户端。
function parseVersion(value: string): { core: string[]; prerelease: string[] } {
  const match = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(value.trim())
  return {
    core: [match?.[1] ?? '0', match?.[2] ?? '0', match?.[3] ?? '0'],
    prerelease: match?.[4]?.split('.') ?? []
  }
}

function compareNumeric(a: string, b: string): number {
  const left = a.replace(/^0+(?=\d)/, '')
  const right = b.replace(/^0+(?=\d)/, '')
  if (left.length !== right.length) return left.length > right.length ? 1 : -1
  return left === right ? 0 : left > right ? 1 : -1
}

export function compareSemver(a: string, b: string): number {
  const left = parseVersion(a)
  const right = parseVersion(b)
  for (let i = 0; i < left.core.length; i++) {
    const order = compareNumeric(left.core[i], right.core[i])
    if (order) return order
  }

  if (!left.prerelease.length || !right.prerelease.length) {
    return Number(!left.prerelease.length) - Number(!right.prerelease.length)
  }
  for (let i = 0; i < Math.min(left.prerelease.length, right.prerelease.length); i++) {
    const x = left.prerelease[i]
    const y = right.prerelease[i]
    if (x === y) continue
    const xNumeric = /^\d+$/.test(x)
    const yNumeric = /^\d+$/.test(y)
    if (xNumeric !== yNumeric) return xNumeric ? -1 : 1
    const order = xNumeric ? compareNumeric(x, y) : x > y ? 1 : -1
    if (order) return order
  }
  return Math.sign(left.prerelease.length - right.prerelease.length)
}
