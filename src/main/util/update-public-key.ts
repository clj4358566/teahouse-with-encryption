import { createPublicKey, type KeyObject } from 'node:crypto'

declare const __PANTRY_UPDATE_PUBLIC_KEY__: string

export function parseUpdatePublicKey(encoded: string): KeyObject | null {
  try {
    const key = Buffer.from(encoded, 'base64')
    if (key.toString('base64') !== encoded) return null
    const publicKey = createPublicKey({ key, format: 'der', type: 'spki' })
    return publicKey.asymmetricKeyType === 'ed25519' ? publicKey : null
  } catch {
    return null
  }
}

export function pinnedUpdatePublicKey(): KeyObject | null {
  return typeof __PANTRY_UPDATE_PUBLIC_KEY__ === 'string'
    ? parseUpdatePublicKey(__PANTRY_UPDATE_PUBLIC_KEY__)
    : null
}
