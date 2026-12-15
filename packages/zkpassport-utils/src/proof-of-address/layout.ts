// Byte layouts that more than one utils module needs. No index re-exports this file.

import type { CanonicalAddress } from "./types"

/** The canonical address format's version, the first byte a proof commits to */
export const CANONICAL_ADDRESS_VERSION = 1

/** The circuit's address buffer: the version byte and the UTF-8 text */
export const MAX_CANONICAL_ADDRESS_BYTES = 256

/** Encode a canonical address as the bytes a proof commits to: the version byte, then the UTF-8 text */
export function canonicalAddressBytes(address: CanonicalAddress): Uint8Array {
  const text = new TextEncoder().encode(address.text)
  const bytes = new Uint8Array(1 + text.length)
  bytes[0] = address.version
  bytes.set(text, 1)
  return bytes
}
