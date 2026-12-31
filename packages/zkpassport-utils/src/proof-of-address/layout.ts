// Byte layouts an address proof commits to. No index re-exports this file.

import { DG1_INPUT_LENGTH, padDg1 } from "../circuits/dg1"
import { VerificationTier } from "../types/verification-method"
import { type AddressStatement, getAddressLocationBytes } from "./attestation"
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

// A location reading's fields, in order: whether one was taken, latitude and longitude (signed,
// 1e-5 degrees), accuracy in metres and unix time in seconds
export const PRESENT_BYTES = 1
export const COORDINATE_BYTES = 4
export const ACCURACY_BYTES = 4
export const TIMESTAMP_BYTES = 8

export const LATITUDE_OFFSET = PRESENT_BYTES
export const LONGITUDE_OFFSET = LATITUDE_OFFSET + COORDINATE_BYTES
export const ACCURACY_OFFSET = LONGITUDE_OFFSET + COORDINATE_BYTES
export const TIMESTAMP_OFFSET = ACCURACY_OFFSET + ACCURACY_BYTES

/** The size of an encoded location reading */
export const ADDRESS_LOCATION_LENGTH = TIMESTAMP_OFFSET + TIMESTAMP_BYTES

/** The fixed size of an address proof's committed inputs */
export const ADDRESS_COMMITTED_INPUTS_LENGTH = 509

/** The statement opens with the address length, 2 bytes */
const ADDRESS_LENGTH_BYTES = 2

/** The size of an encoded address statement */
const ADDRESS_STATEMENT_LENGTH =
  ADDRESS_LENGTH_BYTES + MAX_CANONICAL_ADDRESS_BYTES + DG1_INPUT_LENGTH + ADDRESS_LOCATION_LENGTH

/** Encode an address statement */
export function getAddressStatementBytes(statement: AddressStatement): Uint8Array {
  const address = canonicalAddressBytes(statement.address)
  const bytes = new Uint8Array(ADDRESS_STATEMENT_LENGTH)
  const view = new DataView(bytes.buffer)

  view.setUint16(0, address.length)
  bytes.set(address, ADDRESS_LENGTH_BYTES)
  let offset = ADDRESS_LENGTH_BYTES + MAX_CANONICAL_ADDRESS_BYTES

  bytes.set(padDg1(statement.identityDg1), offset)
  offset += DG1_INPUT_LENGTH

  if (statement.tier === VerificationTier.SELF_DECLARED) {
    bytes.set(getAddressLocationBytes(statement.location), offset)
  }
  return bytes
}
