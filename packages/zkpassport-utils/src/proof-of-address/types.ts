import type { VerificationMethod } from "../types/verification-method"

/**
 * The address fields, before encoding. `regula` is the `Address` field of a Regula document read;
 * `aamva` is the address elements of a US or Canadian licence barcode; `typed` is the lines the
 * user entered for a self-declared address. The signed sources are the bytes a circuit reads: `dg11`
 * is a chip's DG11 as read, `aadhaar` the signed data of an Aadhaar Secure QR.
 */
export type AddressEvidence =
  | { source: "regula"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }
  | { source: "typed"; lines: string[] }
  | { source: "dg11"; dg11: Uint8Array }
  | { source: "aadhaar"; signedData: Uint8Array }

/** An address in the one form a proof commits to: NFC lines joined by "\n" */
export interface CanonicalAddress {
  version: typeof CANONICAL_ADDRESS_VERSION
  text: string
}

/** The address a document carries, as the user confirmed it when the document was scanned */
export type DocumentAddress = {
  address: CanonicalAddress
  /** How the address was read: the verification method of the document it came from */
  verificationMethod: VerificationMethod
  /** Unix time in seconds */
  capturedAt: number
}

export const CANONICAL_ADDRESS_VERSION = 1

/** The circuit's address buffer: the version byte and the UTF-8 text */
export const MAX_CANONICAL_ADDRESS_BYTES = 256
