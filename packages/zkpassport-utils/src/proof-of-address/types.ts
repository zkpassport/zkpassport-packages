import type { VerificationMethod } from "../types/verification-method"

/** A document's address as read: Regula's `Address` field or a licence barcode's address elements */
export type AddressEvidence =
  | { source: "regula"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }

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

/** The canonical address format's version, the first byte a proof commits to */
export const CANONICAL_ADDRESS_VERSION = 1

/** The circuit's address buffer: the version byte and the UTF-8 text */
export const MAX_CANONICAL_ADDRESS_BYTES = 256
