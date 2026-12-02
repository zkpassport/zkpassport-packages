/**
 * The address fields read from a document, before encoding. `regula` is the `Address` field of a
 * Regula document read; `aamva` is the address elements of a US or Canadian licence barcode.
 */
export type AddressEvidence =
  | { source: "regula"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }

/** An address in the one form a proof commits to: NFC lines joined by "\n" */
export interface CanonicalAddress {
  version: typeof CANONICAL_ADDRESS_VERSION
  text: string
}

export const CANONICAL_ADDRESS_VERSION = 1

/** The circuit's address buffer: the version byte and the UTF-8 text */
export const MAX_CANONICAL_ADDRESS_BYTES = 256
