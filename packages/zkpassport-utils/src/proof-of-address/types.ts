import type { VerificationMethod } from "../types/verification-method"

/** An address before encoding: read by camera or barcode, typed by the user, or a chip's DG11 or Aadhaar QR as signed */
export type AddressEvidence =
  | { source: "printed"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }
  | { source: "typed"; lines: string[] }
  | { source: "dg11"; dg11: Uint8Array }
  | { source: "aadhaar"; signedData: Uint8Array }

/**
 * An address in the one form a proof commits to: its lines joined by "\n", each
 * Unicode-normalized (NFC) unless a signature covers it
 */
export interface CanonicalAddress {
  version: 1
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
