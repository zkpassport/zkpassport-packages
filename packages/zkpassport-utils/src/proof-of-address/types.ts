import type { VerificationMethod } from "../types/verification-method"

/** An address before encoding: a document's printed text, a licence barcode's elements, or lines the user typed */
export type AddressEvidence =
  | { source: "printed"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }
  | { source: "typed"; lines: string[] }

/** An address in the one form a proof commits to: NFC lines joined by "\n" */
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
