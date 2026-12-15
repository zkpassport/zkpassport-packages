/** A document's address as read: its printed text or a licence barcode's address elements */
export type AddressEvidence =
  | { source: "printed"; address: string }
  | { source: "aamva"; dag: string; dah?: string; dai: string; daj: string; dak: string }

/** An address in the one form a proof commits to: NFC lines joined by "\n" */
export interface CanonicalAddress {
  version: 1
  text: string
}
