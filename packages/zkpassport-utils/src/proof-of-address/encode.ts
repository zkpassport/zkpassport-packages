import { type AddressEvidence, type CanonicalAddress } from "./types"
import {
  CANONICAL_ADDRESS_VERSION,
  MAX_CANONICAL_ADDRESS_BYTES,
  canonicalAddressBytes,
} from "./layout"

/** Encode a document's address in canonical form. Throws if no text is left or it overflows the circuit's buffer */
export function encodeAddress(evidence: AddressEvidence): CanonicalAddress {
  const lines = addressLines(evidence)
    .map(normalizeLine)
    .filter((line) => line !== "")
  if (lines.length === 0) {
    throw new Error("Address has no text")
  }

  const address: CanonicalAddress = { version: CANONICAL_ADDRESS_VERSION, text: lines.join("\n") }
  const size = canonicalAddressBytes(address).length
  if (size > MAX_CANONICAL_ADDRESS_BYTES) {
    throw new Error(`Address is ${size} bytes, over the ${MAX_CANONICAL_ADDRESS_BYTES}-byte limit`)
  }
  return address
}

/** Decode a canonical address from its bytes, which may be zero-padded */
export function decodeCanonicalAddress(bytes: Uint8Array): CanonicalAddress {
  if (bytes[0] !== CANONICAL_ADDRESS_VERSION) {
    throw new Error(`Unknown canonical address version: ${bytes[0]}`)
  }

  let end = bytes.length
  while (end > 1 && bytes[end - 1] === 0) {
    end--
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(1, end))
  return { version: CANONICAL_ADDRESS_VERSION, text }
}

// The lines as the document prints them or the user typed them. A licence prints city, state and
// postal code on one line.
function addressLines(evidence: AddressEvidence): string[] {
  switch (evidence.source) {
    case "printed":
      return evidence.address.split(/\r\n|\r|\n/)
    case "aamva":
      return [
        evidence.dag,
        evidence.dah ?? "",
        `${evidence.dai} ${evidence.daj} ${printedPostalCode(evidence.dak)}`,
      ]
    case "typed":
      return evidence.lines.flatMap((line) => line.split(/\r\n|\r|\n/))
    default:
      throw new Error(`Unknown address source: ${(evidence as { source: unknown }).source}`)
  }
}

function normalizeLine(line: string): string {
  const normalized = line.normalize("NFC").replace(/\s+/gu, " ").trim()
  if (/\p{Cc}/u.test(normalized)) {
    throw new Error("Address has a control character")
  }
  // Zero-width joiners shape some scripts; other format characters are invisible or reorder text
  if (/\p{Cf}/u.test(normalized.replace(/[\u200c\u200d]/g, ""))) {
    throw new Error("Address has an invisible formatting character")
  }
  // A lone surrogate would encode as U+FFFD, so the bytes would not spell the text
  if (new TextDecoder().decode(new TextEncoder().encode(normalized)) !== normalized) {
    throw new Error("Address isn't well-formed Unicode")
  }
  return /^[\u200c\u200d]*$/.test(normalized) ? "" : normalized
}

// A barcode writes a US ZIP as 9 digits, zero-filled without a ZIP+4, and a Canadian code without its space
function printedPostalCode(dak: string): string {
  const code = dak.trim()
  const zip = /^(\d{5})(\d{4})$/.exec(code)
  if (zip) {
    return zip[2] === "0000" ? zip[1] : `${zip[1]}-${zip[2]}`
  }
  return code.replace(/^([A-Z]\d[A-Z])(\d[A-Z]\d)$/, "$1 $2")
}
