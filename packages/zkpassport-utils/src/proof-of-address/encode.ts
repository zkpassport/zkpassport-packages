import {
  type AddressEvidence,
  type CanonicalAddress,
  CANONICAL_ADDRESS_VERSION,
  MAX_CANONICAL_ADDRESS_BYTES,
} from "./types"

/**
 * The canonical form of an address: each line NFC-normalized, its whitespace runs collapsed to one
 * space and trimmed, empty lines dropped, lines joined by "\n". Throws when no line is left or the
 * encoding exceeds the circuit's buffer.
 */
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

/** The bytes a proof commits to: the version byte, then the text in UTF-8 */
export function canonicalAddressBytes(address: CanonicalAddress): Uint8Array {
  const text = new TextEncoder().encode(address.text)
  const bytes = new Uint8Array(1 + text.length)
  bytes[0] = address.version
  bytes.set(text, 1)
  return bytes
}

/** The address in {@link canonicalAddressBytes}, which may be zero-padded */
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
    case "regula":
      return evidence.address.split(/\r\n|\r|\n/)
    case "aamva":
      return [evidence.dag, evidence.dah ?? "", `${evidence.dai} ${evidence.daj} ${evidence.dak}`]
    case "typed":
      return evidence.lines.flatMap((line) => line.split(/\r\n|\r|\n/))
    default:
      throw new Error(`Unknown address source: ${(evidence as { source: unknown }).source}`)
  }
}

function normalizeLine(line: string): string {
  const normalized = line.normalize("NFC").replace(/\s+/gu, " ").trim()
  if ([...normalized].some((char) => char < " " || char === "\u007f")) {
    throw new Error("Address has a control character")
  }
  // A lone surrogate would encode as U+FFFD, so the bytes would not spell the text
  if (new TextDecoder().decode(new TextEncoder().encode(normalized)) !== normalized) {
    throw new Error("Address isn't well-formed Unicode")
  }
  return normalized
}
