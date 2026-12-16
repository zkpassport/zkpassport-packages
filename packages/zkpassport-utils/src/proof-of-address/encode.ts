import { type AddressEvidence, type CanonicalAddress } from "./types"
import {
  CANONICAL_ADDRESS_VERSION,
  MAX_CANONICAL_ADDRESS_BYTES,
  canonicalAddressBytes,
} from "./layout"

/** Encode an address in canonical form, signed lines as signed. Throws if no text is left or it overflows the buffer */
export function encodeAddress(evidence: AddressEvidence): CanonicalAddress {
  const lines = (
    isSigned(evidence) ? signedLines(evidence) : addressLines(evidence).map(normalizeLine)
  ).filter((line) => line !== "")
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
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    bytes.subarray(1, end),
  )
  return { version: CANONICAL_ADDRESS_VERSION, text }
}

type SignedEvidence = Extract<AddressEvidence, { source: "dg11" | "aadhaar" }>

const DG11_TAG = 0x6b
const DG11_ADDRESS_TAG = 0x5f42
const DG11_LINE_SEPARATOR = 0x3c // "<"
const AADHAAR_DELIMITER = 255
// Care of, district, landmark, house, location, PIN code, post office, state, street,
// sub-district and VTC, after the version, indicator, reference ID, name, date of birth and gender
const AADHAAR_FIRST_ADDRESS_FIELD = 5
const AADHAAR_ADDRESS_FIELD_COUNT = 11

function isSigned(evidence: AddressEvidence): evidence is SignedEvidence {
  return evidence.source === "dg11" || evidence.source === "aadhaar"
}

// The lines as the document prints them or the user typed them. A licence prints city, state and
// postal code on one line.
function addressLines(evidence: Exclude<AddressEvidence, SignedEvidence>): string[] {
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

function signedLines(evidence: SignedEvidence): string[] {
  const fields =
    evidence.source === "dg11"
      ? splitBytes(dg11Address(evidence.dg11), DG11_LINE_SEPARATOR)
      : aadhaarAddressFields(evidence.signedData)
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
  return fields.map((field) => decoder.decode(field))
}

// The value of DG11's address element (tag 5F42), found by walking the DG11 template's TLVs
function dg11Address(dg11: Uint8Array): Uint8Array {
  const template = readTlv(dg11, 0)
  if (template.tag !== DG11_TAG) {
    throw new Error("Not a DG11")
  }

  let offset = template.valueStart
  while (offset < template.valueEnd) {
    const element = readTlv(dg11, offset)
    if (element.tag === DG11_ADDRESS_TAG) {
      // The circuit turns the element into the address in place, so it caps the element itself
      if (element.valueEnd - element.valueStart >= MAX_CANONICAL_ADDRESS_BYTES) {
        throw new Error("DG11 address is too long")
      }
      return dg11.subarray(element.valueStart, element.valueEnd)
    }
    offset = element.valueEnd
  }
  throw new Error("DG11 has no address")
}

// One BER-TLV: a one- or two-byte tag and a short or long length
function readTlv(bytes: Uint8Array, offset: number) {
  let position = offset
  let tag = bytes[position++]
  if ((tag & 0x1f) === 0x1f) {
    tag = (tag << 8) | bytes[position++]
  }

  let length = bytes[position++]
  if (length & 0x80) {
    const lengthBytes = length & 0x7f
    length = 0
    for (let i = 0; i < lengthBytes; i++) {
      length = (length << 8) | bytes[position++]
    }
  }
  if (position + length > bytes.length) {
    throw new Error("DG11 is truncated")
  }
  return { tag, valueStart: position, valueEnd: position + length }
}

// The 11 address fields of the Secure QR's signed data, in the QR's order. Version 2 starts with
// "V2" and has one more field before them than version 1.
function aadhaarAddressFields(signedData: Uint8Array): Uint8Array[] {
  const isVersion2 =
    signedData[0] === 0x56 && signedData[1] === 0x32 && signedData[2] === AADHAAR_DELIMITER
  const first = AADHAAR_FIRST_ADDRESS_FIELD + (isVersion2 ? 1 : 0)

  const fields: Uint8Array[] = []
  let start = 0
  for (
    let i = 0;
    i < signedData.length && fields.length < first + AADHAAR_ADDRESS_FIELD_COUNT;
    i++
  ) {
    if (signedData[i] === AADHAAR_DELIMITER) {
      fields.push(signedData.subarray(start, i))
      start = i + 1
    }
  }
  if (fields.length < first + AADHAAR_ADDRESS_FIELD_COUNT) {
    throw new Error("Aadhaar QR data is too short for an address")
  }
  return fields.slice(first)
}

function splitBytes(bytes: Uint8Array, separator: number): Uint8Array[] {
  const parts: Uint8Array[] = []
  let start = 0
  for (let i = 0; i <= bytes.length; i++) {
    if (i === bytes.length || bytes[i] === separator) {
      parts.push(bytes.subarray(start, i))
      start = i + 1
    }
  }
  return parts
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
