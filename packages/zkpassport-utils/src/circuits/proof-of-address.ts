import { sha256 } from "@noble/hashes/sha2.js"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { ProofType, ProofTypeLength } from "."
import {
  ADDRESS_LOCATION_LENGTH,
  type AddressLocation,
  getAddressLocationBytes,
  getAddressLocationFromBytes,
} from "../proof-of-address/attestation"
import { canonicalAddressBytes, decodeCanonicalAddress } from "../proof-of-address/encode"
import { type CanonicalAddress, MAX_CANONICAL_ADDRESS_BYTES } from "../proof-of-address/types"
import {
  getTierForVerificationMethod,
  parseVerificationMethod,
  VerificationMethod,
  VerificationTier,
} from "../types/verification-method"
import type { Query } from "../types"
import { numberToBytesBE, packBeBytesIntoField, packBeBytesIntoFields } from "../utils"

/**
 * The sub-records of an address proof's committed inputs. Each is a tag, a 2-byte length and its
 * value; all but the core are present only when the request asks for them.
 */
export enum AddressRecord {
  ADDRESS_CORE = 1,
  ADDRESS_DISCLOSE = 2,
  ADDRESS_LOCATION = 3,
}

/** How the address is tied to the ID that proves identity */
export enum AddressHolderLink {
  /** The same document supplied both */
  SAME_DOCUMENT = 1,
  /** A second document, linked by a strict face match against both portraits */
  FACE_MATCH = 2,
}

/**
 * What a verifier checks the address evidence against, by family: the device attestation's
 * anchors, as a face match commits them; the certificate registry root an Aadhaar QR's key is
 * in; nothing for a chip, whose data the identity proof already verified.
 */
export type AddressAnchors =
  | {
      kind: "attested"
      attestationRootKeyLeaf: bigint
      environment: bigint
      appIdHash: bigint
      androidPlayIntegrityAnchor: bigint
      androidAttestationRevocationRoot: bigint
    }
  | { kind: "aadhaar"; certificateRegistryRoot: bigint }
  | { kind: "chip" }

export type AddressParameters = {
  verificationMethod: VerificationMethod
  holderLink: AddressHolderLink
  anchors: AddressAnchors
  disclosed?: CanonicalAddress
  /** The reading a self-declared address (methods 300-399) always carries; no other has one */
  location?: AddressLocation
}

/**
 * The committed inputs' fixed size, the same as bind's. The three sub-records take at most 418
 * bytes. The rest is room for later ones.
 */
export const ADDRESS_COMMITTED_INPUTS_LENGTH = 509

/** An address proof's committed inputs: its sub-records, then zeros to the fixed size */
export function formatAddressCommittedInputs(params: AddressParameters): Uint8Array {
  const records: Uint8Array[] = [record(AddressRecord.ADDRESS_CORE, coreBytes(params))]
  if (params.disclosed) {
    const address = new Uint8Array(MAX_CANONICAL_ADDRESS_BYTES)
    address.set(canonicalAddressBytes(params.disclosed))
    records.push(record(AddressRecord.ADDRESS_DISCLOSE, address))
  }
  const selfDeclared =
    getTierForVerificationMethod(params.verificationMethod) === VerificationTier.SELF_DECLARED
  if (selfDeclared !== (params.location !== undefined)) {
    throw new Error("A self-declared address carries a location reading, and no other address does")
  }
  if (params.location) {
    records.push(record(AddressRecord.ADDRESS_LOCATION, getAddressLocationBytes(params.location)))
  }

  const bytes = new Uint8Array(ADDRESS_COMMITTED_INPUTS_LENGTH)
  let offset = 0
  for (const r of records) {
    bytes.set(r, offset)
    offset += r.length
  }
  return bytes
}

/**
 * The sub-records of committed inputs, by tag. Refuses an unknown tag, a repeated tag, a missing
 * core or anything but zeros after the last record, so a proof carrying a sub-record this version
 * does not know fails rather than being read without it.
 */
export function parseAddressCommittedInputs(bytes: Uint8Array): Map<AddressRecord, Uint8Array> {
  if (bytes.length !== ADDRESS_COMMITTED_INPUTS_LENGTH) {
    throw new Error(
      `Address committed inputs are ${bytes.length} bytes, not ${ADDRESS_COMMITTED_INPUTS_LENGTH}`,
    )
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const records = new Map<AddressRecord, Uint8Array>()
  let offset = 0
  while (offset < bytes.length && bytes[offset] !== 0) {
    const tag = bytes[offset]
    if (!(tag in AddressRecord) || records.has(tag)) {
      throw new Error(`Unknown or repeated address sub-record: ${tag}`)
    }
    const start = offset + RECORD_HEADER_BYTES
    const length = view.getUint16(offset + RECORD_TAG_BYTES)
    if (length !== RECORD_LENGTHS[tag as AddressRecord] || start + length > bytes.length) {
      throw new Error(`Address sub-record ${tag} has length ${length}`)
    }
    records.set(tag, bytes.slice(start, start + length))
    offset = start + length
  }
  if (bytes.subarray(offset).some((b) => b !== 0)) {
    throw new Error("Address committed inputs have bytes after the last sub-record")
  }
  if (!records.has(AddressRecord.ADDRESS_CORE)) {
    throw new Error("Address committed inputs have no core sub-record")
  }
  return records
}

/**
 * The parameters that committed inputs encode, the inverse of {@link formatAddressCommittedInputs}.
 * The method decides how the core's anchors read. A verifier recomputes the commitment from what
 * this returns, so bytes that encode the same parameters differently fail that check.
 */
export function decodeAddressCommittedInputs(bytes: Uint8Array): AddressParameters {
  const records = parseAddressCommittedInputs(bytes)
  const core = records.get(AddressRecord.ADDRESS_CORE)!
  const verificationMethod = parseVerificationMethod(
    new DataView(core.buffer, core.byteOffset).getUint16(0),
  )
  const holderLink = core[METHOD_BYTES]
  if (!(holderLink in AddressHolderLink)) {
    throw new Error(`Unknown address holder link: ${holderLink}`)
  }

  const disclosed = records.get(AddressRecord.ADDRESS_DISCLOSE)
  const location = records.get(AddressRecord.ADDRESS_LOCATION)
  return {
    verificationMethod,
    holderLink,
    anchors: decodeAnchors(verificationMethod, core.subarray(METHOD_BYTES + HOLDER_LINK_BYTES)),
    ...(disclosed && { disclosed: decodeCanonicalAddress(disclosed) }),
    ...(location && { location: getAddressLocationFromBytes(location) }),
  }
}

/** The parameter commitment of an address proof: Poseidon2 over the committed inputs, packed */
export async function getAddressParameterCommitment(params: AddressParameters): Promise<bigint> {
  return poseidon2HashAsync([
    BigInt(ProofType.ADDRESS),
    BigInt(ProofTypeLength[ProofType.ADDRESS].standard),
    ...packBeBytesIntoFields(formatAddressCommittedInputs(params), 31).map((x) => BigInt(x)),
  ])
}

/** The EVM form of {@link getAddressParameterCommitment}: SHA-256 over type, length and inputs */
export async function getAddressEvmParameterCommitment(params: AddressParameters): Promise<bigint> {
  const hash = sha256(
    new Uint8Array([
      ProofType.ADDRESS,
      ...numberToBytesBE(ProofTypeLength[ProofType.ADDRESS].evm, 2),
      ...formatAddressCommittedInputs(params),
    ]),
  )
  return packBeBytesIntoField(hash, 31)
}

// A sub-record opens with a 1-byte tag, then its value's length in 2 bytes, big-endian
const RECORD_TAG_BYTES = 1
const RECORD_HEADER_BYTES = RECORD_TAG_BYTES + 2

// The core's fields, in order: the method, the holder link, then the five anchors in face match's
// order and sizes
const METHOD_BYTES = 2
const HOLDER_LINK_BYTES = 1
const ROOT_KEY_LEAF_BYTES = 32
const ENVIRONMENT_BYTES = 1
const APP_ID_HASH_BYTES = 32
const INTEGRITY_ANCHOR_BYTES = 32
const REVOCATION_ROOT_BYTES = 32

const ANCHORS_BYTES =
  ROOT_KEY_LEAF_BYTES +
  ENVIRONMENT_BYTES +
  APP_ID_HASH_BYTES +
  INTEGRITY_ANCHOR_BYTES +
  REVOCATION_ROOT_BYTES
const CORE_LENGTH = METHOD_BYTES + HOLDER_LINK_BYTES + ANCHORS_BYTES

const RECORD_LENGTHS: Record<AddressRecord, number> = {
  [AddressRecord.ADDRESS_CORE]: CORE_LENGTH,
  [AddressRecord.ADDRESS_DISCLOSE]: MAX_CANONICAL_ADDRESS_BYTES,
  [AddressRecord.ADDRESS_LOCATION]: ADDRESS_LOCATION_LENGTH,
}

function record(tag: AddressRecord, value: Uint8Array): Uint8Array {
  if (value.length !== RECORD_LENGTHS[tag]) {
    throw new Error(
      `Address sub-record ${tag} is ${value.length} bytes, not ${RECORD_LENGTHS[tag]}`,
    )
  }
  const header = new Uint8Array(RECORD_HEADER_BYTES)
  header[0] = tag
  new DataView(header.buffer).setUint16(RECORD_TAG_BYTES, value.length)
  return new Uint8Array([...header, ...value])
}

function coreBytes({ verificationMethod, holderLink, anchors }: AddressParameters): Uint8Array {
  const [
    first,
    environment,
    appIdHash,
    androidPlayIntegrityAnchor,
    androidAttestationRevocationRoot,
  ] =
    anchors.kind === "attested"
      ? [
          anchors.attestationRootKeyLeaf,
          anchors.environment,
          anchors.appIdHash,
          anchors.androidPlayIntegrityAnchor,
          anchors.androidAttestationRevocationRoot,
        ]
      : [anchors.kind === "aadhaar" ? anchors.certificateRegistryRoot : 0n, 0n, 0n, 0n, 0n]
  return new Uint8Array([
    ...numberToBytesBE(verificationMethod, METHOD_BYTES),
    ...numberToBytesBE(holderLink, HOLDER_LINK_BYTES),
    ...numberToBytesBE(first, ROOT_KEY_LEAF_BYTES),
    ...numberToBytesBE(environment, ENVIRONMENT_BYTES),
    ...numberToBytesBE(appIdHash, APP_ID_HASH_BYTES),
    ...numberToBytesBE(androidPlayIntegrityAnchor, INTEGRITY_ANCHOR_BYTES),
    ...numberToBytesBE(androidAttestationRevocationRoot, REVOCATION_ROOT_BYTES),
  ])
}
function decodeAnchors(method: VerificationMethod, bytes: Uint8Array): AddressAnchors {
  let offset = 0
  const next = (length: number) => {
    const value = packBeBytesIntoField(bytes.subarray(offset, offset + length), length)
    offset += length
    return value
  }
  if (getTierForVerificationMethod(method) !== VerificationTier.GOVERNMENT_SIGNED) {
    return {
      kind: "attested",
      attestationRootKeyLeaf: next(ROOT_KEY_LEAF_BYTES),
      environment: next(ENVIRONMENT_BYTES),
      appIdHash: next(APP_ID_HASH_BYTES),
      androidPlayIntegrityAnchor: next(INTEGRITY_ANCHOR_BYTES),
      androidAttestationRevocationRoot: next(REVOCATION_ROOT_BYTES),
    }
  }
  if (method === VerificationMethod.UIDAI_AADHAAR) {
    return { kind: "aadhaar", certificateRegistryRoot: next(ROOT_KEY_LEAF_BYTES) }
  }
  return { kind: "chip" }
}
