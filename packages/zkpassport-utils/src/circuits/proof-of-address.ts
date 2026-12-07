import { sha256 } from "@noble/hashes/sha2.js"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import type { Alpha3Code } from "i18n-iso-countries"
import { ProofType, ProofTypeLength } from "."
import {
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
  ADDRESS_COUNTRY_INCLUSION = 3,
  ADDRESS_COUNTRY_EXCLUSION = 4,
  ADDRESS_LOCATION = 5,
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
      rootKeyLeaf: bigint
      environment: bigint
      appIdHash: bigint
      integrityAnchor: bigint
      revocationRoot: bigint
    }
  | { kind: "aadhaar"; certificateRegistryRoot: bigint }
  | { kind: "chip" }

export type AddressParameters = {
  verificationMethod: VerificationMethod
  holderLink: AddressHolderLink
  anchors: AddressAnchors
  disclosed?: CanonicalAddress
  countryInclusion?: Alpha3Code[]
  countryExclusion?: Alpha3Code[]
  /** The reading a self-declared address (methods 300-399) always carries; no other has one */
  location?: AddressLocation
}

/** The committed inputs' fixed size: every sub-record fits with room for later ones */
export const ADDRESS_COMMITTED_INPUTS_LENGTH = 2048

export const ADDRESS_COUNTRY_LIST_LENGTH = 200

/**
 * An address proof's committed inputs: its sub-records, then zeros to the fixed size. The
 * exclusion list is sorted so a circuit shows absence with one neighbour check.
 */
export function formatAddressCommittedInputs(params: AddressParameters): Uint8Array {
  const records: Uint8Array[] = [record(AddressRecord.ADDRESS_CORE, coreBytes(params))]
  if (params.disclosed) {
    const address = new Uint8Array(MAX_CANONICAL_ADDRESS_BYTES)
    address.set(canonicalAddressBytes(params.disclosed))
    records.push(record(AddressRecord.ADDRESS_DISCLOSE, address))
  }
  if (params.countryInclusion) {
    records.push(
      record(AddressRecord.ADDRESS_COUNTRY_INCLUSION, countryListBytes(params.countryInclusion)),
    )
  }
  if (params.countryExclusion) {
    records.push(
      record(AddressRecord.ADDRESS_COUNTRY_EXCLUSION, exclusionListBytes(params.countryExclusion)),
    )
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

  const records = new Map<AddressRecord, Uint8Array>()
  let offset = 0
  while (offset < bytes.length && bytes[offset] !== 0) {
    const tag = bytes[offset]
    if (!(tag in AddressRecord) || records.has(tag)) {
      throw new Error(`Unknown or repeated address sub-record: ${tag}`)
    }
    const length = (bytes[offset + 1] << 8) | bytes[offset + 2]
    if (length !== RECORD_LENGTHS[tag as AddressRecord] || offset + 3 + length > bytes.length) {
      throw new Error(`Address sub-record ${tag} has length ${length}`)
    }
    records.set(tag, bytes.slice(offset + 3, offset + 3 + length))
    offset += 3 + length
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
  const verificationMethod = parseVerificationMethod((core[0] << 8) | core[1])
  const holderLink = core[2]
  if (!(holderLink in AddressHolderLink)) {
    throw new Error(`Unknown address holder link: ${holderLink}`)
  }

  const disclosed = records.get(AddressRecord.ADDRESS_DISCLOSE)
  const inclusion = records.get(AddressRecord.ADDRESS_COUNTRY_INCLUSION)
  const exclusion = records.get(AddressRecord.ADDRESS_COUNTRY_EXCLUSION)
  const location = records.get(AddressRecord.ADDRESS_LOCATION)
  return {
    verificationMethod,
    holderLink,
    anchors: decodeAnchors(verificationMethod, core.subarray(3)),
    ...(disclosed && { disclosed: decodeCanonicalAddress(disclosed) }),
    ...(inclusion && { countryInclusion: decodeCountryList(inclusion) }),
    ...(exclusion && { countryExclusion: decodeCountryList(exclusion) }),
    ...(location && { location: getAddressLocationFromBytes(location) }),
  }
}

/**
 * The request as an address circuit takes it: whether to disclose, and each country list as a
 * flag and its zero-padded bytes, the exclusion list sorted as the committed inputs carry it.
 */
export function getAddressRequestInput(query: Query): AddressRequestInput {
  const inclusion = query.address_country?.in
  const exclusion = query.address_country?.out
  const empty = new Uint8Array(ADDRESS_COUNTRY_LIST_LENGTH * 3)
  return {
    disclose: query.address?.disclose === true,
    include_countries: inclusion !== undefined,
    country_inclusion: Array.from(inclusion ? countryListBytes(inclusion) : empty),
    exclude_countries: exclusion !== undefined,
    country_exclusion: Array.from(exclusion ? exclusionListBytes(exclusion) : empty),
  }
}

export type AddressRequestInput = {
  disclose: boolean
  include_countries: boolean
  country_inclusion: number[]
  exclude_countries: boolean
  country_exclusion: number[]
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

const CORE_LENGTH = 2 + 1 + 32 + 1 + 32 + 32 + 32

const RECORD_LENGTHS: Record<AddressRecord, number> = {
  [AddressRecord.ADDRESS_CORE]: CORE_LENGTH,
  [AddressRecord.ADDRESS_DISCLOSE]: MAX_CANONICAL_ADDRESS_BYTES,
  [AddressRecord.ADDRESS_COUNTRY_INCLUSION]: ADDRESS_COUNTRY_LIST_LENGTH * 3,
  [AddressRecord.ADDRESS_COUNTRY_EXCLUSION]: ADDRESS_COUNTRY_LIST_LENGTH * 3,
  [AddressRecord.ADDRESS_LOCATION]: 21,
}

function record(tag: AddressRecord, value: Uint8Array): Uint8Array {
  if (value.length !== RECORD_LENGTHS[tag]) {
    throw new Error(
      `Address sub-record ${tag} is ${value.length} bytes, not ${RECORD_LENGTHS[tag]}`,
    )
  }
  return new Uint8Array([tag, ...numberToBytesBE(value.length, 2), ...value])
}

// Method (2), holder link (1), then five anchors in face match's order and sizes: root key leaf
// (32), environment (1), app id hash (32), integrity anchor (32), revocation root (32)
function coreBytes({ verificationMethod, holderLink, anchors }: AddressParameters): Uint8Array {
  const [first, environment, appIdHash, integrityAnchor, revocationRoot] =
    anchors.kind === "attested"
      ? [
          anchors.rootKeyLeaf,
          anchors.environment,
          anchors.appIdHash,
          anchors.integrityAnchor,
          anchors.revocationRoot,
        ]
      : [anchors.kind === "aadhaar" ? anchors.certificateRegistryRoot : 0n, 0n, 0n, 0n, 0n]
  return new Uint8Array([
    ...numberToBytesBE(verificationMethod, 2),
    holderLink,
    ...numberToBytesBE(first, 32),
    ...numberToBytesBE(environment, 1),
    ...numberToBytesBE(appIdHash, 32),
    ...numberToBytesBE(integrityAnchor, 32),
    ...numberToBytesBE(revocationRoot, 32),
  ])
}

function countryListBytes(countries: Alpha3Code[]): Uint8Array {
  if (countries.length === 0 || countries.length > ADDRESS_COUNTRY_LIST_LENGTH) {
    throw new Error(
      `A country list takes 1 to ${ADDRESS_COUNTRY_LIST_LENGTH} countries, not ${countries.length}`,
    )
  }
  const bytes = new Uint8Array(ADDRESS_COUNTRY_LIST_LENGTH * 3)
  countries.forEach((country, i) => {
    if (!/^[A-Z]{3}$/.test(country)) {
      throw new Error(`Not an alpha-3 country code: ${country}`)
    }
    bytes.set(new TextEncoder().encode(country), i * 3)
  })
  return bytes
}

function exclusionListBytes(countries: Alpha3Code[]): Uint8Array {
  return countryListBytes([...countries].sort())
}

function decodeAnchors(method: VerificationMethod, bytes: Uint8Array): AddressAnchors {
  const field = (offset: number, length: number) =>
    packBeBytesIntoField(bytes.subarray(offset, offset + length), length)
  if (getTierForVerificationMethod(method) !== VerificationTier.GOVERNMENT_SIGNED) {
    return {
      kind: "attested",
      rootKeyLeaf: field(0, 32),
      environment: field(32, 1),
      appIdHash: field(33, 32),
      integrityAnchor: field(65, 32),
      revocationRoot: field(97, 32),
    }
  }
  if (method === VerificationMethod.UIDAI_AADHAAR) {
    return { kind: "aadhaar", certificateRegistryRoot: field(0, 32) }
  }
  return { kind: "chip" }
}

function decodeCountryList(bytes: Uint8Array): Alpha3Code[] {
  const countries: Alpha3Code[] = []
  for (let i = 0; i < bytes.length && bytes[i] !== 0; i += 3) {
    const country = new TextDecoder().decode(bytes.subarray(i, i + 3))
    if (!/^[A-Z]{3}$/.test(country)) {
      throw new Error(`Not an alpha-3 country code: ${country}`)
    }
    countries.push(country as Alpha3Code)
  }
  return countries
}
