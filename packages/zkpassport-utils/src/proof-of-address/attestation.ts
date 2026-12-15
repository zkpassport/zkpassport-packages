import { sha256 } from "@noble/hashes/sha2.js"
import { DigestInfo } from "@peculiar/asn1-rsa"
import {
  AsnConvert,
  AsnIntegerConverter,
  AsnProp,
  AsnPropTypes,
  AsnType,
  AsnTypeTypes,
  OctetString,
} from "@peculiar/asn1-schema"
import { AlgorithmIdentifier } from "@peculiar/asn1-x509"
import { DG1_INPUT_LENGTH, padDg1 } from "../circuits/dg1"
import { canonicalAddressBytes } from "./encode"
import { type CanonicalAddress, MAX_CANONICAL_ADDRESS_BYTES } from "./types"
import { VerificationTier } from "../types/verification-method"

/** One approximate location reading, taken when the proof was made */
export type AddressLocation = {
  latitude: number
  longitude: number
  accuracyMeters: number
  /** Unix time in seconds */
  timestamp: number
}

/**
 * What the device attests about an address, at the tier it can prove: a document it read
 * (device-attested) or an address the user declared. A self-declared address carries one location
 * reading taken when the proof was made. A document address carries none.
 */
export type AddressStatement = {
  address: CanonicalAddress
  /** The DG1 of the ID that proves identity */
  identityDg1: Uint8Array
} & (
  | { tier: VerificationTier.DEVICE_ATTESTED }
  | { tier: VerificationTier.SELF_DECLARED; location: AddressLocation }
)

export type AttestedDigest = {
  algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  digest: Uint8Array
}

/** A second document supplied the address; the device matched the face against its portrait */
export type SecondDocumentMatch = {
  portraitHash: AttestedDigest
}

// A location reading's fields, in order: whether one was taken, latitude and longitude (signed,
// 1e-5 degrees), accuracy in metres and unix time in seconds
const PRESENT_BYTES = 1
const COORDINATE_BYTES = 4
const ACCURACY_BYTES = 4
const TIMESTAMP_BYTES = 8

const LATITUDE_OFFSET = PRESENT_BYTES
const LONGITUDE_OFFSET = LATITUDE_OFFSET + COORDINATE_BYTES
const ACCURACY_OFFSET = LONGITUDE_OFFSET + COORDINATE_BYTES
const TIMESTAMP_OFFSET = ACCURACY_OFFSET + ACCURACY_BYTES

export const ADDRESS_LOCATION_LENGTH = TIMESTAMP_OFFSET + TIMESTAMP_BYTES

/** The statement opens with the address length, 2 bytes */
const ADDRESS_LENGTH_BYTES = 2

export const ADDRESS_STATEMENT_LENGTH =
  ADDRESS_LENGTH_BYTES + MAX_CANONICAL_ADDRESS_BYTES + DG1_INPUT_LENGTH + ADDRESS_LOCATION_LENGTH

/** The longest address client data: a 64-byte app version and two SHA-512 digests */
export const ADDRESS_CLIENT_DATA_MAX_LEN = 288

/**
 * The bytes the address digest covers, in a fixed layout: the address length (2), its canonical
 * bytes zero-padded to 256, the identity's padded DG1 (95) and the location reading (21, zeros unless
 * self-declared).
 */
export function getAddressStatementBytes(statement: AddressStatement): Uint8Array {
  const address = canonicalAddressBytes(statement.address)
  const bytes = new Uint8Array(ADDRESS_STATEMENT_LENGTH)
  const view = new DataView(bytes.buffer)

  view.setUint16(0, address.length)
  bytes.set(address, ADDRESS_LENGTH_BYTES)
  let offset = ADDRESS_LENGTH_BYTES + MAX_CANONICAL_ADDRESS_BYTES

  bytes.set(padDg1(statement.identityDg1), offset)
  offset += DG1_INPUT_LENGTH

  if (statement.tier === VerificationTier.SELF_DECLARED) {
    bytes.set(getAddressLocationBytes(statement.location), offset)
  }
  return bytes
}

export function getAddressStatementDigest(statement: AddressStatement): Uint8Array {
  return sha256(getAddressStatementBytes(statement))
}

/**
 * A location reading as a proof carries it, 21 bytes: a present flag, latitude and longitude in
 * 1e-5 degrees (signed), accuracy in metres and unix time in seconds. All zeros when absent.
 */
export function getAddressLocationBytes(location?: AddressLocation): Uint8Array {
  const bytes = new Uint8Array(ADDRESS_LOCATION_LENGTH)
  if (!location) {
    return bytes
  }

  const view = new DataView(bytes.buffer)
  bytes[0] = 1
  view.setInt32(LATITUDE_OFFSET, toMicroDegrees(location.latitude, 90))
  view.setInt32(LONGITUDE_OFFSET, toMicroDegrees(location.longitude, 180))
  view.setUint32(ACCURACY_OFFSET, Math.round(location.accuracyMeters))
  view.setBigUint64(TIMESTAMP_OFFSET, BigInt(Math.floor(location.timestamp)))
  return bytes
}

/** The reading in {@link getAddressLocationBytes}; refuses the all-zero absent form */
export function getAddressLocationFromBytes(bytes: Uint8Array): AddressLocation {
  if (bytes.length !== ADDRESS_LOCATION_LENGTH || bytes[0] !== 1) {
    throw new Error("Not a location reading")
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return {
    latitude: view.getInt32(LATITUDE_OFFSET) / 1e5,
    longitude: view.getInt32(LONGITUDE_OFFSET) / 1e5,
    accuracyMeters: view.getUint32(ACCURACY_OFFSET),
    timestamp: Number(view.getBigUint64(TIMESTAMP_OFFSET)),
  }
}

/**
 * The client data the device attests for an address: a ZKPassportAppAttest of the address
 * attestation type, whose data is the address alternative of AttestationData.
 */
export function encodeAddressClientData(params: {
  appVersion: string
  statement: AddressStatement
  identityDg2Hash: AttestedDigest
  secondDocument?: SecondDocumentMatch
}): Uint8Array {
  if (params.secondDocument && params.statement.tier !== VerificationTier.DEVICE_ATTESTED) {
    throw new Error("Only a document address comes from a second document")
  }

  const attestation = new AddressAttestation({
    tier: params.statement.tier,
    addressDigest: new OctetString(getAddressStatementDigest(params.statement)),
    identityDg2Hash: toDigestInfo(params.identityDg2Hash),
    secondDocument: params.secondDocument
      ? new SecondDocumentMatchAsn({
          portraitHash: toDigestInfo(params.secondDocument.portraitHash),
          mode: FACE_MATCH_MODE_STRICT,
        })
      : undefined,
  })
  const clientData = new Uint8Array(
    AsnConvert.serialize(
      new ZKPassportAddressAttest({
        appVersion: params.appVersion,
        attestationData: new AddressAttestationData({ address: attestation }),
      }),
    ),
  )
  if (clientData.length > ADDRESS_CLIENT_DATA_MAX_LEN) {
    throw new Error(
      `Address client data is ${clientData.length} bytes, over the ${ADDRESS_CLIENT_DATA_MAX_LEN}-byte limit`,
    )
  }
  return clientData
}

/**
 * The tier and the second document match of the address client data in `bytes`, which may be
 * zero-padded, as a circuit input is
 */
export function decodeAddressClientData(bytes: Uint8Array): {
  tier: AddressTier
  secondDocument?: SecondDocumentMatch
} {
  const clientData = AsnConvert.parse(derElement(bytes), ZKPassportAddressAttest)
  const attestation = clientData.attestationData.address
  if (clientData.attestationType !== ATTESTATION_TYPE_ADDRESS || !attestation) {
    throw new Error("Not address client data")
  }

  const second = attestation.secondDocument
  return {
    tier: attestation.tier,
    ...(second && { secondDocument: { portraitHash: fromDigestInfo(second.portraitHash) } }),
  }
}

type AddressTier = AddressStatement["tier"]

const ATTESTATION_TYPE_ADDRESS = 3
const FACE_MATCH_MODE_STRICT = 2

const DIGEST_OIDS: Record<AttestedDigest["algorithm"], string> = {
  sha1: "1.3.14.3.2.26",
  sha224: "2.16.840.1.101.3.4.2.4",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
}

function toDigestInfo({ algorithm, digest }: AttestedDigest): DigestInfo {
  return new DigestInfo({
    digestAlgorithm: new AlgorithmIdentifier({ algorithm: DIGEST_OIDS[algorithm] }),
    digest: new OctetString(digest),
  })
}

function fromDigestInfo(info: DigestInfo): AttestedDigest {
  const algorithm = (Object.keys(DIGEST_OIDS) as AttestedDigest["algorithm"][]).find(
    (name) => DIGEST_OIDS[name] === info.digestAlgorithm.algorithm,
  )
  if (!algorithm) {
    throw new Error(`Unknown digest algorithm: ${info.digestAlgorithm.algorithm}`)
  }
  return { algorithm, digest: new Uint8Array(info.digest.buffer) }
}

// The first DER element of `bytes`, without the padding after it
function derElement(bytes: Uint8Array): Uint8Array {
  let length = bytes[1]
  let headerLength = 2
  if (length & 0x80) {
    const lengthBytes = length & 0x7f
    length = 0
    for (let i = 0; i < lengthBytes; i++) {
      length = (length << 8) | bytes[2 + i]
    }
    headerLength += lengthBytes
  }
  return bytes.subarray(0, headerLength + length)
}

function toMicroDegrees(degrees: number, limit: number): number {
  if (!(Math.abs(degrees) <= limit)) {
    throw new Error(`Coordinate out of range: ${degrees}`)
  }
  return Math.round(degrees * 1e5)
}

/**
 * ```asn
 * SecondDocumentMatch ::= SEQUENCE {
 *   portraitHash  DigestInfo,
 *   mode          FaceMatchMode -- strict
 * }
 * ```
 */
@AsnType({ type: AsnTypeTypes.Sequence })
class SecondDocumentMatchAsn {
  @AsnProp({ type: DigestInfo })
  public portraitHash: DigestInfo = new DigestInfo()

  @AsnProp({ type: AsnPropTypes.Enumerated })
  public mode: number = FACE_MATCH_MODE_STRICT

  public constructor(params: Partial<SecondDocumentMatchAsn> = {}) {
    Object.assign(this, params)
  }
}

/**
 * ```asn
 * AddressAttestation ::= SEQUENCE {
 *   tier             VerificationTier,        -- deviceAttested(2) | selfDeclared(3)
 *   addressDigest    OCTET STRING (SIZE(32)), -- SHA-256 of the address statement
 *   identityDg2Hash  DigestInfo,
 *   secondDocument   [0] SecondDocumentMatch OPTIONAL -- deviceAttested only
 * }
 * ```
 */
@AsnType({ type: AsnTypeTypes.Sequence })
class AddressAttestation {
  @AsnProp({ type: AsnPropTypes.Enumerated })
  public tier: AddressTier = VerificationTier.DEVICE_ATTESTED

  @AsnProp({ type: OctetString })
  public addressDigest: OctetString = new OctetString()

  @AsnProp({ type: DigestInfo })
  public identityDg2Hash: DigestInfo = new DigestInfo()

  @AsnProp({ type: SecondDocumentMatchAsn, context: 0, implicit: false, optional: true })
  public secondDocument?: SecondDocumentMatchAsn

  public constructor(params: Partial<AddressAttestation> = {}) {
    Object.assign(this, params)
  }
}

/**
 * The address alternative of AttestationData. Its other alternative, [1] FaceMatchAttestation,
 * belongs to the face match and attested ID types.
 */
@AsnType({ type: AsnTypeTypes.Choice })
class AddressAttestationData {
  @AsnProp({ type: AddressAttestation, context: 2, implicit: false })
  public address?: AddressAttestation

  public constructor(params: Partial<AddressAttestationData> = {}) {
    Object.assign(this, params)
  }
}

/**
 * ```asn
 * ZKPassportAppAttest ::= SEQUENCE {
 *   version          INTEGER (1),
 *   appVersion       UTF8String (SIZE(1..64)),
 *   attestationType  AttestationType,  -- address(3)
 *   attestationData  AttestationData
 * }
 * ```
 */
@AsnType({ type: AsnTypeTypes.Sequence })
class ZKPassportAddressAttest {
  @AsnProp({ type: AsnPropTypes.Integer, converter: AsnIntegerConverter })
  public version: number = 1

  @AsnProp({ type: AsnPropTypes.Utf8String })
  public appVersion: string = ""

  @AsnProp({ type: AsnPropTypes.Enumerated })
  public attestationType: number = ATTESTATION_TYPE_ADDRESS

  @AsnProp({ type: AddressAttestationData })
  public attestationData: AddressAttestationData = new AddressAttestationData()

  public constructor(params: Partial<ZKPassportAddressAttest> = {}) {
    Object.assign(this, params)
  }
}
