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
import {
  ACCURACY_OFFSET,
  ADDRESS_LOCATION_LENGTH,
  LATITUDE_OFFSET,
  LONGITUDE_OFFSET,
  TIMESTAMP_OFFSET,
  getAddressStatementBytes,
} from "./layout"
import { type CanonicalAddress } from "./types"
import { VerificationTier } from "../types/verification-method"
import { AttestationType } from "../types/attestation-type"

/** A location reading taken when the proof was made */
export type AddressLocation = {
  latitude: number
  longitude: number
  accuracyMeters: number
  /** Unix time in seconds */
  timestamp: number
}

/** What the device attests about an address */
export type AddressStatement = {
  address: CanonicalAddress
  /** The DG1 of the ID that proves identity */
  identityDg1: Uint8Array
} & (
  | { tier: VerificationTier.DEVICE_ATTESTED }
  | { tier: VerificationTier.SELF_DECLARED; location: AddressLocation }
)

/** A digest the device attests, with its hash algorithm */
export type AttestedDigest = {
  algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  digest: Uint8Array
}

/** The second document that supplied the address, by its portrait's digest */
type SecondDocumentMatch = {
  portraitHash: AttestedDigest
}

/** The size of the largest address client data */
export const ADDRESS_CLIENT_DATA_MAX_LEN = 288

/** Encode a location reading, or zeros when there is none */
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

/** Decode a location reading. Throws on an absent one or a coordinate out of range */
export function getAddressLocationFromBytes(bytes: Uint8Array): AddressLocation {
  if (bytes.length !== ADDRESS_LOCATION_LENGTH || bytes[0] !== 1) {
    throw new Error("Not a location reading")
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  return {
    latitude: fromMicroDegrees(view.getInt32(LATITUDE_OFFSET), 90),
    longitude: fromMicroDegrees(view.getInt32(LONGITUDE_OFFSET), 180),
    accuracyMeters: view.getUint32(ACCURACY_OFFSET),
    timestamp: Number(view.getBigUint64(TIMESTAMP_OFFSET)),
  }
}

/** Encode the client data the device attests for an address */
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
    addressDigest: new OctetString(sha256(getAddressStatementBytes(params.statement))),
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
  if (clientData.attestationType !== AttestationType.ADDRESS || !attestation) {
    throw new Error("Not address client data")
  }

  const second = attestation.secondDocument
  return {
    tier: attestation.tier,
    ...(second && { secondDocument: { portraitHash: fromDigestInfo(second.portraitHash) } }),
  }
}

type AddressTier = AddressStatement["tier"]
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

function fromMicroDegrees(scaled: number, limit: number): number {
  if (Math.abs(scaled) > limit * 1e5) {
    throw new Error(`Coordinate out of range: ${scaled / 1e5}`)
  }
  return scaled / 1e5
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
  public attestationType: number = AttestationType.ADDRESS

  @AsnProp({ type: AddressAttestationData })
  public attestationData: AddressAttestationData = new AddressAttestationData()

  public constructor(params: Partial<ZKPassportAddressAttest> = {}) {
    Object.assign(this, params)
  }
}
