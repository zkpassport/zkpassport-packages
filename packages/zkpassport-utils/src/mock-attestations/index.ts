import { p256, p384 } from "@noble/curves/nist.js"
import { sha256, sha384 } from "@noble/hashes/sha2.js"
import {
  getAttestationRevocationProofs,
  packLeBytesAndHashPoseidon2,
  TEST_ANDROID_ROOT_KEY_HASH,
  TEST_APP_ATTEST_ROOT_KEY_HASH,
  TEST_PLAY_INTEGRITY_PUBKEY_HASH,
  type CircuitRevocationProof,
} from "@zkpassport/utils"

/** What a device attests in the client data of a face match */
export enum MockAttestationType {
  FACE_MATCH = 1,
  ATTESTED_ID = 2,
}

/**
 * A device attestation made with the test roots: the inputs an attestation circuit takes for it,
 * and the anchors its proof commits to
 */
export type MockAttestation = {
  inputs: Record<string, unknown>
  anchors: {
    rootKeyLeaf: string
    environment: "production"
    appIdHash: string
    integrityPubkeyHash: string
    revocationRoot: string
  }
}

/**
 * The client data of a face match: its mode (1 regular, 2 strict) and the digest the face was
 * matched against, a chip's DG2 hash or, for an ID read by camera, the attested digest
 */
export function getFaceMatchClientData({
  mode,
  digest,
  attestationType,
}: {
  mode: 1 | 2
  digest: Uint8Array
  attestationType: MockAttestationType
}): Uint8Array {
  const digestInfo = seq(seq(oid(DIGEST_OIDS[digest.length])), octets(digest))
  const faceMatch = seq(
    enumerated(mode),
    digestInfo,
    octets(sha256(enc("face match result"))),
    int(0),
    int(0),
  )
  return seq(int(1), utf8("1.0.0"), enumerated(attestationType), tlv(0xa1, faceMatch))
}

/**
 * An App Attest attestation of `clientData` by the ZKPassport iOS app in the production
 * environment, chained to the test root
 * @param clientDataMaxLen - The length the circuit pads client data to
 * @param attestedAt - When App Attest issued the credential (unix seconds), now by default
 */
export async function attestOnIos(
  clientData: Uint8Array,
  clientDataMaxLen: number,
  { attestedAt = Math.floor(Date.now() / 1000) }: { attestedAt?: number } = {},
): Promise<MockAttestation> {
  const credential = Key.p256("zkpassport test app attest credential")
  const credentialId = sha256(credential.publicKey)
  const coseKey = concat(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    credential.publicKey.subarray(0, 32),
    new Uint8Array([0x22, 0x58, 0x20]),
    credential.publicKey.subarray(32),
  )
  const authData = concat(
    sha256(enc(IOS_APP_ID)),
    new Uint8Array([0x40, 0, 0, 0, 0]),
    AAGUID_PRODUCTION,
    new Uint8Array([0x00, credentialId.length]),
    credentialId,
    coseKey,
  )
  const nonce = sha256(concat(authData, await getClientDataHash(clientData)))

  const intermediateTbs = tbsCertificate({
    issuer: "Test App Attestation Root CA",
    subject: "Test App Attestation CA 1",
    signatureOid: OID_ECDSA_SHA384,
    subjectKey: IOS_INTERMEDIATE,
  })
  const credentialTbs = tbsCertificate({
    issuer: "Test App Attestation CA 1",
    subject: toHex(credentialId),
    signatureOid: OID_ECDSA_SHA256,
    subjectKey: credential,
    notBefore: attestedAt,
    extensions: [
      extension(
        OID_APPLE_APP_ID,
        seq(tlv([0xbf, 0x89, 0x30], int(1)), tlv([0xbf, 0x89, 0x34], octets(enc(IOS_APP_ID)))),
      ),
      extension(OID_APPLE_NONCE, seq(tlv(0xa1, octets(nonce)))),
    ],
  })

  return {
    inputs: {
      root_key: Array.from(IOS_ROOT.publicKey),
      intermediate_key: Array.from(IOS_INTERMEDIATE.publicKey),
      intermediate_tbs: pad(intermediateTbs, 500),
      intermediate_sig: Array.from(IOS_ROOT.sign(sha384(intermediateTbs))),
      credential_tbs: pad(credentialTbs, CREDENTIAL_TBS_MAX_LEN),
      credential_sig: Array.from(IOS_INTERMEDIATE.sign(sha256(credentialTbs))),
      auth_data: pad(authData, AUTH_DATA_MAX_LEN),
      client_data: pad(clientData, clientDataMaxLen),
      environment: 1,
      app_id: pad(enc(IOS_APP_ID), APP_ID_MAX_LEN),
    },
    anchors: {
      rootKeyLeaf: TEST_APP_ATTEST_ROOT_KEY_HASH,
      environment: "production",
      appIdHash: await getAppIdHash(IOS_APP_ID),
      integrityPubkeyHash: "0x0",
      revocationRoot: "0x0",
    },
  }
}

/**
 * The circuit name suffix of the chain attestOnAndroid makes: a P-384 root and one P-256
 * intermediate, e.g. facematch_android_ + this
 */
export const MOCK_ANDROID_CHAIN = "rk_ecdsa_ik_count_1_ik_ecdsa_p256_sha256"

/**
 * A key attestation and Play Integrity verdict of `clientData` by the ZKPassport Android app,
 * chained to the test root through one intermediate, checked against the empty revocation tree
 * @param clientDataMaxLen - The length the circuit pads client data to
 * @param currentDate - When Play Integrity issued the token (unix seconds)
 */
export async function attestOnAndroid(
  clientData: Uint8Array,
  clientDataMaxLen: number,
  { currentDate }: { currentDate: number },
): Promise<MockAttestation> {
  const credential = Key.p256("zkpassport test key attestation credential")

  const intermediateTbs = tbsCertificate({
    issuer: "Test Key Attestation Root",
    subject: "Test Key Attestation Intermediate",
    signatureOid: OID_ECDSA_SHA384,
    subjectKey: ANDROID_INTERMEDIATE,
  })
  const credentialTbs = tbsCertificate({
    issuer: "Test Key Attestation Intermediate",
    subject: "Android Keystore Key",
    signatureOid: OID_ECDSA_SHA256,
    subjectKey: credential,
    extensions: [extension(OID_ANDROID_KEY_ATTESTATION, androidKeyDescription())],
  })

  const clientDataHash = await getClientDataHash(clientData)
  const clientDataSig = credential.sign(sha256(clientDataHash))
  const nonce = Buffer.from(sha256(concat(clientDataHash, clientDataSig))).toString("base64url")
  const token = JSON.stringify({
    requestDetails: {
      requestPackageName: ANDROID_APP_ID,
      timestampMillis: `${currentDate * 1000}`,
      nonce: `${nonce}=`,
    },
    appIntegrity: {
      appRecognitionVerdict: "PLAY_RECOGNIZED",
      packageName: ANDROID_APP_ID,
      certificateSha256Digest: [Buffer.from(SIGNING_CERTIFICATE).toString("base64url")],
      versionCode: "1",
    },
    deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] },
    accountDetails: { appLicensingVerdict: "LICENSED" },
    environmentDetails: { playProtectVerdict: "NO_ISSUES" },
  }).replace("=", "\\u003d")
  const tokenBytes = enc(token)
  const signedPayload = enc(`${JWS_HEADER_BASE64}.${Buffer.from(tokenBytes).toString("base64url")}`)

  const { root: revocationRoot, proofs } = await getAttestationRevocationProofs(
    [],
    [INTERMEDIATE_SERIAL],
  )
  const revocationProof: CircuitRevocationProof = proofs[0]
  return {
    inputs: {
      revocation_root: revocationRoot,
      intermediate_1_revocation_proof: revocationProof,
      current_date: currentDate,
      root_key: Array.from(ANDROID_ROOT.publicKey),
      intermediate_1_key: Array.from(ANDROID_INTERMEDIATE.publicKey),
      intermediate_1_tbs: pad(intermediateTbs, 700),
      intermediate_1_sig: Array.from(ANDROID_ROOT.sign(sha384(intermediateTbs))),
      credential_key: Array.from(credential.publicKey),
      credential_tbs: pad(credentialTbs, CREDENTIAL_TBS_MAX_LEN),
      credential_sig: Array.from(ANDROID_INTERMEDIATE.sign(sha256(credentialTbs))),
      client_data: pad(clientData, clientDataMaxLen),
      client_data_sig: Array.from(clientDataSig),
      environment: 1,
      app_id: pad(enc(ANDROID_APP_ID), APP_ID_MAX_LEN),
      integrity_token: pad(tokenBytes, INTEGRITY_TOKEN_MAX_LENGTH),
      integrity_token_signature: Array.from(PLAY_INTEGRITY.sign(sha256(signedPayload))),
      play_integrity_public_key: Array.from(PLAY_INTEGRITY.publicKey),
    },
    anchors: {
      rootKeyLeaf: TEST_ANDROID_ROOT_KEY_HASH,
      environment: "production",
      appIdHash: await getAppIdHash(ANDROID_APP_ID),
      integrityPubkeyHash: TEST_PLAY_INTEGRITY_PUBKEY_HASH,
      revocationRoot,
    },
  }
}

const IOS_APP_ID = "YL5MS3Z639.app.zkpassport.zkpassport"
const ANDROID_APP_ID = "app.zkpassport.zkpassport"

const CREDENTIAL_TBS_MAX_LEN = 1000
const AUTH_DATA_MAX_LEN = 384
const APP_ID_MAX_LEN = 100
const INTEGRITY_TOKEN_MAX_LENGTH = 1024
// The serial tbsCertificate gives every certificate
const INTERMEDIATE_SERIAL = 0x1234n
// base64url('{"alg":"ES256"}')
const JWS_HEADER_BASE64 = "eyJhbGciOiJFUzI1NiJ9"
const SIGNING_CERTIFICATE = sha256(new TextEncoder().encode("signing certificate"))

const OID_EC_PUBLIC_KEY = "2a8648ce3d0201"
const OID_P256 = "2a8648ce3d030107"
const OID_P384 = "2b81040022"
const OID_ECDSA_SHA256 = "2a8648ce3d040302"
const OID_ECDSA_SHA384 = "2a8648ce3d040303"
const OID_COMMON_NAME = "550403"
const OID_APPLE_NONCE = "2a864886f763640802"
const OID_APPLE_APP_ID = "2a864886f763640805"
const OID_ANDROID_KEY_ATTESTATION = "2b06010401d679020111"
// SHA-1, SHA-256, SHA-384 and SHA-512 by digest length
const DIGEST_OIDS: Record<number, string> = {
  20: "2b0e03021a",
  32: "608648016503040201",
  48: "608648016503040202",
  64: "608648016503040203",
}

/** A key derived from a label, so the test roots are the same on every run */
class Key {
  readonly publicKey: Uint8Array

  private constructor(
    private readonly curve: typeof p256 | typeof p384,
    private readonly secretKey: Uint8Array,
  ) {
    this.publicKey = curve.getPublicKey(secretKey, false).subarray(1)
  }

  static p384(label: string) {
    return new Key(p384, sha384(enc(label)))
  }

  static p256(label: string) {
    return new Key(p256, sha256(enc(label)))
  }

  sign(digest: Uint8Array): Uint8Array {
    return this.curve.sign(digest, this.secretKey, { prehash: false })
  }

  get curveOid() {
    return this.curve === p384 ? OID_P384 : OID_P256
  }
}

const IOS_ROOT = Key.p384("zkpassport test app attest root")
const IOS_INTERMEDIATE = Key.p384("zkpassport test app attest intermediate")
const ANDROID_ROOT = Key.p384("zkpassport test key attestation root")
const ANDROID_INTERMEDIATE = Key.p256("zkpassport test key attestation intermediate")
const PLAY_INTEGRITY = Key.p256("zkpassport test play integrity")

// AAGUID "appattest" followed by zeros: App Attest's production environment
const AAGUID_PRODUCTION = concat(enc("appattest"), new Uint8Array(7))

function enc(text: string) {
  return new TextEncoder().encode(text)
}

function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

function pad(bytes: Uint8Array, length: number) {
  if (bytes.length > length) {
    throw new Error(`${bytes.length} bytes exceed the circuit's ${length}`)
  }
  return Array.from(concat(bytes, new Uint8Array(length - bytes.length)))
}

function toHex(bytes: Uint8Array) {
  return Buffer.from(bytes).toString("hex")
}

function derLength(length: number): Uint8Array {
  if (length < 0x80) {
    return new Uint8Array([length])
  }
  const bytes: number[] = []
  for (let rest = length; rest > 0; rest >>= 8) {
    bytes.unshift(rest & 0xff)
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes])
}

function tlv(tag: number | number[], ...content: Uint8Array[]) {
  const body = concat(...content)
  return concat(new Uint8Array(Array.isArray(tag) ? tag : [tag]), derLength(body.length), body)
}

const seq = (...content: Uint8Array[]) => tlv(0x30, ...content)
const set = (...content: Uint8Array[]) => tlv(0x31, ...content)
const octets = (...content: Uint8Array[]) => tlv(0x04, ...content)
const int = (n: number) => tlv(0x02, new Uint8Array(n < 0x80 ? [n] : [n >> 8, n & 0xff]))
const enumerated = (n: number) => tlv(0x0a, new Uint8Array([n]))
const utf8 = (text: string) => tlv(0x0c, enc(text))
const oid = (hex: string) => tlv(0x06, Buffer.from(hex, "hex"))
const extension = (extnOid: string, value: Uint8Array) => seq(oid(extnOid), octets(value))
const name = (commonName: string) => seq(set(seq(oid(OID_COMMON_NAME), utf8(commonName))))

/** A unix timestamp (seconds) as UTCTime, YYMMDDhhmmssZ */
function utcTime(timestamp: number) {
  return new Date(timestamp * 1000).toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"
}

function tbsCertificate(opts: {
  issuer: string
  subject: string
  signatureOid: string
  subjectKey: Key
  extensions?: Uint8Array[]
  notBefore?: number
}): Uint8Array {
  const spki = seq(
    seq(oid(OID_EC_PUBLIC_KEY), oid(opts.subjectKey.curveOid)),
    tlv(0x03, new Uint8Array([0x00, 0x04]), opts.subjectKey.publicKey),
  )
  return seq(
    tlv(0xa0, int(2)),
    int(Number(INTERMEDIATE_SERIAL)),
    seq(oid(opts.signatureOid)),
    name(opts.issuer),
    seq(
      tlv(0x17, enc(opts.notBefore ? utcTime(opts.notBefore) : "250101000000Z")),
      tlv(0x17, enc("350101000000Z")),
    ),
    name(opts.subject),
    spki,
    ...(opts.extensions ? [tlv(0xa3, seq(...opts.extensions))] : []),
  )
}

/** The key description of an Android key attestation for the ZKPassport app */
function androidKeyDescription(): Uint8Array {
  const attestationApplicationId = seq(
    set(seq(octets(enc(ANDROID_APP_ID)), int(1))),
    set(octets(SIGNING_CERTIFICATE)),
  )
  return seq(
    int(200),
    enumerated(1),
    int(200),
    enumerated(1),
    octets(sha256(enc("attestation challenge"))),
    octets(),
    seq(tlv([0xbf, 0x85, 0x45], octets(attestationApplicationId))),
    seq(),
  )
}

/** The client data hash both platforms sign: its packed Poseidon2 hash, as 32 big-endian bytes */
async function getClientDataHash(clientData: Uint8Array): Promise<Uint8Array> {
  const hash = await packLeBytesAndHashPoseidon2(clientData)
  return Buffer.from(hash.toString(16).padStart(64, "0"), "hex")
}

async function getAppIdHash(appId: string) {
  return `0x${(await packLeBytesAndHashPoseidon2(enc(appId))).toString(16).padStart(64, "0")}`
}
