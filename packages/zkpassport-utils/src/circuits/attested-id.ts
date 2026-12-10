import { sha256 } from "@noble/hashes/sha2.js"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { packBeBytesIntoFields } from "../utils"
import { Binary } from "../binary"
import { PassportViewModel, VerificationMethod } from "../types"
import { hashSaltDg1Dg2HashPrivateNullifier, normalizeDg2Hash } from "./index"
import { ProofData } from "./index"
import { poseidon2 } from "../merkle-tree"
import { BN254_MODULUS_MINUS_ONE } from "../merkle-tree/async-ordered-mt"

/**
 * The base proof of a Tier 2 verification: an ID read by camera, with no chip to sign its
 * data, where the device's App Attest attestation of the DG1 it read and the portrait it
 * matched stands in for the chip's signatures. These are the TypeScript twins of
 * `lib/commitment/attested-to-disclosure` in the circuits repo.
 */
export const ATTESTED_ID_CIRCUIT_NAME = "attested_id_ios"

/**
 * A passport read by camera has no chip, so it is stored without a SOD. That absence is how
 * the circuits side tells the two apart: its base proof is the attested_id circuit instead of
 * the three chip proofs, and its nullifier and DG2 hash come from the attestation.
 */
export const isChiplessPassport = (passport: PassportViewModel) =>
  !passport.sod && passport.verificationMethod !== VerificationMethod.UIDAI_AADHAAR

/** SHA-256 of the portrait the face was matched against, for a passport read by camera */
export function getPortraitHash(passport: PassportViewModel): Uint8Array {
  return sha256(Binary.fromBase64(passport.originalPhoto).toUInt8Array())
}

/** The circuits' DG1 input size; a TD3 DG1 is 93 bytes and gets zero-padded to it */
export const DG1_INPUT_LENGTH = 95

/** The DG2 hash type the attested digest is recorded as: SHA-256 */
export const ATTESTED_DIGEST_HASH_TYPE = 3

/** Every Android attested_id circuit name starts with it; the rest names the attestation chain */
export const ATTESTED_ID_ANDROID_CIRCUIT_PREFIX = "attested_id_android"

export const isAndroidAttestedIdCircuit = (circuitName: string) =>
  circuitName.startsWith(ATTESTED_ID_ANDROID_CIRCUIT_PREFIX)

/**
 * The attested_id proof's public inputs on either platform: the attestation's date (the Android
 * attested key's creation time, the iOS credential certificate's notBefore day), so the verifier can check
 * the face match is recent, then comm_out, param_commitment and verification_method.
 */
export function getAttestedIdProofPublicInputCount(_circuitName?: string): number {
  return 4
}

// The outputs are the last three public inputs on either platform
export function getCommitmentOutFromAttestedIdProof(proofData: ProofData): bigint {
  return BigInt(proofData.publicInputs[proofData.publicInputs.length - 3])
}

export function getParameterCommitmentFromAttestedIdProof(proofData: ProofData): bigint {
  return BigInt(proofData.publicInputs[proofData.publicInputs.length - 2])
}

/** The date of the attestation an attested_id proof was made from: when the face was matched */
export function getCurrentDateFromAttestedIdProof(proofData: ProofData): Date | undefined {
  if (proofData.publicInputs.length < 4) return undefined
  return new Date(Number(BigInt(proofData.publicInputs[0])) * 1000)
}

export type AndroidAttestationCertificate = {
  type: "rsa" | "ecdsa"
  bitSize: number
  /** The hash its issuer signed it with */
  hashAlgorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
}

/**
 * The Android attested_id circuit for an attestation chain, named as the circuits repo generates
 * it. `intermediates` go from the root down; each one's `hashAlgorithm` is the one the
 * certificate below it was signed with.
 */
export function getAttestedIdAndroidCircuitName({
  rootType,
  intermediates,
}: {
  rootType: "rsa" | "ecdsa"
  intermediates: AndroidAttestationCertificate[]
}): string {
  const chain = intermediates.map(
    ({ type, bitSize, hashAlgorithm }) =>
      `ik_${type === "rsa" ? "rsa_" : "ecdsa_p"}${bitSize}_${hashAlgorithm}`,
  )
  return `${ATTESTED_ID_ANDROID_CIRCUIT_PREFIX}_rk_${rootType}_ik_count_${intermediates.length}_${chain.join("_")}`
}

/** Depth of the tree of revoked Android attestation certificate serials */
export const ANDROID_REVOCATION_TREE_DEPTH = 20

/**
 * Root of the revocation tree with no revoked serials. Verifiers accept it while the attestation
 * revocation registry has no root yet, so proofs can be made before the registry goes live.
 */
export const EMPTY_ATTESTATION_REVOCATION_ROOT =
  "0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525"

export type CircuitRevocationProof = {
  left: { leaf: string; leaf_index: string; sibling_path: string[] }
  right: { leaf: string; leaf_index: string; sibling_path: string[] }
}

const toHex = (value: bigint) => `0x${value.toString(16).padStart(64, "0")}`

/**
 * The ordered tree the Android circuits check against: sorted leaves between a 0 and a
 * BN254_MODULUS_MINUS_ONE sentinel, zero padded, as the sanctions tree is. Built sparsely here
 * since a full depth 20 tree takes over a minute to hash on a phone.
 */
export async function buildAttestationRevocationTree(leaves: bigint[]) {
  const sorted = Array.from(new Set(leaves)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  const layers: bigint[][] = [[0n, ...sorted, BN254_MODULUS_MINUS_ONE]]
  const empty: bigint[] = [0n]
  for (let level = 0; level < ANDROID_REVOCATION_TREE_DEPTH; level++) {
    const nodes = layers[level]
    const next: bigint[] = []
    for (let i = 0; i < nodes.length; i += 2) {
      next.push(await poseidon2([nodes[i], nodes[i + 1] ?? empty[level]]))
    }
    layers.push(next)
    empty.push(await poseidon2([empty[level], empty[level]]))
  }
  const siblingPath = (index: number) => {
    const siblings: bigint[] = []
    for (let level = 0, i = index; level < ANDROID_REVOCATION_TREE_DEPTH; level++, i >>= 1) {
      siblings.push(layers[level][i ^ 1] ?? empty[level])
    }
    return siblings.map(toHex)
  }
  const inclusion = (index: number) => ({
    leaf: toHex(layers[0][index]),
    leaf_index: toHex(BigInt(index)),
    sibling_path: siblingPath(index),
  })
  return {
    root: toHex(layers[ANDROID_REVOCATION_TREE_DEPTH][0]),
    /** Index of a leaf, or -1 */
    indexOf: (leaf: bigint) => layers[0].indexOf(leaf),
    siblingPath,
    /** The two adjacent leaves `leaf` falls between, or undefined when the tree holds it */
    absence: (leaf: bigint): CircuitRevocationProof | undefined => {
      const right = layers[0].findIndex((other) => other > leaf)
      if (right <= 0 || layers[0][right - 1] === leaf) return undefined
      return { left: inclusion(right - 1), right: inclusion(right) }
    },
  }
}

/**
 * Shows each certificate serial is not among the revoked ones, as the `assert_serial_not_revoked`
 * of circuits before 0.24.0 takes it, whose tree holds the serials themselves.
 */
export async function getAttestationRevocationProofs(
  revokedSerials: bigint[],
  serials: bigint[],
): Promise<{ root: string; proofs: CircuitRevocationProof[] }> {
  const tree = await buildAttestationRevocationTree(revokedSerials)
  const proofs = serials.map((serial) => {
    const proof = tree.absence(serial)
    if (!proof) throw new Error(`Attestation certificate serial ${serial} is revoked`)
    return proof
  })
  return { root: tree.root, proofs }
}

export const ANDROID_ATTESTATION_STATUS_URL = "https://android.googleapis.com/attestation/status"

export type AndroidAttestationStatusList = {
  entries: Record<string, { status: string; reason?: string }>
}

/**
 * The revoked certificate serials of Google's attestation status list, as the leaves of the
 * revocation tree. The list keys a serial in hex or in decimal without saying which, so a key
 * of digits alone is taken both ways: revoking one serial too many only ever refuses a device.
 */
export function getRevokedAttestationSerials(statusList: AndroidAttestationStatusList): bigint[] {
  const serials = new Set<bigint>()
  for (const key of Object.keys(statusList.entries)) {
    const serial = key.trim().toLowerCase()
    if (!/^[0-9a-f]+$/.test(serial)) {
      throw new Error(`Unreadable serial in the attestation status list: ${key}`)
    }
    serials.add(BigInt(`0x${serial}`))
    if (/^[0-9]+$/.test(serial)) serials.add(BigInt(serial))
  }
  return Array.from(serials).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
}

/** Root of the revocation tree over a list of revoked serials */
export async function getAttestationRevocationRoot(revokedSerials: bigint[]): Promise<string> {
  return (await getAttestationRevocationProofs(revokedSerials, [])).root
}

/** A certificate's serial number as the circuits read it: the INTEGER's bytes as one integer */
export function getCertificateSerialNumber(serialBytes: Uint8Array): bigint {
  return serialBytes.reduce((acc, byte) => acc * 256n + BigInt(byte), 0n)
}

export function padDg1(dg1: Uint8Array): Uint8Array {
  if (dg1.length > DG1_INPUT_LENGTH) {
    throw new Error(
      `DG1 is ${dg1.length} bytes, more than the ${DG1_INPUT_LENGTH} the circuits take`,
    )
  }
  const padded = new Uint8Array(DG1_INPUT_LENGTH)
  padded.set(dg1)
  return padded
}

/**
 * The digest the device attests for a camera-read ID, in the slot a chip ID's DG2 hash takes:
 * SHA-256 over the padded DG1 followed by the SHA-256 of the portrait.
 */
export function calculateAttestedDigest(dg1: Uint8Array, portraitHash: Uint8Array): Uint8Array {
  if (portraitHash.length !== 32) throw new Error("The portrait hash must be a SHA-256 digest")
  const input = new Uint8Array(DG1_INPUT_LENGTH + 32)
  input.set(padDg1(dg1))
  input.set(portraitHash, DG1_INPUT_LENGTH)
  return sha256(input)
}

/** An ID card (TD1) fills the last two bytes the DG1 input takes; a passport (TD3) leaves them 0 */
const isIdCardDg1 = (dg1: Uint8Array) => dg1[93] !== 0 && dg1[94] !== 0

/** Where each MRZ field starts, as the circuits' utils read them */
const mrzLayout = (dg1: Uint8Array) =>
  isIdCardDg1(dg1)
    ? { documentNumber: 5, dateOfBirth: 30, expiryDate: 38 }
    : { documentNumber: 44, dateOfBirth: 57, expiryDate: 65 }

/** The issuing country as the circuits read it: Germany writes "D<<", which they read as DEU */
function getIssuingCountry(mrz: Uint8Array): Uint8Array {
  const country = mrz.subarray(2, 5)
  return String.fromCharCode(...country) === "D<<" ? new TextEncoder().encode("DEU") : country
}

/** The document number as the nullifier takes it: up to 24 characters */
const NULLIFIER_DOCUMENT_NUMBER_LENGTH = 24
const FILLER = 60 // "<"

/**
 * The whole document number. A TD1 number longer than 9 characters leaves its check digit
 * position empty and continues in the optional data (ICAO 9303-5), which is then taken as well;
 * otherwise the rest is filler. Sub-national documents (US driving licences) carry their
 * subdivision code after the number, since their numbers are unique only within it.
 */
function getFullDocumentNumber(dg1: Uint8Array): Uint8Array {
  const mrz = dg1.subarray(5)
  const start = mrzLayout(dg1).documentNumber
  const number = new Uint8Array(NULLIFIER_DOCUMENT_NUMBER_LENGTH).fill(FILLER)
  number.set(mrz.subarray(start, start + 9))
  if (isIdCardDg1(dg1) && mrz[14] === FILLER) {
    number.set(mrz.subarray(15, 15 + NULLIFIER_DOCUMENT_NUMBER_LENGTH - 9), 9)
  }
  return number
}

/**
 * Prefixed to the Tier 2 nullifier's fields, so no table built for another system hashing the same
 * document fields applies to it, and its nullifiers never coincide with another scheme's
 */
const TIER2_NULLIFIER_DOMAIN = new TextEncoder().encode("ATTESTED_ID")

/** The MRZ fields the nullifier is made of, from a passport or ID card DG1 */
function getTier2NullifierFields(dg1: Uint8Array): Uint8Array {
  const padded = padDg1(dg1)
  const mrz = padded.subarray(5)
  const layout = mrzLayout(padded)
  const d = TIER2_NULLIFIER_DOMAIN.length
  const fields = new Uint8Array(d + 3 + NULLIFIER_DOCUMENT_NUMBER_LENGTH + 6)
  fields.set(TIER2_NULLIFIER_DOMAIN)
  fields.set(getIssuingCountry(mrz), d)
  fields.set(getFullDocumentNumber(padded), d + 3)
  fields.set(
    mrz.subarray(layout.dateOfBirth, layout.dateOfBirth + 6),
    d + 3 + NULLIFIER_DOCUMENT_NUMBER_LENGTH,
  )
  return fields
}

/**
 * A camera-read ID has no signature to derive a nullifier from, so it comes from the MRZ fields
 * every document has and OCR reads reliably: issuing country, the whole document number and the
 * date of birth, which carry check digits. The same document always gives the same nullifier.
 * Names are left out, as OCR may read them differently each time, and so is the expiry date: a
 * card may print it only on a side the scan can't tie to the holder, where another date would
 * give the same person a new identity.
 */
export async function calculateTier2PrivateNullifier(dg1: Uint8Array): Promise<bigint> {
  const packed = packBeBytesIntoFields(getTier2NullifierFields(dg1), 31)
  return poseidon2HashAsync(packed.map((x) => BigInt(x)))
}

/** The expiry date as the MRZ writes it, YYMMDD, from a passport or ID card DG1 */
export function getExpiryDateFromDg1(dg1: Uint8Array): string {
  const padded = padDg1(dg1)
  const start = mrzLayout(padded).expiryDate
  return String.fromCharCode(...padded.subarray(5 + start, 5 + start + 6))
}

/**
 * The commitment the attested_id circuit outputs, which the disclosure circuits take as
 * `comm_in`. Same shape as the one from the integrity check circuit of a chip ID.
 */
export async function calculateAttestedIdCommitment(
  salts: {
    dg1Salt: bigint
    expiryDateSalt: bigint
    dg2HashSalt: bigint
    privateNullifierSalt: bigint
  },
  dg1: Uint8Array,
  portraitHash: Uint8Array,
): Promise<{ commitment: bigint; privateNullifier: bigint }> {
  const privateNullifier = await calculateTier2PrivateNullifier(dg1)
  const digest = calculateAttestedDigest(dg1, portraitHash)
  const commitment = await hashSaltDg1Dg2HashPrivateNullifier(
    salts,
    Binary.from(padDg1(dg1)),
    getExpiryDateFromDg1(dg1),
    await normalizeDg2Hash(Array.from(digest)),
    ATTESTED_DIGEST_HASH_TYPE,
    privateNullifier,
  )
  return { commitment: commitment.toBigInt(), privateNullifier }
}
