import { circuitVersionToBytes32 } from "../registry"
import type { AddressCommittedInputs, FacematchCommittedInputs } from "../types"
import { ADDRESS_COMMITTED_INPUTS_LENGTH } from "../proof-of-address/layout"
import { outerTrailingInputs } from "./public-input-layout"

/** A capsule for an Aztec contract: the slot the contract reads it from and its fields as hex */
export type AztecCapsule = {
  slot: number
  fields: string[]
}

/** The capsules an Aztec contract's `verify_zkpassport_proof` reads for a proof */
export type AztecVerifierParameters = {
  capsules: AztecCapsule[]
}

/** Fields in the verification key of an outer circuit */
export const AZTEC_OUTER_VK_FIELDS = 115
/** Fields in an outer proof, without its public inputs */
export const AZTEC_OUTER_PROOF_FIELDS = 458
/** Bytes in a disclose subproof's mask, and in its disclosed bytes */
export const AZTEC_DISCLOSE_LENGTH = 90

/** The capsule slots ZKPassport's Aztec library reads, in the verifying contract's slots */
export const AZTEC_PROOF_CAPSULE_SLOT = 1
export const AZTEC_DISCLOSE_CAPSULE_SLOT = 2
export const AZTEC_SANCTIONS_CAPSULE_SLOT = 3
export const AZTEC_FACE_MATCH_CAPSULE_SLOT = 4
export const AZTEC_ATTESTED_ID_CAPSULE_SLOT = 5
export const AZTEC_ADDRESS_CAPSULE_SLOT = 6

const AZTEC_SUPPORTED_CIRCUITS_MAJOR = 0
const AZTEC_SUPPORTED_CIRCUITS_MINOR = 23

/** The circuits releases ZKPassport's Aztec library verifies: every patch of 0.23 */
export const AZTEC_SUPPORTED_CIRCUIT_VERSION = new RegExp(
  `^${AZTEC_SUPPORTED_CIRCUITS_MAJOR}\\.${AZTEC_SUPPORTED_CIRCUITS_MINOR}\\.\\d+$`,
)
/** `AZTEC_SUPPORTED_CIRCUIT_VERSION` for messages: "0.23.x" */
export const AZTEC_SUPPORTED_CIRCUIT_VERSION_LABEL = `${AZTEC_SUPPORTED_CIRCUITS_MAJOR}.${AZTEC_SUPPORTED_CIRCUITS_MINOR}.x`

/** Whether ZKPassport's Aztec library verifies proofs of the circuits release `version` */
export function isAztecSupportedCircuitVersion(version: string): boolean {
  return AZTEC_SUPPORTED_CIRCUIT_VERSION.test(version)
}

/**
 * Public inputs of a circuits 0.23.x `outer_count_<subproofs>` proof: 5, then a param commitment
 * per subproof after the first 3, then the trailing inputs, ending in the verification method.
 * With `attested`, of an `outer_attested_id_count_<subproofs>` proof, which commits every subproof:
 * its attested ID proof stands in for the chip's 3.
 */
export function getAztecOuterPublicInputCount(subproofs: number, attested = false): number {
  return 5 + (attested ? subproofs : subproofs - 3) + outerTrailingInputs(true).length
}

/**
 * The proof capsule of a circuits 0.23.x `outer_count_<subproofs>` proof, or with `attested` of an
 * `outer_attested_id_count_<subproofs>` proof: vk ‖ proof ‖ public inputs ‖ circuit version, the
 * version packed as the registry keys vks by it. The fields can be bare hex, as getProofData
 * returns a proof's fields.
 */
export function getAztecProofCapsule(
  parts: { vk: string[]; proof: string[]; publicInputs: string[]; version: string },
  subproofs: number,
  attested = false,
): string[] {
  if (!isAztecSupportedCircuitVersion(parts.version)) {
    throw new Error(
      `Circuits ${parts.version} proofs do not verify on Aztec: ZKPassport's Aztec library ` +
        `verifies circuits ${AZTEC_SUPPORTED_CIRCUIT_VERSION_LABEL}`,
    )
  }
  const publicInputCount = getAztecOuterPublicInputCount(subproofs, attested)
  const circuit = attested ? `outer_attested_id_count_${subproofs}` : `outer_count_${subproofs}`
  if (
    parts.vk.length !== AZTEC_OUTER_VK_FIELDS ||
    parts.proof.length !== AZTEC_OUTER_PROOF_FIELDS ||
    parts.publicInputs.length !== publicInputCount
  ) {
    throw new Error(
      `Outer proof shape mismatch: vk ${parts.vk.length}/${AZTEC_OUTER_VK_FIELDS}, ` +
        `proof ${parts.proof.length}/${AZTEC_OUTER_PROOF_FIELDS}, public inputs ` +
        `${parts.publicInputs.length}/${publicInputCount}, expected an ${circuit} ` +
        `proof of circuits ${AZTEC_SUPPORTED_CIRCUIT_VERSION_LABEL}`,
    )
  }
  return [
    ...[...parts.vk, ...parts.proof, ...parts.publicInputs].map(hexField),
    circuitVersionToBytes32(parts.version),
  ]
}

/** The disclose capsule: the disclose subproof's mask ‖ disclosed bytes, one field each */
export function getAztecDiscloseCapsule(
  discloseMask: number[],
  disclosedBytes: number[],
): string[] {
  if (
    discloseMask.length !== AZTEC_DISCLOSE_LENGTH ||
    disclosedBytes.length !== AZTEC_DISCLOSE_LENGTH
  ) {
    throw new Error(
      `Disclose payload shape mismatch: mask ${discloseMask.length}/${AZTEC_DISCLOSE_LENGTH}, ` +
        `bytes ${disclosedBytes.length}/${AZTEC_DISCLOSE_LENGTH}`,
    )
  }
  return [...discloseMask, ...disclosedBytes].map((value) => hexField(BigInt(value)))
}

/** The sanctions capsule: the sanctions root the proof was made against */
export function getAztecSanctionsCapsule(rootHash: string): string[] {
  return [hexField(rootHash)]
}

/**
 * The face match capsule: the face match's parameters in the order its proof commits them, one
 * field each: the root key leaf, the environment (1 for production, 0 for development), the app id
 * hash, the integrity public key hash, the mode (1 for regular, 2 for strict) and the revocation
 * root, 0 for a face match that commits none, as an iOS one. The hashes are read with `BigInt`, as
 * the SDK reads them to check the face match's commitment.
 */
export function getAztecFacematchCapsule(facematch: FacematchCommittedInputs): string[] {
  const environment = { development: 0n, production: 1n }[facematch.environment]
  const mode = { regular: 1n, strict: 2n }[facematch.mode]
  if (environment === undefined || mode === undefined) {
    throw new Error(
      `Unknown face match environment ${facematch.environment} or mode ${facematch.mode}`,
    )
  }
  return [
    BigInt(facematch.rootKeyLeaf),
    environment,
    BigInt(facematch.appIdHash),
    BigInt(facematch.integrityPubkeyHash),
    mode,
    BigInt(facematch.revocationRoot ?? 0),
  ].map(hexField)
}

/** The address capsule: the address proof's committed inputs, one byte per field */
export function getAztecAddressCapsule(address: AddressCommittedInputs): string[] {
  if (address.bytes.length !== ADDRESS_COMMITTED_INPUTS_LENGTH) {
    throw new Error(
      `Address committed inputs are ${address.bytes.length} bytes, not ${ADDRESS_COMMITTED_INPUTS_LENGTH}`,
    )
  }
  return address.bytes.map((byte) => {
    if (!Number.isInteger(byte) || byte < 0 || byte > 255) {
      throw new Error(`Not a byte in the address committed inputs: ${byte}`)
    }
    return hexField(BigInt(byte))
  })
}

// A field as 0x-prefixed 32-byte hex. A string is read as hex, with or without 0x, never as decimal.
function hexField(value: string | bigint): string {
  const hex = typeof value === "bigint" ? value.toString(16) : value.replace(/^0x/i, "")
  if (!/^[0-9a-f]{1,64}$/i.test(hex)) {
    throw new Error(`Not a 32-byte hex field: ${value}`)
  }
  return `0x${hex.toLowerCase().padStart(64, "0")}`
}
