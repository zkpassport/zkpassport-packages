import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { Binary } from "../binary"
import {
  ECPublicKey,
  PackagedCertificate,
  PackagedCertificatesFile,
  PackagedCertificatesFileV1,
  IntermediateCertificateRevocation,
  RSAPublicKey,
  TwoLetterCode,
} from "../types"
import { assert, normaliseHex, packBeBytesIntoFields } from "../utils"
import { AsyncMerkleTree } from "./merkle"
import { AsyncIMT, poseidon2 } from "../merkle-tree"
import type { IMTMerkleProof } from "../merkle-tree/async-imt"
export { cidv0ToHex, hexToCidv0 } from "./cid"
export * from "./circuits"
export * from "./sanctions"

/**
 * Canonical height of the certificate merkle tree (in the Certificate Registry)
 */
export const CERTIFICATE_MERKLE_TREE_HEIGHT = 16 // Max leaves: 2^16 = 65536

/**
 * Canonical height of the revocation merkle tree (in the Certificate Registry)
 */
export const REVOCATION_MERKLE_TREE_HEIGHT = 14 // Max leaves: 2^14 = 16384

/**
 * Canonical height of the masterlist merkle tree (in the Certificate Registry)
 */
export const MASTERLIST_MERKLE_TREE_HEIGHT = 8 // Max leaves: 2^8 = 256

/**
 * Canonical zero leaf used to pad empty slots in every ordered Merkle tree maintained
 * by the registry (certificates, revocations, masterlists, circuits). The same value
 * is also hashed up the tree to derive the per-level zero values used as siblings for
 * missing children. Using this constant everywhere keeps roots reproducible: changing
 * it would change every canonical root.
 */
export const MERKLE_TREE_ZERO_VALUE = 0n

/**
 * Canonical hash algorithm identifiers for the certificate registry
 */
export const HASH_ALGORITHM_SHA1 = 1
export const HASH_ALGORITHM_SHA224 = 2
export const HASH_ALGORITHM_SHA256 = 3
export const HASH_ALGORITHM_SHA384 = 4
export const HASH_ALGORITHM_SHA512 = 5

/**
 * Canonical certificate type for CSCA (Country Signing Certificate Authority)
 */
export const CERT_TYPE_CSCA = 1

/**
 * Canonical certificate type for DSC (Document Signing Certificate)
 */
export const CERT_TYPE_DSC = 2

export const CERT_TYPE_UIDAI = 3

export const PACKAGED_CERT_TYPE_UIDAI = "uidai"

export function getCertificateType(cert: PackagedCertificate): number {
  if (cert.type === undefined) return CERT_TYPE_CSCA
  if (cert.type === PACKAGED_CERT_TYPE_UIDAI) return CERT_TYPE_UIDAI
  throw new Error(`Unknown packaged certificate type: ${cert.type}`)
}

export function isCscaCertificate(cert: PackagedCertificate): boolean {
  return getCertificateType(cert) === CERT_TYPE_CSCA
}

/**
 * @deprecated Used by the old registry
 * Canonical list of tags for packaged certificates
 * This is used to identify the publisher of the masterlist
 * this certificate is from
 */
export const PACKAGED_CERTIFICATE_TAGS = ["ICAO", "DE", "NL", "IT", "ES", "CH", "SE", "IN", "BD"]

/**
 * Certificate Registry ID
 * Used to identify the certificate registry in the root registry
 */
export const CERTIFICATE_REGISTRY_ID = 1

/**
 * Circuit Registry ID
 * Used to identify the circuit registry in the root registry
 */
export const CIRCUIT_REGISTRY_ID = 2

/**
 * Sanctions Registry ID
 * Used to identify the sanctions registry in the root registry
 */
export const SANCTIONS_REGISTRY_ID = 3

/**
 * Android Attestation Revocation Registry ID
 * Used to identify the registry of revoked Android attestation certificate serials in the root registry
 */
export const ATTESTATION_REVOCATION_REGISTRY_ID = 4

/**
 * @deprecated Use tagsArrayToBitsFlag instead
 * Convert an array of certificate tags to a bigint byte flag
 * Each tag position in PACKAGED_CERTIFICATE_TAGS represents a byte flag
 * ICAO is the LSB (least significant byte)
 * @param tags Array of certificate tags to convert to byte flag
 * @returns bigint representation of byte flags
 */
export function tagsArrayToByteFlag(tags: string[]): bigint {
  let byteFlag = 0n
  for (const tag of tags) {
    const index = PACKAGED_CERTIFICATE_TAGS.indexOf(tag)
    if (index === -1) {
      throw new Error(`Invalid tag: ${tag}`)
    }
    // Shift 0xFF (255) to the left by the byte position (8 bits per flag)
    byteFlag |= 0xffn << BigInt(index * 8)
  }
  return byteFlag
}

/**
 * @deprecated Use bitsFlagToTagsArray instead
 * Convert a byte flag to an array of certificate tags
 * @param byteFlag bigint representation of byte flags
 * @returns Array of certificate tags
 */
export function byteFlagToTagsArray(byteFlag: bigint): string[] {
  const tags: string[] = []
  for (let i = 0; i < PACKAGED_CERTIFICATE_TAGS.length; i++) {
    // Check if the respective byte is set (8 bits per flag)
    const mask = 0xffn << BigInt(i * 8)
    if ((byteFlag & mask) === mask) {
      tags.push(PACKAGED_CERTIFICATE_TAGS[i])
    }
  }
  return tags
}

export function tagsArrayToBitsFlag(tags: TwoLetterCode[], bitSize: number = 253): bigint[] {
  const possibleTags = Math.pow(26, 2)
  const numLimbs = Math.ceil(possibleTags / bitSize)
  const bitsFlags: bigint[] = Array(numLimbs).fill(0n)
  const START_INDEX = "A".charCodeAt(0)
  for (const tag of tags) {
    const bitIndex = (tag.charCodeAt(0) - START_INDEX) * 26 + tag.charCodeAt(1) - START_INDEX
    const limbIndex = Math.floor(bitIndex / bitSize)
    bitsFlags[limbIndex] |= 1n << BigInt(bitIndex % bitSize)
  }
  return bitsFlags
}

export function bitsFlagToTagsArray(bitsFlags: bigint[], bitSize: number = 253): TwoLetterCode[] {
  const possibleTags = Math.pow(26, 2)
  const numLimbs = Math.ceil(possibleTags / bitSize)
  const tags: TwoLetterCode[] = []
  const START_INDEX = "A".charCodeAt(0)
  for (let i = 0; i < numLimbs; i++) {
    for (let j = 0; j < bitSize; j++) {
      const bitIndex = i * bitSize + j
      const limbIndex = Math.floor(bitIndex / bitSize)
      if ((bitsFlags[limbIndex] & (1n << BigInt(bitIndex % bitSize))) === 0n) {
        continue
      }
      const firstLetter = String.fromCharCode(Math.floor(bitIndex / 26) + START_INDEX)
      const secondLetter = String.fromCharCode((bitIndex % 26) + START_INDEX)
      tags.push(`${firstLetter}${secondLetter}` as TwoLetterCode)
    }
  }
  return tags
}

/**
 * Get the canonical hash algorithm identifier for a hash algorithm string
 */
export function getHashAlgorithmIdentifier(hashAlgo: string): number {
  const hashAlgorithmMap: Record<string, number> = {
    "SHA-1": HASH_ALGORITHM_SHA1,
    "SHA-224": HASH_ALGORITHM_SHA224,
    "SHA-256": HASH_ALGORITHM_SHA256,
    "SHA-384": HASH_ALGORITHM_SHA384,
    "SHA-512": HASH_ALGORITHM_SHA512,
  }
  if (hashAlgorithmMap[hashAlgo] === undefined) {
    throw new Error(`Unsupported hash algorithm: ${hashAlgo}`)
  }
  return hashAlgorithmMap[hashAlgo]
}

/**
 * Canonically serialize an RSA or EC public key into bytes
 */
export function publicKeyToBytes(publicKey: ECPublicKey | RSAPublicKey): Uint8Array {
  if (publicKey.type === "RSA") {
    return Binary.from(publicKey.modulus).toUInt8Array()
  } else if (publicKey.type === "EC") {
    return Binary.from(publicKey.public_key_x)
      .concat(Binary.from(publicKey.public_key_y))
      .toUInt8Array()
  } else {
    throw new Error("Unsupported signature algorithm")
  }
}

/**
 * Canonically generate a leaf hash from a packaged certificate using Poseidon2
 * @param cert Packaged certificate to generate a leaf hash for
 * @param options Optional options for the leaf hash
 * @returns Leaf hash as a bigint
 */
export async function getCertificateLeafHash(
  cert: PackagedCertificate,
  options?: { tags?: TwoLetterCode[]; type?: number; version?: number },
): Promise<bigint> {
  // Leaf node hash calculation based on Packaged Certificates file format version
  const version = options?.version ?? 0
  assert(version === 0 || version === 1, `Unsupported Packaged Certificates version: ${version}`)
  // Convert tags to byte flags
  const tags = options?.tags
    ? tagsArrayToBitsFlag(options.tags)
    : cert?.tags
      ? tagsArrayToBitsFlag(cert.tags)
      : [0n, 0n, 0n]
  // Tags must be exactly 3 fields
  assert(tags.length === 3, `Tags must be exactly 3 fields`)
  // Certificate type
  const type = options?.type ?? getCertificateType(cert)
  assert(type >= 0 && type <= 255, `Certificate type must fit in a single byte: ${type}`)
  // Ensure country code is 3 characters
  assert(cert?.country?.length === 3, `Country code must be 3 characters: ${cert?.country}`)
  const publicKeyBytes = publicKeyToBytes(cert.public_key)

  // Version 0 leaf hash calculation
  if (version === 0) {
    // Return the version 0 canonical leaf hash of the certificate
    return poseidon2HashAsync([
      ...tags,
      BigInt(
        packBeBytesIntoFields(
          new Uint8Array([
            type,
            cert.country.charCodeAt(0),
            cert.country.charCodeAt(1),
            cert.country.charCodeAt(2),
          ]),
          31,
        )[0],
      ),
      ...packBeBytesIntoFields(publicKeyBytes, 31).map((hex) => BigInt(hex)),
    ])
  }

  // Version 1 leaf hash calculation
  else if (version === 1) {
    // Fingerprint (Poseidon2 hash of certificate DER bytes)
    assert(cert.fingerprint !== undefined, `Certificate fingerprint required`)
    const fingerprint = BigInt(cert.fingerprint!)
    // Certificate expiry (validity.not_after timestamp represented as 4 bytes / 32 bits)
    const expiry = new Uint8Array(4)
    expiry[0] = (cert.validity.not_after >> 24) & 0xff
    expiry[1] = (cert.validity.not_after >> 16) & 0xff
    expiry[2] = (cert.validity.not_after >> 8) & 0xff
    expiry[3] = cert.validity.not_after & 0xff
    // Return the version 1 canonical leaf hash of the certificate
    return poseidon2HashAsync([
      ...tags,
      BigInt(
        packBeBytesIntoFields(
          new Uint8Array([
            type,
            cert.country.charCodeAt(0),
            cert.country.charCodeAt(1),
            cert.country.charCodeAt(2),
            ...expiry,
          ]),
          31,
        )[0],
      ),
      fingerprint,
      ...packBeBytesIntoFields(publicKeyBytes, 31).map((hex) => BigInt(hex)),
    ])
  } else {
    throw new Error(`Unsupported Packaged Certificates version: ${version}`)
  }
}

/**
 * Canonically generate merkle tree leaf hashes from certificates
 * @param certs Array of packaged certificates
 * @returns Array of leaf hashes as bigints
 */
export async function getCertificateLeafHashes(
  certs: PackagedCertificate[],
  version: number = 0,
): Promise<bigint[]> {
  const leaves = await Promise.all(certs.map((c) => getCertificateLeafHash(c, { version })))
  leaves.sort((a, b) => (a > b ? 1 : a < b ? -1 : 0))
  return leaves
}

/**
 * Canonically build a merkle tree from certificates
 * @param certs Array of packaged certificates
 * @returns AsyncMerkleTree
 */
export async function buildMerkleTreeFromCerts(
  certs: PackagedCertificate[],
  version: number = 0,
): Promise<AsyncMerkleTree> {
  const leaves = await getCertificateLeafHashes(certs, version)
  const tree = new AsyncMerkleTree(CERTIFICATE_MERKLE_TREE_HEIGHT, 2)
  await tree.initialize(MERKLE_TREE_ZERO_VALUE, leaves)
  return tree
}

/**
 * Canonically generate a leaf hash for an intermediate certificate revocation.
 * The leaf is computed as `H(fingerprint, H(serial))` where:
 *  - `fingerprint` is the Poseidon2 fingerprint of the issuing CSCA
 *  - `serial` is the revoked DSC serial number, hex-encoded
 * @param rev Intermediate certificate revocation entry
 * @returns Leaf hash as a bigint
 */
export async function getRevocationLeafHash(
  rev: IntermediateCertificateRevocation,
): Promise<bigint> {
  assert(rev.fingerprint !== undefined, `Revocation fingerprint required`)
  assert(rev.serial !== undefined, `Revocation serial required`)
  assert(
    typeof rev.fingerprint === "string" && rev.fingerprint.startsWith("0x"),
    `Revocation fingerprint must be a 0x-prefixed hex string: ${rev.fingerprint}`,
  )
  assert(
    typeof rev.serial === "string" && rev.serial.startsWith("0x"),
    `Revocation serial must be a 0x-prefixed hex string: ${rev.serial}`,
  )
  const serialBytes = Binary.from(rev.serial).toUInt8Array()
  const serialHash = await poseidon2HashAsync(
    packBeBytesIntoFields(serialBytes, 31).map((hex) => BigInt(hex)),
  )
  return poseidon2HashAsync([BigInt(rev.fingerprint), serialHash])
}

/**
 * Canonically generate merkle tree leaf hashes from intermediate certificate revocations
 * @param revocations Array of intermediate certificate revocations
 * @returns Array of leaf hashes as bigints, sorted ascending
 */
export async function getRevocationLeafHashes(
  revocations: IntermediateCertificateRevocation[],
): Promise<bigint[]> {
  const leaves = await Promise.all(revocations.map((r) => getRevocationLeafHash(r)))
  leaves.sort((a, b) => (a > b ? 1 : a < b ? -1 : 0))
  return leaves
}

/**
 * Canonically build a merkle tree from intermediate certificate revocations
 * @param revocations Array of intermediate certificate revocations
 * @returns AsyncMerkleTree
 */
export async function buildMerkleTreeFromRevocations(
  revocations: IntermediateCertificateRevocation[],
): Promise<AsyncMerkleTree> {
  const leaves = await getRevocationLeafHashes(revocations)
  const tree = new AsyncMerkleTree(REVOCATION_MERKLE_TREE_HEIGHT, 2)
  await tree.initialize(MERKLE_TREE_ZERO_VALUE, leaves)
  return tree
}

/**
 * Exclusion (non-membership) proof against an ordered Merkle tree.
 *
 * The ordered tree commits to a strictly ascending sequence of committed leaves packed
 * left-to-right starting at index 0; every slot beyond the committed range is the
 * canonical zero leaf (the same `zeroValue` the tree was initialised with). To prove
 * that `targetLeaf` is NOT in the tree, the prover supplies inclusion proofs for the
 * two adjacent leaves that bracket the target:
 *
 *   `lowerProof.leaf < targetLeaf < upperProof.leaf`
 *   `upperProof.leafIndex - lowerProof.leafIndex === 1`
 *
 * Boundary cases are encoded as follows so that verification needs no out-of-band
 * knowledge of the total committed leaf count:
 *
 *  - `lowerProof === null`: `targetLeaf` sorts before every committed leaf.
 *    The verifier requires `upperProof.leafIndex === 0` and `targetLeaf < upperProof.leaf`,
 *    or `upperProof.leaf === 0`, which means the tree is empty.
 *
 *  - `upperProof.leaf === 0n`: `targetLeaf` sorts after every committed leaf.
 *    The verifier requires `upperProof.leafIndex === lowerProof.leafIndex + 1`
 *    (consecutive) and `lowerProof.leaf < targetLeaf`. Under the canonical
 *    left-to-right packing invariant, an empty slot at index `k+1` implies all
 *    slots `> k` are empty, so no committed leaf can equal `targetLeaf`.
 *
 * Soundness assumes the verified `root` belongs to a canonically-built ordered tree
 * (no zero gaps among committed leaves). `buildMerkleTreeFromRevocations` enforces
 * this by construction.
 */
export type OrderedMerkleExclusionProof = {
  /** Ordered Merkle tree root the exclusion is proven against (0x-prefixed 32-byte hex). */
  root: string
  /** Target leaf hash asserted to be absent from the tree. */
  targetLeaf: bigint
  /** Inclusion proof for the largest leaf strictly less than `targetLeaf`, or `null`
   * when `targetLeaf` sorts before every committed leaf. */
  lowerProof: IMTMerkleProof | null
  /** Inclusion proof for the leaf immediately after `lowerProof`. Either the smallest
   * committed leaf strictly greater than `targetLeaf` (interior case), or the canonical
   * zero leaf at the next padding slot (after-the-end case). When `lowerProof` is `null`,
   * this is the inclusion proof at index 0. Always present. */
  upperProof: IMTMerkleProof
}

/**
 * Build an {@link OrderedMerkleExclusionProof} for the canonical revocation tree.
 *
 * Returns `null` when `targetLeaf` is already a committed member — in an ordered tree
 * there is no strict bracket `lower < target < upper` around a value that equals one
 * of the leaves.
 *
 * The canonical `root` is identical to `buildMerkleTreeFromRevocations`.
 */
export async function buildRevocationExclusionProof(
  sortedLeaves: bigint[],
  targetLeaf: bigint,
): Promise<OrderedMerkleExclusionProof | null> {
  // The construction relies on (a) strictly ascending committed leaves and
  // (b) at least one free slot for the trailing zero sentinel.
  for (let i = 1; i < sortedLeaves.length; i++) {
    assert(
      sortedLeaves[i - 1] < sortedLeaves[i],
      `sortedLeaves must be strictly ascending; violation at index ${i}`,
    )
  }
  assert(
    sortedLeaves.length < 2 ** REVOCATION_MERKLE_TREE_HEIGHT,
    `tree is full; cannot append zero sentinel for after-the-end exclusion proofs`,
  )

  const tree = new AsyncIMT(poseidon2, REVOCATION_MERKLE_TREE_HEIGHT, 2)
  await tree.initialize(MERKLE_TREE_ZERO_VALUE, [...sortedLeaves])
  return createExclusionProof(tree, targetLeaf)
}

async function createExclusionProof(
  tree: AsyncIMT,
  targetLeaf: bigint,
): Promise<OrderedMerkleExclusionProof | null> {
  const leaves = tree.leaves as bigint[]
  // Membership ⇒ no exclusion proof can exist in an ordered tree.
  if (leaves.includes(targetLeaf)) return null

  // `createProof` only covers inserted leaves. The first padding slot already counts as zero,
  // so inserting a zero there makes it provable without changing the root.
  await tree.insert(MERKLE_TREE_ZERO_VALUE)
  const nextIdx = leaves.findIndex((leaf) => leaf > targetLeaf)
  const upperIdx = nextIdx === -1 ? leaves.length : nextIdx
  return {
    root: `0x${(tree.root as bigint).toString(16).padStart(64, "0")}`,
    targetLeaf,
    lowerProof: upperIdx === 0 ? null : tree.createProof(upperIdx - 1),
    upperProof: tree.createProof(upperIdx),
  }
}

/**
 * Verify an {@link OrderedMerkleExclusionProof} against the canonical revocation tree.
 *
 * Returns `true` iff every required structural and ordering constraint holds:
 *  - `targetLeaf` and every leaf and sibling are bigints in the BN254 scalar field.
 *  - `upperProof` is present, verifies (Poseidon2), its path leads to its `leafIndex`,
 *      and its root matches `proof.root`.
 *  - When `lowerProof === null` (left boundary):
 *      `upperProof.leafIndex === 0`,
 *      AND either `upperProof.leaf > targetLeaf` or
 *      `upperProof.leaf === 0n` (empty tree).
 *  - When `lowerProof !== null`:
 *      `lowerProof` verifies, its path leads to its `leafIndex`, root matches,
 *      `lowerProof.leaf !== 0n` (must be a real committed leaf, not zero padding),
 *      `lowerProof.leaf < targetLeaf`,
 *      `upperProof.leafIndex - lowerProof.leafIndex === 1`,
 *      AND either `upperProof.leaf > targetLeaf` (interior case) or
 *      `upperProof.leaf === 0n` (after-the-end case; canonical zero padding).
 *
 * Soundness assumes `proof.root` came from a canonically-built ordered tree.
 */
export async function verifyRevocationExclusionProof(
  proof: OrderedMerkleExclusionProof,
): Promise<boolean> {
  const { root, targetLeaf, lowerProof, upperProof } = proof

  // Poseidon2 reduces its inputs, so a value outside the field would hash like a committed
  // leaf but compare differently.
  const placeValues = [upperProof, lowerProof].flatMap((p) => (p ? [p.leaf, ...p.siblings] : []))
  if (![targetLeaf, ...placeValues.flat()].every(isFieldElement)) return false

  const proofRootMatches = (p: IMTMerkleProof) =>
    `0x${(p.root as bigint).toString(16).padStart(64, "0")}` === root

  // Upper is always required.
  if (!proofRootMatches(upperProof)) return false
  if (!pathLeadsToLeafIndex(upperProof)) return false
  if (!(await AsyncIMT.verifyProof(upperProof, poseidon2))) return false
  const upperLeaf = upperProof.leaf as bigint

  if (lowerProof === null) {
    // Left boundary: upper anchored at index 0 with target < upper.leaf, or an empty tree.
    if (upperProof.leafIndex !== 0) return false
    if (upperLeaf === MERKLE_TREE_ZERO_VALUE) return true
    return upperLeaf > targetLeaf
  }

  // Both proofs supplied. Lower must verify, share the root, and be a real
  // (non-zero) committed leaf strictly less than the target.
  if (!proofRootMatches(lowerProof)) return false
  if (!pathLeadsToLeafIndex(lowerProof)) return false
  if (!(await AsyncIMT.verifyProof(lowerProof, poseidon2))) return false
  const lowerLeaf = lowerProof.leaf as bigint
  if (lowerLeaf === MERKLE_TREE_ZERO_VALUE) return false
  if (!(lowerLeaf < targetLeaf)) return false

  // Lower and upper must be at consecutive slots.
  if (upperProof.leafIndex - lowerProof.leafIndex !== 1) return false

  // Either the interior case (strict upper bound) or the after-the-end case
  // (next slot is the canonical zero padding).
  if (upperLeaf === MERKLE_TREE_ZERO_VALUE) return true
  return upperLeaf > targetLeaf
}

function isFieldElement(value: unknown): boolean {
  return typeof value === "bigint" && value >= 0n && value < BN254_FIELD_MODULUS
}

/**
 * Whether a proof's path starts at the bottom of the revocation tree, at its `leafIndex`.
 * `AsyncIMT.verifyProof` follows the path alone, so the index needs its own check.
 */
function pathLeadsToLeafIndex({ leafIndex, siblings, pathIndices }: IMTMerkleProof): boolean {
  if (siblings.length !== REVOCATION_MERKLE_TREE_HEIGHT) return false
  if (pathIndices.length !== REVOCATION_MERKLE_TREE_HEIGHT) return false
  const index = pathIndices.reduce((sum, position, level) => sum + position * 2 ** level, 0)
  return index === leafIndex && pathIndices.every((position) => position === 0 || position === 1)
}

/**
 * Canonically build a merkle tree from masterlist file hashes.
 * Each masterlist entry is a Poseidon2 hash.
 * @param masterlists Array of masterlist file hashes (as hex strings or bigint-compatible strings)
 * @returns AsyncMerkleTree
 */
export async function buildMerkleTreeFromMasterlists(
  masterlists: string[],
): Promise<AsyncMerkleTree> {
  const leaves = masterlists.map((h) => BigInt(h))
  leaves.sort((a, b) => (a > b ? 1 : a < b ? -1 : 0))
  const tree = new AsyncMerkleTree(MASTERLIST_MERKLE_TREE_HEIGHT, 2)
  await tree.initialize(MERKLE_TREE_ZERO_VALUE, leaves)
  return tree
}

/**
 * BN254 (alt_bn128) scalar field modulus. Every Poseidon2 input/output (including every
 * canonical Merkle root in this module) MUST be strictly less than this value, otherwise
 * the in-circuit reduction silently wraps the value mod p.
 */
export const BN254_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n

/**
 * Strictly parse a Merkle root supplied as a `0x`-prefixed hex string and validate that
 * it lies in the BN254 scalar field. Used at the public boundary of root-combining
 * helpers so callers cannot pass a non-canonical encoding (missing prefix, oversized,
 * non-hex characters) or a value that would silently wrap mod p inside Poseidon2.
 *
 * Accepted: `string` matching `^0x[0-9a-fA-F]{1,64}$` whose numeric value is in
 * `[0, BN254_FIELD_MODULUS)`.
 *
 * Throws on anything else.
 */
export function parseMerkleRoot(label: string, value: string): bigint {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) {
    throw new Error(`${label} must be a 0x-prefixed hex string of at most 64 hex chars: ${value}`)
  }
  const bn = BigInt(value)
  if (bn >= BN254_FIELD_MODULUS) {
    throw new Error(`${label} must be in [0, BN254_FIELD_MODULUS): ${bn}`)
  }
  return bn
}

/**
 * Calculate the certificate root (version 1)
 *
 * Combines the certificate tree, revocation tree, and masterlist tree merkle roots into a state root,
 * which is then hashed with the schema version and timestamp to get the certificate root:
 *
 *   certificate_root = H(packed(schema_version | timestamp), state_root)
 *   state_root       = H(certificate_tree_root, revocation_tree_root, masterlist_tree_root)
 *
 * `schema_version` is encoded as 2 big-endian bytes and `timestamp` as 4 big-endian bytes,
 * concatenated and packed into a single 31-byte field. H is Poseidon2.
 *
 * Each root MUST be a `0x`-prefixed hex string in the BN254 scalar field. Any other
 * encoding (missing prefix, non-hex characters, > 64 hex chars, or a value `>= p`)
 * throws via {@link parseMerkleRoot}.
 *
 * @returns An object with both the canonical `certificateRoot` and the intermediate
 *          `stateRoot`, each as a 0x-prefixed 32-byte hex string.
 */
async function calculateCertificateRootV1(args: {
  schemaVersion: number
  timestamp: number
  certificateRoot: string
  revocationRoot: string
  masterlistRoot: string
}): Promise<{ certificateRoot: string; stateRoot: string }> {
  const { schemaVersion, timestamp, certificateRoot, revocationRoot, masterlistRoot } = args
  assert(
    Number.isInteger(schemaVersion) && schemaVersion >= 0 && schemaVersion <= 0xffff,
    `Schema version must be an integer that fits in 2 bytes: ${schemaVersion}`,
  )
  assert(
    Number.isInteger(timestamp) && timestamp >= 0 && timestamp <= 0xffffffff,
    `Timestamp must be an integer that fits in 4 bytes: ${timestamp}`,
  )

  const certBn = parseMerkleRoot("certificateRoot", certificateRoot)
  const revBn = parseMerkleRoot("revocationRoot", revocationRoot)
  const mlBn = parseMerkleRoot("masterlistRoot", masterlistRoot)

  const stateRootBn = await poseidon2HashAsync([certBn, revBn, mlBn])

  const meta = new Uint8Array([
    (schemaVersion >>> 8) & 0xff,
    schemaVersion & 0xff,
    (timestamp >>> 24) & 0xff,
    (timestamp >>> 16) & 0xff,
    (timestamp >>> 8) & 0xff,
    timestamp & 0xff,
  ])
  const packedMeta = BigInt(packBeBytesIntoFields(meta, 31)[0])

  const certRootBn = await poseidon2HashAsync([packedMeta, stateRootBn])
  return {
    certificateRoot: `0x${certRootBn.toString(16).padStart(64, "0")}`,
    stateRoot: `0x${stateRootBn.toString(16).padStart(64, "0")}`,
  }
}

/**
 * Calculate the canonical certificate root from a packaged certificates file.
 *
 * Version 0 (legacy): the certificate root is simply the certificate merkle tree root.
 * Revocations and masterlists are not part of the v0 schema. Returned as-is for backward
 * compatibility with previously published v0 root files.
 *
 * Version 1: the composite root (state_root) binds the certificate, revocation, and masterlist
 * merkle trees together with the schema version and timestamp. See `calculateCertificateRootV1`.
 *   certificate_root = H(packed(schema_version | timestamp), state_root)
 *   state_root       = H(certificate_tree_root, revocation_tree_root, masterlist_tree_root)
 * `schema_version` is encoded as 2 big-endian bytes and `timestamp` as 4 big-endian bytes,
 * concatenated and packed into a single 31-byte field. H is Poseidon2.
 *
 * If `version` is not set on the input it defaults to 0.
 *
 * @param packagedCerts Packaged certificates file
 * @returns Certificate root used in the Certificate Registry, as a 0x-prefixed 32-byte hex string
 */
export async function calculatePackagedCertificatesRoot(
  packagedCerts: PackagedCertificatesFile,
): Promise<string> {
  // Default to v0 if `version` is not set on the input.
  const schemaVersion = packagedCerts.version ?? 0
  const certTree = await buildMerkleTreeFromCerts(packagedCerts.certificates, schemaVersion)

  // Version 0: certificate root is just the certificate Merkle tree root (legacy behaviour).
  // Revocations and masterlists are not part of the v0 schema.
  if (schemaVersion === 0) {
    return certTree.root
  }
  // Version 1: the composite root (state_root) binds the certificate, revocation, and masterlist
  // merkle trees together with the schema version and timestamp. See `calculateCertificateRootV1`.
  //   certificate_root = H(packed(schema_version | timestamp), state_root)
  //   state_root       = H(certificate_tree_root, revocation_tree_root, masterlist_tree_root)
  // `schema_version` is encoded as 2 big-endian bytes and `timestamp` as 4 big-endian bytes,
  // concatenated and packed into a single 31-byte field. H is Poseidon2.
  else if (schemaVersion === 1) {
    const v1 = packagedCerts as PackagedCertificatesFileV1
    const revTree = await buildMerkleTreeFromRevocations(v1.revocations ?? [])
    const mlTree = await buildMerkleTreeFromMasterlists(v1.masterlists ?? [])
    const { certificateRoot } = await calculateCertificateRootV1({
      schemaVersion,
      timestamp: v1.timestamp,
      certificateRoot: certTree.root,
      revocationRoot: revTree.root,
      masterlistRoot: mlTree.root,
    })
    return certificateRoot
  } else {
    throw new Error(`Unsupported Packaged Certificates schema version: ${schemaVersion}`)
  }
}

/**
 * Calculate the canonical v1 state root from a packaged certificates file.
 *
 *   state_root = H(certificate_tree_root, revocation_tree_root, masterlist_tree_root)
 *
 * Unlike {@link calculatePackagedCertificatesRoot}, this is independent of the file's
 * `timestamp` and `schema_version`, so it stays stable across re-publishes that contain
 * the same set of certificates, revocations, and masterlists.
 *
 * Only supported for schema version 1 (v0 has no concept of a state root).
 *
 * @param packagedCerts Packaged certificates file (must be v1)
 * @returns State root as a 0x-prefixed 32-byte hex string
 */
export async function calculatePackagedCertificatesStateRoot(
  packagedCerts: PackagedCertificatesFile,
): Promise<string> {
  const schemaVersion = packagedCerts.version ?? 0
  if (schemaVersion !== 1) {
    throw new Error(
      `calculatePackagedCertificatesStateRoot only supports schema version 1, got ${schemaVersion}`,
    )
  }
  const v1 = packagedCerts as PackagedCertificatesFileV1
  const certTree = await buildMerkleTreeFromCerts(v1.certificates, schemaVersion)
  const revTree = await buildMerkleTreeFromRevocations(v1.revocations ?? [])
  const mlTree = await buildMerkleTreeFromMasterlists(v1.masterlists ?? [])

  const certBn = parseMerkleRoot("certificateRoot", certTree.root)
  const revBn = parseMerkleRoot("revocationRoot", revTree.root)
  const mlBn = parseMerkleRoot("masterlistRoot", mlTree.root)

  const stateRootBn = await poseidon2HashAsync([certBn, revBn, mlBn])
  return `0x${stateRootBn.toString(16).padStart(64, "0")}`
}

/**
 * Get a certificate's Merkle proof from the tree stored in a packaged certificates file,
 * which is much faster than rebuilding the tree. The proof is only returned if it leads
 * to the file's root, the same check the certificate circuit makes.
 * @param revocationRoot Revocation tree root of the same file
 * @param masterlistRoot Masterlist tree root of the same file
 * @returns The Merkle proof, or null if the stored tree cannot be used
 */
export async function getCertificateMerkleProofFromFile(
  packagedCerts: PackagedCertificatesFileV1,
  leaf: bigint,
  revocationRoot: string,
  masterlistRoot: string,
): Promise<{ root: string; index: number; path: string[] } | null> {
  const layers = packagedCerts.certificates_serialised
  if (layers?.length !== CERTIFICATE_MERKLE_TREE_HEIGHT + 1) return null
  try {
    const tree = await AsyncIMT.fromSerialized(poseidon2, layers)
    const index = tree.indexOf(leaf)
    if (index === -1) return null
    const proof = tree.createProof(index)
    if (!(await AsyncIMT.verifyProof(proof, poseidon2))) return null
    const certificateTreeRoot = normaliseHex(BigInt(proof.root))
    const { certificateRoot: registryRoot } = await calculateCertificateRootV1({
      schemaVersion: packagedCerts.version,
      timestamp: packagedCerts.timestamp,
      certificateRoot: certificateTreeRoot,
      revocationRoot,
      masterlistRoot,
    })
    if (BigInt(registryRoot) !== BigInt(packagedCerts.root)) return null
    return {
      root: certificateTreeRoot,
      index,
      path: proof.siblings.flat().map((node) => normaliseHex(BigInt(node))),
    }
  } catch {
    // A stored tree that cannot be parsed is treated like a missing one
    return null
  }
}

/**
 * Prove that a certificate is not on the revocation list of a packaged certificates file. Uses
 * the tree stored in the file, which is much faster than rebuilding it, if the proof from it
 * leads to the file's root.
 * @param certificate The certificate's CSCA fingerprint and serial number
 * @param masterlistRoot Masterlist tree root of the same file
 * @returns The exclusion proof, or null if the certificate is revoked
 */
export async function getRevocationExclusionProofFromFile(
  packagedCerts: PackagedCertificatesFileV1,
  certificate: IntermediateCertificateRevocation,
  masterlistRoot: string,
): Promise<OrderedMerkleExclusionProof | null> {
  const targetLeaf = await getRevocationLeafHash(certificate)

  const storedProof = await createStoredExclusionProof(packagedCerts, targetLeaf, masterlistRoot)
  if (storedProof) return storedProof

  const leaves = await getRevocationLeafHashes(packagedCerts.revocations ?? [])
  return buildRevocationExclusionProof(leaves, targetLeaf)
}

async function createStoredExclusionProof(
  packagedCerts: PackagedCertificatesFileV1,
  targetLeaf: bigint,
  masterlistRoot: string,
): Promise<OrderedMerkleExclusionProof | null> {
  const certificateTreeRoot =
    packagedCerts.certificates_serialised?.[CERTIFICATE_MERKLE_TREE_HEIGHT]?.[0]
  const layers = packagedCerts.revocations_serialised
  if (!certificateTreeRoot || layers?.length !== REVOCATION_MERKLE_TREE_HEIGHT + 1) return null
  try {
    const tree = await AsyncIMT.fromSerialized(poseidon2, layers)
    const proof = await createExclusionProof(tree, targetLeaf)
    if (!proof || !(await verifyRevocationExclusionProof(proof))) return null
    const { certificateRoot: registryRoot } = await calculateCertificateRootV1({
      schemaVersion: packagedCerts.version,
      timestamp: packagedCerts.timestamp,
      certificateRoot: certificateTreeRoot,
      revocationRoot: proof.root,
      masterlistRoot,
    })
    return BigInt(registryRoot) === BigInt(packagedCerts.root) ? proof : null
  } catch {
    // A stored tree that cannot be used is treated like a missing one
    return null
  }
}

/**
 * Input for {@link createPackagedCertificatesFile}.
 */
export type CreatePackagedCertificatesFileInput = {
  // Timestamp when the package was created and the certificates were validated (Unix seconds)
  timestamp: number
  // Certificates to include in the certificate Merkle tree
  certificates: PackagedCertificate[]
  // Masterlist file hashes (Poseidon2 hashes of the upstream masterlist files)
  masterlists: string[]
  // Intermediate (DSC) certificate revocations. Defaults to `[]` when omitted.
  revocations?: IntermediateCertificateRevocation[]
  // Previous root hash, if any (used for chaining published roots)
  previous_root?: string
  // Environment label (omit for production)
  environment?: string
}

/**
 * Factory that produces a {@link PackagedCertificatesFileV1} from the inputs
 * required to build it.
 *
 * @param input Inputs required to build the file. See {@link CreatePackagedCertificatesFileInput}.
 * @returns A packaged certificates file.
 */
export async function createPackagedCertificatesFile(
  input: CreatePackagedCertificatesFileInput,
): Promise<PackagedCertificatesFileV1> {
  assert(Array.isArray(input.certificates), "certificates must be an array")
  assert(Array.isArray(input.masterlists), "masterlists must be an array")
  assert(
    input.revocations === undefined || Array.isArray(input.revocations),
    "revocations must be an array when provided",
  )
  assert(
    input.timestamp >= 0 && input.timestamp <= 0xffffffff,
    `Timestamp must fit in 4 bytes: ${input.timestamp}`,
  )
  const schemaVersion = 1
  const revocations = input.revocations ?? []

  const certTree = await buildMerkleTreeFromCerts(input.certificates, schemaVersion)
  const revTree = await buildMerkleTreeFromRevocations(revocations)
  const mlTree = await buildMerkleTreeFromMasterlists(input.masterlists)

  const { certificateRoot: root } = await calculateCertificateRootV1({
    schemaVersion,
    timestamp: input.timestamp,
    certificateRoot: certTree.root,
    revocationRoot: revTree.root,
    masterlistRoot: mlTree.root,
  })

  const file: PackagedCertificatesFileV1 = {
    version: 1,
    timestamp: input.timestamp,
    ...(input.environment !== undefined && { environment: input.environment }),
    root,
    ...(input.previous_root !== undefined && { previous_root: input.previous_root }),
    certificates: input.certificates,
    certificates_serialised: certTree.serialize(),
    ...(input.revocations !== undefined && { revocations }),
    ...(input.revocations !== undefined && { revocations_serialised: revTree.serialize() }),
    masterlists: input.masterlists,
  }
  return file
}
