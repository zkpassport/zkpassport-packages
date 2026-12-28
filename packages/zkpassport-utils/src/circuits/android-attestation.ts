import { poseidon2 } from "../merkle-tree"
import { fromHex } from "../utils"
import { packLeBytesAndHashPoseidon2 } from "./index"
import {
  ANDROID_REVOCATION_TREE_DEPTH,
  buildAttestationRevocationTree,
  type CircuitRevocationProof,
} from "./attested-id"

/**
 * The attestation revocation registry publishes one ordered tree for the Android circuits. A leaf
 * is Poseidon2(type, value), so a value of one type never stands for another.
 */
export const AndroidAttestationLeafType = {
  /** Serial number of an attestation certificate Google lists as revoked */
  REVOKED_SERIAL: 1n,
  /** Verified boot key accepted when the user installed the OS */
  VERIFIED_BOOT_KEY: 2n,
  /** Package name of an app with the certificate its production build is signed with */
  APP_SIGNER_PRODUCTION: 3n,
  /** Package name of an app with the certificate its development build is signed with */
  APP_SIGNER_DEVELOPMENT: 4n,
} as const

/** SHA-256 of the default debug keystore's certificate, which signs development builds */
export const ANDROID_DEBUG_APP_SIGNING_DIGEST =
  "fac61745dc0903786fb9ede62a962b399f7348f0bb6f899b8332667591033b9c"

export type AndroidAppSigner = { appId: string; digest: string | Uint8Array }

export type AndroidAttestationList = {
  revokedSerials: bigint[]
  verifiedBootKeys: (string | Uint8Array)[]
  appSigners: { production: AndroidAppSigner[]; development: AndroidAppSigner[] }
}

function digestHash(digest: string | Uint8Array) {
  const bytes = typeof digest === "string" ? fromHex(digest) : digest
  if (bytes.length !== 32) {
    throw new Error(`Expected a 32-byte digest, got ${bytes.length} bytes`)
  }
  return packLeBytesAndHashPoseidon2(bytes)
}

const digestLeaf = async (type: bigint, digest: string | Uint8Array) =>
  poseidon2([type, await digestHash(digest)])

const signerLeaf = async (type: bigint, { appId, digest }: AndroidAppSigner) =>
  poseidon2([
    type,
    await poseidon2([
      await packLeBytesAndHashPoseidon2(new TextEncoder().encode(appId)),
      await digestHash(digest),
    ]),
  ])

/** The leaves of the registry's tree, as they are published next to its root */
export async function getAndroidAttestationLeaves(list: AndroidAttestationList): Promise<bigint[]> {
  const { REVOKED_SERIAL, VERIFIED_BOOT_KEY, APP_SIGNER_PRODUCTION, APP_SIGNER_DEVELOPMENT } =
    AndroidAttestationLeafType
  const leaves = await Promise.all([
    ...list.revokedSerials.map((serial) => poseidon2([REVOKED_SERIAL, serial])),
    ...list.verifiedBootKeys.map((key) => digestLeaf(VERIFIED_BOOT_KEY, key)),
    ...list.appSigners.production.map((signer) => signerLeaf(APP_SIGNER_PRODUCTION, signer)),
    ...list.appSigners.development.map((signer) => signerLeaf(APP_SIGNER_DEVELOPMENT, signer)),
  ])
  return Array.from(new Set(leaves)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
}

export type AndroidAttestationTreeInputs = {
  revocation_root: string
  /** One per intermediate certificate, from the root down */
  revocation_proofs: CircuitRevocationProof[]
  app_signer_index: string
  app_signer_path: string[]
  boot_key_index: string
  boot_key_path: string[]
}

/** The registry's tree over its published leaves, and the inputs the Android circuits take */
export async function buildAndroidAttestationTree(leaves: bigint[]) {
  const tree = await buildAttestationRevocationTree(leaves)
  const position = (index: number) => ({
    index: `0x${Math.max(index, 0).toString(16).padStart(64, "0")}`,
    path:
      index < 0
        ? Array.from({ length: ANDROID_REVOCATION_TREE_DEPTH }, () => `0x${"0".repeat(64)}`)
        : tree.siblingPath(index),
  })

  /**
   * Throws when a certificate of the device's chain is revoked or the app's signing certificate
   * is not accepted for the environment. A boot key the tree does not hold gets an unused path:
   * the circuit reads it only when the OS is user-installed, and then rejects it.
   */
  const getCircuitInputs = async (device: {
    intermediateSerials: bigint[]
    appId: string
    appSigningDigest: Uint8Array
    environment: "production" | "development"
    verifiedBootKey: Uint8Array
  }): Promise<AndroidAttestationTreeInputs> => {
    const { REVOKED_SERIAL, VERIFIED_BOOT_KEY, APP_SIGNER_PRODUCTION, APP_SIGNER_DEVELOPMENT } =
      AndroidAttestationLeafType
    const revocationProofs: CircuitRevocationProof[] = []
    for (const serial of device.intermediateSerials) {
      const proof = tree.absence(await poseidon2([REVOKED_SERIAL, serial]))
      if (!proof) throw new Error(`Attestation certificate serial ${serial} is revoked`)
      revocationProofs.push(proof)
    }
    const signerIndex = tree.indexOf(
      await signerLeaf(
        device.environment === "production" ? APP_SIGNER_PRODUCTION : APP_SIGNER_DEVELOPMENT,
        { appId: device.appId, digest: device.appSigningDigest },
      ),
    )
    if (signerIndex < 0) {
      throw new Error(
        `App signing certificate is not accepted for ${device.appId} in ${device.environment}`,
      )
    }
    const signer = position(signerIndex)
    const bootKey = position(
      tree.indexOf(await digestLeaf(VERIFIED_BOOT_KEY, device.verifiedBootKey)),
    )
    return {
      revocation_root: tree.root,
      revocation_proofs: revocationProofs,
      app_signer_index: signer.index,
      app_signer_path: signer.path,
      boot_key_index: bootKey.index,
      boot_key_path: bootKey.path,
    }
  }

  return { root: tree.root, getCircuitInputs }
}
