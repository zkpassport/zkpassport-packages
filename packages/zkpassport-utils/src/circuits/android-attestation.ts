import { poseidon2 } from "../merkle-tree"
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
  /** Certificate a production build of the app is signed with */
  APP_SIGNER_PRODUCTION: 3n,
  /** Certificate a development build of the app is signed with */
  APP_SIGNER_DEVELOPMENT: 4n,
} as const

/**
 * Verified boot keys of the operating systems accepted when the user installed the OS: the
 * fingerprints GrapheneOS publishes at https://grapheneos.org/articles/attestation-compatibility-guide.
 * A device that booted its manufacturer's OS needs no entry.
 */
export const ANDROID_VERIFIED_BOOT_KEYS: { device: string; key: string }[] = [
  { device: "Pixel 10a", key: "d8f879d10419eddc9fcda6280718be763f6bf12299e1f72df3ea8ad8a8eb7f80" },
  {
    device: "Pixel 10 Pro Fold",
    key: "55a2d44103e56d5ec65496399c417987ba77730e6488fc60ba058d09fc3caee3",
  },
  {
    device: "Pixel 10 Pro XL",
    key: "141d7fc32af7958a416f2661b37cf6f27bfb376fb5ce616aeaa27a82c7a04f74",
  },
  {
    device: "Pixel 10 Pro",
    key: "4e8ee8f717754052198ca6d2d3aaa232e2461b4293c0d6f297e519cc778de093",
  },
  { device: "Pixel 10", key: "3f7415ea26f5df5b14ea6d153256071a7a1af9ce7b0970b7311cc463c7ea02c7" },
  { device: "Pixel 9a", key: "0508de44ee00bfb49ece32c418af1896391abde0f05b64f41bc9a2dfb589445b" },
  {
    device: "Pixel 9 Pro Fold",
    key: "af4d2c6e62be0fec54f0271b9776ff061dd8392d9f51cf6ab1551d346679e24c",
  },
  {
    device: "Pixel 9 Pro XL",
    key: "55d3c2323db91bb91f20d38d015e85112d038f6b6b5738fe352c1a80dba57023",
  },
  {
    device: "Pixel 9 Pro",
    key: "f729cab861da1b83fdfab402fc9480758f2ae78ee0b61c1f2137dd1ab7076e86",
  },
  { device: "Pixel 9", key: "9e6a8f3e0d761a780179f93acd5721ba1ab7c8c537c7761073c0a754b0e932de" },
  { device: "Pixel 8a", key: "096b8bd6d44527a24ac1564b308839f67e78202185cbff9cfdcb10e63250bc5e" },
  {
    device: "Pixel 8 Pro",
    key: "896db2d09d84e1d6bb747002b8a114950b946e5825772a9d48ba7eb01d118c1c",
  },
  { device: "Pixel 8", key: "cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233" },
  { device: "Pixel Fold", key: "ee0c9dfef6f55a878538b0dbf7e78e3bc3f1a13c8c44839b095fe26dd5fe2842" },
  {
    device: "Pixel Tablet",
    key: "94df136e6c6aa08dc26580af46f36419b5f9baf46039db076f5295b91aaff230",
  },
  { device: "Pixel 7a", key: "508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4" },
  {
    device: "Pixel 7 Pro",
    key: "bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f",
  },
  { device: "Pixel 7", key: "3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1" },
  { device: "Pixel 6a", key: "08c860350a9600692d10c8512f7b8e80707757468e8fbfeea2a870c0a83d6031" },
  {
    device: "Pixel 6 Pro",
    key: "439b76524d94c40652ce1bf0d8243773c634d2f99ba3160d8d02aa5e29ff925c",
  },
  { device: "Pixel 6", key: "f0a890375d1405e62ebfd87e8d3f475f948ef031bbf9ddd516d5f600a23677e8" },
]

/** SHA-256 of the certificate the Play Store build of the Android app is signed with */
export const ANDROID_APP_SIGNING_DIGEST =
  "8a85672c53dd571202fb277a908fc6bc5ebadf4cad902606550c3f5e7862af02"

/** SHA-256 of the default debug keystore's certificate, which signs development builds */
export const ANDROID_DEBUG_APP_SIGNING_DIGEST =
  "fac61745dc0903786fb9ede62a962b399f7348f0bb6f899b8332667591033b9c"

const fromHex = (hex: string) =>
  Uint8Array.from(hex.replace(/^0x/, "").match(/.{2}/g) ?? [], (byte) => parseInt(byte, 16))

export type AndroidAttestationList = {
  revokedSerials: bigint[]
  verifiedBootKeys: (string | Uint8Array)[]
  appSigners: { production: (string | Uint8Array)[]; development: (string | Uint8Array)[] }
}

/** The list the registry's tree is built from, given the serials Google lists as revoked */
export function getAndroidAttestationList(revokedSerials: bigint[]): AndroidAttestationList {
  return {
    revokedSerials,
    verifiedBootKeys: ANDROID_VERIFIED_BOOT_KEYS.map(({ key }) => key),
    appSigners: {
      production: [ANDROID_APP_SIGNING_DIGEST],
      development: [ANDROID_DEBUG_APP_SIGNING_DIGEST],
    },
  }
}

const digestLeaf = async (type: bigint, digest: string | Uint8Array) =>
  poseidon2([
    type,
    await packLeBytesAndHashPoseidon2(typeof digest === "string" ? fromHex(digest) : digest),
  ])

/** The leaves of the registry's tree, as they are published next to its root */
export async function getAndroidAttestationLeaves(list: AndroidAttestationList): Promise<bigint[]> {
  const { REVOKED_SERIAL, VERIFIED_BOOT_KEY, APP_SIGNER_PRODUCTION, APP_SIGNER_DEVELOPMENT } =
    AndroidAttestationLeafType
  const leaves = await Promise.all([
    ...list.revokedSerials.map((serial) => poseidon2([REVOKED_SERIAL, serial])),
    ...list.verifiedBootKeys.map((key) => digestLeaf(VERIFIED_BOOT_KEY, key)),
    ...list.appSigners.production.map((digest) => digestLeaf(APP_SIGNER_PRODUCTION, digest)),
    ...list.appSigners.development.map((digest) => digestLeaf(APP_SIGNER_DEVELOPMENT, digest)),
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
      await digestLeaf(
        device.environment === "production" ? APP_SIGNER_PRODUCTION : APP_SIGNER_DEVELOPMENT,
        device.appSigningDigest,
      ),
    )
    if (signerIndex < 0) {
      throw new Error(`App signing certificate is not accepted for ${device.environment}`)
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
