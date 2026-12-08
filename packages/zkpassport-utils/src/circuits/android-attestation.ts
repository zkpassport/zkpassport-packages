import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { poseidon2 } from "../merkle-tree"
import { packLeBytesAndHashPoseidon2 } from "./index"
import { isCircuitVersionAtLeast } from "./verification-method"

/**
 * From this circuit version on, the Android face match and attested ID circuits take the device's
 * state from its key attestation alone (locked bootloader, verified boot, hardware-backed key,
 * APK signer), and commit a hardware integrity anchor where older ones committed the Play
 * Integrity key hash.
 */
export const HARDWARE_ATTESTATION_CIRCUIT_VERSION = "0.24.0"

export function usesHardwareAttestation(circuitVersion?: string): boolean {
  return isCircuitVersionAtLeast(circuitVersion, HARDWARE_ATTESTATION_CIRCUIT_VERSION)
}

export const ANDROID_BOOT_KEY_ALLOWLIST_DEPTH = 8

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

/** Root of the allowlist tree over {@link ANDROID_VERIFIED_BOOT_KEYS} */
export const ANDROID_BOOT_KEY_ALLOWLIST_ROOT =
  "0x2674bb5d25d5c954efc814aab4fc9aa6418c1f534ee0b497b45253869027e1cd"

/** SHA-256 of the certificate the Play Store build of the Android app is signed with */
export const ANDROID_APP_SIGNING_DIGEST =
  "8a85672c53dd571202fb277a908fc6bc5ebadf4cad902606550c3f5e7862af02"

/** SHA-256 of the default debug keystore's certificate, which signs development builds */
export const ANDROID_DEBUG_APP_SIGNING_DIGEST =
  "fac61745dc0903786fb9ede62a962b399f7348f0bb6f899b8332667591033b9c"

/** What a production Android proof commits in its integrity anchor slot */
export const ANDROID_HARDWARE_INTEGRITY_ANCHOR =
  0x0b4acb99cf3cc360fb1b136c6bcec0834a1eb82eb9b3cf3af124118457935f44n

/** What an Android proof from a development build commits in its integrity anchor slot */
export const ANDROID_DEVELOPMENT_HARDWARE_INTEGRITY_ANCHOR =
  0x0621b31c7656538ef85da23172d39f6b541901280c51c2b3d5990fb0812deb8an

const toHex = (value: bigint) => `0x${value.toString(16).padStart(64, "0")}`
const fromHex = (hex: string) =>
  Uint8Array.from(hex.replace(/^0x/, "").match(/.{2}/g) ?? [], (byte) => parseInt(byte, 16))

export type BootKeyAllowlistInputs = {
  boot_key_allowlist_root: string
  boot_key_index: string
  boot_key_path: string[]
}

/**
 * The allowlist tree over a set of verified boot keys: each leaf is the packed Poseidon2 hash of
 * a key, sorted, zero padded.
 */
export async function buildBootKeyAllowlist(bootKeys: string[]) {
  const leaves = await Promise.all(bootKeys.map((key) => packLeBytesAndHashPoseidon2(fromHex(key))))
  if (leaves.length > 2 ** ANDROID_BOOT_KEY_ALLOWLIST_DEPTH) {
    throw new Error("Too many verified boot keys for the allowlist tree")
  }
  const layers: bigint[][] = [[...leaves].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))]
  const empty: bigint[] = [0n]
  for (let level = 0; level < ANDROID_BOOT_KEY_ALLOWLIST_DEPTH; level++) {
    const nodes = layers[level]
    const next: bigint[] = []
    for (let i = 0; i < nodes.length; i += 2) {
      next.push(await poseidon2([nodes[i], nodes[i + 1] ?? empty[level]]))
    }
    layers.push(next)
    empty.push(await poseidon2([empty[level], empty[level]]))
  }
  const root =
    layers[ANDROID_BOOT_KEY_ALLOWLIST_DEPTH][0] ?? empty[ANDROID_BOOT_KEY_ALLOWLIST_DEPTH]

  /**
   * The circuit inputs for a device's verified boot key. A key that is not on the list gets an
   * unused path: the circuit reads it only when the OS is user-installed, and then rejects it.
   */
  const getInputs = async (bootKey: Uint8Array): Promise<BootKeyAllowlistInputs> => {
    const index = layers[0].indexOf(await packLeBytesAndHashPoseidon2(bootKey))
    const siblings: bigint[] = []
    for (let level = 0, i = Math.max(index, 0); level < ANDROID_BOOT_KEY_ALLOWLIST_DEPTH; level++) {
      siblings.push(index < 0 ? 0n : (layers[level][i ^ 1] ?? empty[level]))
      i >>= 1
    }
    return {
      boot_key_allowlist_root: toHex(root),
      boot_key_index: toHex(BigInt(Math.max(index, 0))),
      boot_key_path: siblings.map(toHex),
    }
  }

  return { root: toHex(root), getInputs }
}

/** The circuit inputs for a device's verified boot key, against the accepted allowlist */
export async function getBootKeyAllowlistInputs(
  bootKey: Uint8Array,
): Promise<BootKeyAllowlistInputs> {
  const allowlist = await buildBootKeyAllowlist(ANDROID_VERIFIED_BOOT_KEYS.map(({ key }) => key))
  return allowlist.getInputs(bootKey)
}

/**
 * The integrity anchor the Android circuits commit: the boot key allowlist the device was checked
 * against and the digest of the certificate the APK is signed with.
 */
export async function getHardwareIntegrityAnchor(
  bootKeyAllowlistRoot: string | bigint,
  appSigningDigest: string | Uint8Array,
): Promise<bigint> {
  const digest = typeof appSigningDigest === "string" ? fromHex(appSigningDigest) : appSigningDigest
  return poseidon2HashAsync([
    BigInt(bootKeyAllowlistRoot),
    await packLeBytesAndHashPoseidon2(digest),
  ])
}
