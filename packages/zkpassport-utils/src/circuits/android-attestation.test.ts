import { describe, expect, test } from "bun:test"
import {
  ANDROID_APP_SIGNING_DIGEST,
  ANDROID_BOOT_KEY_ALLOWLIST_DEPTH,
  ANDROID_BOOT_KEY_ALLOWLIST_ROOT,
  ANDROID_DEBUG_APP_SIGNING_DIGEST,
  ANDROID_DEVELOPMENT_HARDWARE_INTEGRITY_ANCHOR,
  ANDROID_HARDWARE_INTEGRITY_ANCHOR,
  ANDROID_VERIFIED_BOOT_KEYS,
  buildBootKeyAllowlist,
  getBootKeyAllowlistInputs,
  getHardwareIntegrityAnchor,
  usesHardwareAttestation,
} from "./android-attestation"
import { packLeBytesAndHashPoseidon2 } from "./index"
import { getAndroidIntegrityAnchor, GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH } from "./facematch"
import { poseidon2 } from "../merkle-tree"

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"))

async function rootFromInputs(bootKey: Uint8Array) {
  const inputs = await getBootKeyAllowlistInputs(bootKey)
  let node = await packLeBytesAndHashPoseidon2(bootKey)
  let index = Number(BigInt(inputs.boot_key_index))
  for (const sibling of inputs.boot_key_path) {
    node = await poseidon2(index & 1 ? [BigInt(sibling), node] : [node, BigInt(sibling)])
    index >>= 1
  }
  return { inputs, root: `0x${node.toString(16).padStart(64, "0")}` }
}

describe("android boot key allowlist", () => {
  test("the pinned root is the tree over the published keys", async () => {
    const { root } = await buildBootKeyAllowlist(ANDROID_VERIFIED_BOOT_KEYS.map(({ key }) => key))
    expect(root).toEqual(ANDROID_BOOT_KEY_ALLOWLIST_ROOT)
  })

  test("every published key has a path to the root", async () => {
    for (const { key } of ANDROID_VERIFIED_BOOT_KEYS) {
      const { inputs, root } = await rootFromInputs(bytes(key))
      expect(inputs.boot_key_path).toHaveLength(ANDROID_BOOT_KEY_ALLOWLIST_DEPTH)
      expect(inputs.boot_key_allowlist_root).toEqual(ANDROID_BOOT_KEY_ALLOWLIST_ROOT)
      expect(root).toEqual(ANDROID_BOOT_KEY_ALLOWLIST_ROOT)
    }
  })

  test("a key that is not published has no path to the root", async () => {
    const { inputs, root } = await rootFromInputs(new Uint8Array(32).fill(7))
    expect(inputs.boot_key_allowlist_root).toEqual(ANDROID_BOOT_KEY_ALLOWLIST_ROOT)
    expect(root).not.toEqual(ANDROID_BOOT_KEY_ALLOWLIST_ROOT)
  })
})

describe("android integrity anchor", () => {
  test("the pinned anchors are over the allowlist root and each signing certificate", async () => {
    expect(
      await getHardwareIntegrityAnchor(ANDROID_BOOT_KEY_ALLOWLIST_ROOT, ANDROID_APP_SIGNING_DIGEST),
    ).toEqual(ANDROID_HARDWARE_INTEGRITY_ANCHOR)
    expect(
      await getHardwareIntegrityAnchor(
        ANDROID_BOOT_KEY_ALLOWLIST_ROOT,
        ANDROID_DEBUG_APP_SIGNING_DIGEST,
      ),
    ).toEqual(ANDROID_DEVELOPMENT_HARDWARE_INTEGRITY_ANCHOR)
  })

  test("a proof of circuits before 0.24.0 commits the Play Integrity key hash", () => {
    expect(usesHardwareAttestation("0.23.0")).toBe(false)
    expect(usesHardwareAttestation(undefined)).toBe(false)
    expect(getAndroidIntegrityAnchor("0.23.0")).toEqual(GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH)
  })

  test("a proof of circuits from 0.24.0 commits the anchor of its build", () => {
    expect(usesHardwareAttestation("0.24.0")).toBe(true)
    expect(getAndroidIntegrityAnchor("0.24.0")).toEqual(ANDROID_HARDWARE_INTEGRITY_ANCHOR)
    expect(getAndroidIntegrityAnchor("0.24.1", "development")).toEqual(
      ANDROID_DEVELOPMENT_HARDWARE_INTEGRITY_ANCHOR,
    )
  })
})
