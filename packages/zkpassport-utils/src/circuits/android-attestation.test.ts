import { describe, expect, test } from "bun:test"
import {
  ANDROID_APP_SIGNING_DIGEST,
  ANDROID_DEBUG_APP_SIGNING_DIGEST,
  ANDROID_VERIFIED_BOOT_KEYS,
  AndroidAttestationLeafType,
  buildAndroidAttestationTree,
  getAndroidAttestationLeaves,
  getAndroidAttestationList,
} from "./android-attestation"
import { ANDROID_REVOCATION_TREE_DEPTH } from "./attested-id"
import { packLeBytesAndHashPoseidon2 } from "./index"
import { poseidon2 } from "../merkle-tree"

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"))
const toHex = (value: bigint) => `0x${value.toString(16).padStart(64, "0")}`

async function rootFrom(leaf: bigint, index: string, path: string[]) {
  let node = leaf
  let i = Number(BigInt(index))
  for (const sibling of path) {
    node = await poseidon2(i & 1 ? [BigInt(sibling), node] : [node, BigInt(sibling)])
    i >>= 1
  }
  return toHex(node)
}

const digestLeaf = async (type: bigint, hex: string) =>
  poseidon2([type, await packLeBytesAndHashPoseidon2(bytes(hex))])

const REVOKED = [5n, 9n, 0xc35747a084470c3135aeefe2b8d40cd6n]
const device = {
  intermediateSerials: [7n, 1234567n],
  appSigningDigest: bytes(ANDROID_APP_SIGNING_DIGEST),
  environment: "production" as const,
  verifiedBootKey: bytes(ANDROID_VERIFIED_BOOT_KEYS[0].key),
}

describe("android attestation tree", () => {
  const build = async () =>
    buildAndroidAttestationTree(
      await getAndroidAttestationLeaves(getAndroidAttestationList(REVOKED)),
    )

  test("holds one leaf per revoked serial, boot key and app signer", async () => {
    const leaves = await getAndroidAttestationLeaves(getAndroidAttestationList(REVOKED))
    expect(leaves).toHaveLength(REVOKED.length + ANDROID_VERIFIED_BOOT_KEYS.length + 2)
    expect(leaves).toEqual([...leaves].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)))
  })

  test("proves the app signer and the boot key sit in the tree, each under its type", async () => {
    const tree = await build()
    const inputs = await tree.getCircuitInputs(device)
    expect(inputs.revocation_root).toEqual(tree.root)
    expect(inputs.app_signer_path).toHaveLength(ANDROID_REVOCATION_TREE_DEPTH)
    expect(
      await rootFrom(
        await digestLeaf(
          AndroidAttestationLeafType.APP_SIGNER_PRODUCTION,
          ANDROID_APP_SIGNING_DIGEST,
        ),
        inputs.app_signer_index,
        inputs.app_signer_path,
      ),
    ).toEqual(tree.root)
    expect(
      await rootFrom(
        await digestLeaf(
          AndroidAttestationLeafType.VERIFIED_BOOT_KEY,
          ANDROID_VERIFIED_BOOT_KEYS[0].key,
        ),
        inputs.boot_key_index,
        inputs.boot_key_path,
      ),
    ).toEqual(tree.root)
  })

  test("proves each certificate serial falls between two adjacent leaves", async () => {
    const tree = await build()
    const { revocation_proofs: proofs } = await tree.getCircuitInputs(device)
    expect(proofs).toHaveLength(device.intermediateSerials.length)
    for (const [i, { left, right }] of proofs.entries()) {
      const leaf = await poseidon2([
        AndroidAttestationLeafType.REVOKED_SERIAL,
        device.intermediateSerials[i],
      ])
      expect(BigInt(left.leaf) < leaf && leaf < BigInt(right.leaf)).toBe(true)
      expect(BigInt(right.leaf_index)).toEqual(BigInt(left.leaf_index) + 1n)
      expect(await rootFrom(BigInt(left.leaf), left.leaf_index, left.sibling_path)).toEqual(
        tree.root,
      )
      expect(await rootFrom(BigInt(right.leaf), right.leaf_index, right.sibling_path)).toEqual(
        tree.root,
      )
    }
  })

  test("refuses a chain with a revoked certificate", async () => {
    const tree = await build()
    await expect(
      tree.getCircuitInputs({ ...device, intermediateSerials: [7n, 9n] }),
    ).rejects.toThrow("serial 9 is revoked")
  })

  test("refuses a development build that claims production", async () => {
    const tree = await build()
    await expect(
      tree.getCircuitInputs({
        ...device,
        appSigningDigest: bytes(ANDROID_DEBUG_APP_SIGNING_DIGEST),
      }),
    ).rejects.toThrow("App signing certificate is not accepted for production")
    const inputs = await tree.getCircuitInputs({
      ...device,
      appSigningDigest: bytes(ANDROID_DEBUG_APP_SIGNING_DIGEST),
      environment: "development",
    })
    expect(inputs.revocation_root).toEqual(tree.root)
  })

  test("a boot key the tree does not hold gets a path that does not reach the root", async () => {
    const tree = await build()
    const unknown = "07".repeat(32)
    const inputs = await tree.getCircuitInputs({ ...device, verifiedBootKey: bytes(unknown) })
    expect(
      await rootFrom(
        await digestLeaf(AndroidAttestationLeafType.VERIFIED_BOOT_KEY, unknown),
        inputs.boot_key_index,
        inputs.boot_key_path,
      ),
    ).not.toEqual(tree.root)
  })

  test("a revoked serial does not stand for a boot key of the same value", async () => {
    const key = "00".repeat(31) + "05"
    const leaves = await getAndroidAttestationLeaves({
      revokedSerials: [],
      verifiedBootKeys: [key],
      appSigners: { production: [ANDROID_APP_SIGNING_DIGEST], development: [] },
    })
    const tree = await buildAndroidAttestationTree(leaves)
    const inputs = await tree.getCircuitInputs({ ...device, intermediateSerials: [5n] })
    expect(inputs.revocation_proofs).toHaveLength(1)
  })
})
