import { describe, expect, test } from "bun:test"
import {
  ANDROID_DEBUG_APP_SIGNING_DIGEST,
  AndroidAttestationLeafType,
  buildAndroidAttestationTree,
  getAndroidAttestationLeaves,
} from "./android-attestation"
import { ANDROID_REVOCATION_TREE_DEPTH } from "./attested-id"
import { packLeBytesAndHashPoseidon2 } from "./index"
import { poseidon2 } from "../merkle-tree"
import { BN254_FIELD_MODULUS } from "../registry"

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
const APP_SIGNING_DIGEST = "8a".repeat(32)
const APP_ID = "app.zkpassport.zkpassport"
const signer = (digest: string, appId = APP_ID) => ({ appId, digest })
const signerLeaf = async (type: bigint, appId: string, hex: string) =>
  poseidon2([
    type,
    await poseidon2([
      await packLeBytesAndHashPoseidon2(new TextEncoder().encode(appId)),
      await packLeBytesAndHashPoseidon2(bytes(hex)),
    ]),
  ])
const BOOT_KEY = "b0".repeat(32)
const device = {
  intermediateSerials: [7n, 1234567n],
  appId: APP_ID,
  appSigningDigest: bytes(APP_SIGNING_DIGEST),
  environment: "production" as const,
  verifiedBootKey: bytes(BOOT_KEY),
}

describe("android attestation tree", () => {
  const build = async () =>
    buildAndroidAttestationTree(
      await getAndroidAttestationLeaves({
        revokedSerials: REVOKED,
        verifiedBootKeys: [BOOT_KEY],
        appSigners: {
          production: [signer(APP_SIGNING_DIGEST), signer("c1".repeat(32), "com.client.app")],
          development: [signer(ANDROID_DEBUG_APP_SIGNING_DIGEST)],
        },
      }),
    )

  test("proves the app signer and the boot key sit in the tree, each under its type", async () => {
    const tree = await build()
    const inputs = await tree.getCircuitInputs(device)
    expect(inputs.revocation_root).toEqual(tree.root)
    expect(inputs.app_signer_path).toHaveLength(ANDROID_REVOCATION_TREE_DEPTH)
    expect(
      await rootFrom(
        await signerLeaf(
          AndroidAttestationLeafType.APP_SIGNER_PRODUCTION,
          APP_ID,
          APP_SIGNING_DIGEST,
        ),
        inputs.app_signer_index,
        inputs.app_signer_path,
      ),
    ).toEqual(tree.root)
    expect(
      await rootFrom(
        await digestLeaf(AndroidAttestationLeafType.VERIFIED_BOOT_KEY, BOOT_KEY),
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

  test("proves a serial absent whose leaf falls above every other leaf", async () => {
    const leaves = await getAndroidAttestationLeaves({
      revokedSerials: REVOKED,
      verifiedBootKeys: [],
      appSigners: { production: [signer(APP_SIGNING_DIGEST)], development: [] },
    })
    const serial = 13n
    const leaf = await poseidon2([AndroidAttestationLeafType.REVOKED_SERIAL, serial])
    expect(leaf).toBeGreaterThan(leaves[leaves.length - 1])

    const tree = await buildAndroidAttestationTree(leaves)
    const inputs = await tree.getCircuitInputs({ ...device, intermediateSerials: [serial] })
    const [{ left, right }] = inputs.revocation_proofs
    expect(BigInt(left.leaf)).toEqual(leaves[leaves.length - 1])
    expect(BigInt(right.leaf)).toEqual(BN254_FIELD_MODULUS - 1n)
    expect(await rootFrom(BigInt(right.leaf), right.leaf_index, right.sibling_path)).toEqual(
      tree.root,
    )
  })

  test("refuses to list a digest that is not 32 bytes of hex", async () => {
    const leaves = (digest: string) =>
      getAndroidAttestationLeaves({
        revokedSerials: [],
        verifiedBootKeys: [digest],
        appSigners: { production: [], development: [] },
      })
    expect(await leaves(`0x${BOOT_KEY.toUpperCase()}`)).toEqual(await leaves(BOOT_KEY))

    const withColons = BOOT_KEY.match(/../g)!.join(":")
    for (const digest of [withColons, BOOT_KEY.slice(2), "zz".repeat(32), ""]) {
      await expect(leaves(digest)).rejects.toThrow(/Invalid hex string|Expected a 32-byte digest/)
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
    ).rejects.toThrow("is not accepted for app.zkpassport.zkpassport in production")
    const inputs = await tree.getCircuitInputs({
      ...device,
      appSigningDigest: bytes(ANDROID_DEBUG_APP_SIGNING_DIGEST),
      environment: "development",
    })
    expect(inputs.revocation_root).toEqual(tree.root)
  })

  test("refuses another app's listed certificate under our package name", async () => {
    const tree = await build()
    const client = { ...device, appSigningDigest: bytes("c1".repeat(32)) }
    await expect(tree.getCircuitInputs(client)).rejects.toThrow("is not accepted")
    const inputs = await tree.getCircuitInputs({ ...client, appId: "com.client.app" })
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
      appSigners: { production: [signer(APP_SIGNING_DIGEST)], development: [] },
    })
    const tree = await buildAndroidAttestationTree(leaves)
    const inputs = await tree.getCircuitInputs({ ...device, intermediateSerials: [5n] })
    expect(inputs.revocation_proofs).toHaveLength(1)
  })
})
