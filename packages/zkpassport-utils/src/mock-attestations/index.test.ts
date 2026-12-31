import { describe, expect, test } from "bun:test"
import { p384 } from "@noble/curves/nist.js"
import { sha256, sha384 } from "@noble/hashes/sha2.js"
import {
  buildAndroidAttestationTree,
  GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH,
  packLeBytesAndHashPoseidon2,
  TEST_ANDROID_ROOT_KEY_HASH,
  TEST_APP_ATTEST_ROOT_KEY_HASH,
} from "../circuits"
import { AttestationType } from "../types"
import {
  attestOnAndroid,
  attestOnIos,
  getFaceMatchClientData,
  getMockAndroidAttestationLeaves,
} from "."

const ZKPASSPORT_IOS_APP_ID_HASH =
  "0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b"
const ZKPASSPORT_ANDROID_APP_ID_HASH =
  "0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d"

const CLIENT_DATA = getFaceMatchClientData({
  mode: 2,
  digest: sha256(new TextEncoder().encode("portrait")),
  attestationType: AttestationType.FACE_MATCH,
})

const hashToHex = async (bytes: number[]) =>
  `0x${(await packLeBytesAndHashPoseidon2(Uint8Array.from(bytes))).toString(16).padStart(64, "0")}`

const unpad = (bytes: unknown) => {
  const array = bytes as number[]
  let end = array.length
  while (end > 0 && array[end - 1] === 0) {
    end--
  }
  return Uint8Array.from(array.slice(0, end))
}

describe("attestOnIos", () => {
  test("chains to the test App Attest root under the ZKPassport iOS app", async () => {
    const { inputs, anchors } = await attestOnIos(CLIENT_DATA, 169)
    const rootKey = inputs.root_key as number[]

    expect(await hashToHex([1, ...rootKey])).toBe(TEST_APP_ATTEST_ROOT_KEY_HASH)
    expect(anchors).toEqual({
      rootKeyLeaf: TEST_APP_ATTEST_ROOT_KEY_HASH,
      environment: "production",
      appIdHash: ZKPASSPORT_IOS_APP_ID_HASH,
      integrityPubkeyHash: "0x0",
      revocationRoot: "0x0",
    })
    expect(
      p384.verify(
        Uint8Array.from(inputs.intermediate_sig as number[]),
        sha384(unpad(inputs.intermediate_tbs)),
        Uint8Array.from([4, ...rootKey]),
        { prehash: false },
      ),
    ).toBe(true)
  })

  test("refuses client data longer than the circuit takes", async () => {
    expect(attestOnIos(CLIENT_DATA, CLIENT_DATA.length - 1)).rejects.toThrow()
  })
})

describe("attestOnAndroid", () => {
  test("chains to the test key attestation root under the ZKPassport Android app", async () => {
    const { inputs, anchors } = await attestOnAndroid(CLIENT_DATA, 169, {
      currentDate: 1_765_000_000,
    })
    const rootKey = inputs.root_key as number[]

    expect(await hashToHex([2, ...rootKey])).toBe(TEST_ANDROID_ROOT_KEY_HASH)
    expect(anchors).toEqual({
      rootKeyLeaf: TEST_ANDROID_ROOT_KEY_HASH,
      environment: "production",
      appIdHash: ZKPASSPORT_ANDROID_APP_ID_HASH,
      integrityPubkeyHash: `0x${GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH.toString(16).padStart(64, "0")}`,
      revocationRoot: (await buildAndroidAttestationTree(await getMockAndroidAttestationLeaves()))
        .root,
    })
    expect(inputs.revocation_root).toBe(anchors.revocationRoot)
    expect(
      p384.verify(
        Uint8Array.from(inputs.intermediate_1_sig as number[]),
        sha384(unpad(inputs.intermediate_1_tbs)),
        Uint8Array.from([4, ...rootKey]),
        { prehash: false },
      ),
    ).toBe(true)
  })
})
