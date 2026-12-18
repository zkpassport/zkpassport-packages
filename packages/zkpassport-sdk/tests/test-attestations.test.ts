import { describe, expect, test } from "bun:test"
import {
  TEST_ANDROID_ROOT_KEY_HASH,
  TEST_APP_ATTEST_ROOT_KEY_HASH,
  TEST_PLAY_INTEGRITY_PUBKEY_HASH,
  type AttestedIdCommittedInputs,
  type FacematchCommittedInputs,
} from "@zkpassport/utils"
import {
  GENUINE_ATTESTATION_ROOTS,
  getAttestationRoots,
  PublicInputChecker,
} from "../src/public-input-checker"

const TEST_ROOTS = getAttestationRoots(true)

const IOS_ATTESTED_ID: AttestedIdCommittedInputs = {
  rootKeyLeaf: TEST_APP_ATTEST_ROOT_KEY_HASH,
  environment: "production",
  appIdHash: "0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b",
  integrityPubkeyHash: "0x0",
  mode: "strict",
}

const ANDROID_ATTESTED_ID: AttestedIdCommittedInputs = {
  rootKeyLeaf: TEST_ANDROID_ROOT_KEY_HASH,
  environment: "production",
  appIdHash: "0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d",
  integrityPubkeyHash: TEST_PLAY_INTEGRITY_PUBKEY_HASH,
  mode: "strict",
}

describe("test attestation roots", () => {
  test("are not among the roots a verifier accepts outside dev mode", () => {
    expect(getAttestationRoots(false)).toBe(GENUINE_ATTESTATION_ROOTS)
    expect(GENUINE_ATTESTATION_ROOTS.ios).not.toContain(TEST_APP_ATTEST_ROOT_KEY_HASH)
    expect(GENUINE_ATTESTATION_ROOTS.android).not.toContain(TEST_ANDROID_ROOT_KEY_HASH)
    expect(GENUINE_ATTESTATION_ROOTS.playIntegrity).not.toContain(
      BigInt(TEST_PLAY_INTEGRITY_PUBKEY_HASH),
    )
  })

  test("add to the genuine roots in dev mode", () => {
    expect(TEST_ROOTS.ios).toEqual([
      ...GENUINE_ATTESTATION_ROOTS.ios,
      TEST_APP_ATTEST_ROOT_KEY_HASH,
    ])
    expect(TEST_ROOTS.android).toEqual([
      ...GENUINE_ATTESTATION_ROOTS.android,
      TEST_ANDROID_ROOT_KEY_HASH,
    ])
  })
})

describe("an attested ID made with a test root", () => {
  test("is refused with the genuine roots", () => {
    expect(PublicInputChecker.checkAttestedIdParameters(IOS_ATTESTED_ID, false).isCorrect).toBe(
      false,
    )
    expect(PublicInputChecker.checkAttestedIdParameters(ANDROID_ATTESTED_ID, true).isCorrect).toBe(
      false,
    )
  })

  test("is accepted with the test roots, on its own platform only", () => {
    expect(
      PublicInputChecker.checkAttestedIdParameters(IOS_ATTESTED_ID, false, TEST_ROOTS).isCorrect,
    ).toBe(true)
    expect(
      PublicInputChecker.checkAttestedIdParameters(ANDROID_ATTESTED_ID, true, TEST_ROOTS).isCorrect,
    ).toBe(true)
    expect(
      PublicInputChecker.checkAttestedIdParameters(IOS_ATTESTED_ID, true, TEST_ROOTS).isCorrect,
    ).toBe(false)
  })
})

describe("a face match made with the test App Attest root", () => {
  const facematch: FacematchCommittedInputs = { ...IOS_ATTESTED_ID, mode: "strict" }
  const query = { facematch: { mode: "strict" as const } }
  const result = { facematch: { mode: "strict" as const, passed: true } }

  test("is refused with the genuine roots", async () => {
    const { isCorrect, queryResultErrors } = await PublicInputChecker.checkFacematchPublicInputs(
      query,
      result,
      facematch,
    )
    expect(isCorrect).toBe(false)
    expect(queryResultErrors.facematch?.eq?.received).toBe(TEST_APP_ATTEST_ROOT_KEY_HASH)
  })

  test("is accepted with the test roots", async () => {
    const { isCorrect } = await PublicInputChecker.checkFacematchPublicInputs(
      query,
      result,
      facematch,
      true,
      undefined,
      undefined,
      true,
      TEST_ROOTS,
    )
    expect(isCorrect).toBe(true)
  })
})
