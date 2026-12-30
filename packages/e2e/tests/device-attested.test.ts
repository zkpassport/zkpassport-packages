/**
 * Proofs that rest on the phone's device attestation, end to end on a fork of Sepolia: an ID read
 * by camera (tier 2), a face match, and an address the phone attests, from the ID itself, typed
 * by the user (tier 3) or read from a second ID matched to the face.
 *
 *   SDK request() → bridge → headless app attests with the test App Attest or Android root of
 *   @zkpassport/utils/mock-attestations and proves → SDK verify() accepting test attestations
 *
 * Circuits have had addresses since 0.24.0, so these tests are skipped on earlier ones.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  type AllowedVerificationMethod,
  type ProofMode,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"
import {
  getMockAndroidAttestationLeaves,
  MOCK_ANDROID_CHAIN,
} from "@zkpassport/utils/mock-attestations"
import { encodeAddress } from "@zkpassport/utils/proof-of-address"
import type { HeadlessApp } from "../src/headless-app"
import { circuitsHave, startTestEnv, type TestEnv } from "../src/test-env"
import { createMockCameraReadId, createMockPassportWithAddress } from "../src/utils"

const CHIP_BASE = [
  "sig_check_dsc_tbs_700_rsa_pkcs_2048_sha256",
  "sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256",
  "data_check_integrity_sa_sha256_dg_sha256",
]

const TYPED_ADDRESS = {
  address: encodeAddress({ source: "typed", lines: ["RUE DE RIVOLI 1", "75001 PARIS"] }),
  location: {
    latitude: 48.86,
    longitude: 2.34,
    accuracyMeters: 50,
    timestamp: Math.floor(Date.now() / 1000),
  },
}

async function verifyAttested(
  testEnv: TestEnv,
  app: HeadlessApp,
  allowed: {
    allowedVerificationMethods?: AllowedVerificationMethod[]
    allowedAddressVerificationMethods?: AllowedVerificationMethod[]
  },
) {
  const { proofs, result: queryResult } = app.request.result()!
  return testEnv.verify({
    proofs,
    queryResult,
    originalQuery: app.request.query,
    ...allowed,
  })
}

describe.skipIf(!(await circuitsHave("address_attested_ios")))(
  "device-attested proofs, end to end on a Sepolia fork",
  () => {
    let testEnv: TestEnv

    beforeAll(async () => {
      testEnv = await startTestEnv()
    }, 60_000)

    afterAll(() => testEnv?.stop())

    const modes: ProofMode[] = ["fast", "compressed"]

    for (const mode of modes) {
      const outer = (fast: string[], compressed: string) => (mode === "fast" ? fast : [compressed])

      test(`in ${mode} mode, a camera-read ID discloses its own address (tier 2)`, async () => {
        const passport = createMockCameraReadId()
        const app = await testEnv.runHeadlessApp({
          passport,
          query: (query) => query.disclose("address"),
          mode,
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer(
            ["attested_id_ios", "address_attested_ios", "disclose_bytes"],
            "outer_attested_id_count_3",
          ),
        )
        expect(app.request.result()!.result.address).toEqual({
          disclose: { result: passport.address!.address.text },
          verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
          source: "document",
          holderLink: "same_document",
        })
        const tier2 = [VerificationTier.DEVICE_ATTESTED]
        const verification = await verifyAttested(testEnv, app, {
          allowedVerificationMethods: tier2,
          allowedAddressVerificationMethods: tier2,
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
        expect(verification.verificationMethod).toBe(VerificationMethod.ATTESTED_CAPTURE_IOS)
      }, 600_000)

      test(`in ${mode} mode, a chip ID discloses the address the user typed (tier 3)`, async () => {
        const app = await testEnv.runHeadlessApp({
          passport: createMockPassportWithAddress(),
          query: (query) => query.disclose("address"),
          mode,
          overrides: { selfDeclaredAddress: TYPED_ADDRESS },
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer([...CHIP_BASE, "address_attested_ios", "disclose_bytes"], "outer_count_5"),
        )
        expect(app.request.result()!.result.address).toEqual({
          disclose: { result: TYPED_ADDRESS.address.text },
          verificationMethod: VerificationMethod.SELF_DECLARED_IOS,
          source: "self_declared",
          holderLink: "same_document",
          location: TYPED_ADDRESS.location,
        })
        const verification = await verifyAttested(testEnv, app, {
          allowedAddressVerificationMethods: [VerificationTier.SELF_DECLARED],
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
      }, 600_000)

      test(`in ${mode} mode, a chip ID discloses a second ID's address, matched to its face`, async () => {
        const addressDocument = createMockCameraReadId({
          documentNumber: "ZP3333333",
          portrait: "e2e second document portrait",
          address: "KONIGSALLEE 9\n40212 DUSSELDORF",
        })
        const app = await testEnv.runHeadlessApp({
          passport: createMockPassportWithAddress(),
          query: (query) => query.disclose("address"),
          mode,
          overrides: { addressDocument },
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer([...CHIP_BASE, "address_attested_ios", "disclose_bytes"], "outer_count_5"),
        )
        expect(app.request.result()!.result.address).toEqual({
          disclose: { result: addressDocument.address!.address.text },
          verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
          source: "document",
          holderLink: "face_match",
        })
        const verification = await verifyAttested(testEnv, app, {
          allowedAddressVerificationMethods: [VerificationTier.DEVICE_ATTESTED],
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
      }, 600_000)

      test(`in ${mode} mode, a chip ID's holder passes a strict face match`, async () => {
        const app = await testEnv.runHeadlessApp({
          passport: createMockPassportWithAddress(),
          query: (query) => query.facematch("strict"),
          mode,
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer([...CHIP_BASE, "facematch_ios", "disclose_bytes"], "outer_count_5"),
        )
        expect(app.request.result()!.result.facematch).toEqual({ mode: "strict", passed: true })
        const verification = await verifyAttested(testEnv, app, {})
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
      }, 600_000)
    }
  },
)

const ANDROID_ADDRESS = `address_attested_android_${MOCK_ANDROID_CHAIN}`

describe.skipIf(!(await circuitsHave(ANDROID_ADDRESS)))(
  "Android device-attested proofs, end to end on a Sepolia fork",
  () => {
    let testEnv: TestEnv

    beforeAll(async () => {
      testEnv = await startTestEnv()
      await testEnv.fork.registerAndroidAttestationRoot(
        await getMockAndroidAttestationLeaves(),
        testEnv.registry,
      )
    }, 60_000)

    afterAll(() => testEnv?.stop())

    const modes: ProofMode[] = ["fast", "compressed"]

    for (const mode of modes) {
      const outer = (fast: string[], compressed: string) => (mode === "fast" ? fast : [compressed])

      test(`in ${mode} mode, a camera-read ID discloses its own address (tier 2)`, async () => {
        const passport = createMockCameraReadId({ platform: "android" })
        const app = await testEnv.runHeadlessApp({
          passport,
          query: (query) => query.disclose("address"),
          mode,
          overrides: { platform: "android" },
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer(
            [`attested_id_android_${MOCK_ANDROID_CHAIN}`, ANDROID_ADDRESS, "disclose_bytes"],
            "outer_attested_id_count_3",
          ),
        )
        expect(app.request.result()!.result.address).toEqual({
          disclose: { result: passport.address!.address.text },
          verificationMethod: VerificationMethod.ATTESTED_CAPTURE_ANDROID,
          source: "document",
          holderLink: "same_document",
        })
        const tier2 = [VerificationTier.DEVICE_ATTESTED]
        const allowed = {
          allowedVerificationMethods: tier2,
          allowedAddressVerificationMethods: tier2,
        }
        const verification = await verifyAttested(testEnv, app, allowed)
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
        expect(verification.verificationMethod).toBe(VerificationMethod.ATTESTED_CAPTURE_ANDROID)

        // The ID's attestation and the address's were both checked against that root
        await testEnv.fork.setAndroidAttestationRootRevoked(true, testEnv.registry)
        const revoked = await verifyAttested(testEnv, app, allowed)
        await testEnv.fork.setAndroidAttestationRootRevoked(false, testEnv.registry)
        expect(revoked.verified).toBe(false)
        expect(revoked.queryResultErrors?.attested_id?.revocation).toBeDefined()
        expect(revoked.queryResultErrors?.address?.revocation).toBeDefined()
      }, 600_000)

      test(`in ${mode} mode, a chip ID discloses the address the user typed and passes a strict face match`, async () => {
        const app = await testEnv.runHeadlessApp({
          passport: createMockPassportWithAddress(),
          query: (query) => query.disclose("address").facematch("strict"),
          mode,
          overrides: { selfDeclaredAddress: TYPED_ADDRESS, platform: "android" },
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(
          outer(
            [
              ...CHIP_BASE,
              `facematch_android_${MOCK_ANDROID_CHAIN}`,
              ANDROID_ADDRESS,
              "disclose_bytes",
            ],
            "outer_count_6",
          ),
        )
        const { result } = app.request.result()!
        expect(result.facematch).toEqual({ mode: "strict", passed: true })
        expect(result.address?.verificationMethod).toBe(VerificationMethod.SELF_DECLARED_ANDROID)
        const verification = await verifyAttested(testEnv, app, {
          allowedAddressVerificationMethods: [VerificationTier.SELF_DECLARED],
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
      }, 600_000)
    }
  },
)
