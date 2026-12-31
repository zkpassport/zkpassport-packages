/**
 * Revoked passport signers (DSCs), end to end on a fork of Sepolia whose latest certificate root
 * revokes one of the DSCs that a ZKR CSCA issued:
 *
 *   SDK request() in dev mode → bridge → headless app proves a passport against the certificates
 *   packaged for that root → SDK verify() checks the root in the Certificate Registry
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  createPackagedCertificatesFile,
  getCscaForPassportAsync,
  type PackagedCertificatesFile,
} from "@zkpassport/utils"
import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { startTestEnv, type TestEnv } from "../src/test-env"

const REVOKED_SIGNER_PASSPORT = createMockPassport({ signature: "rsa-3072-sha384" })
const VALID_SIGNER_PASSPORT = createMockPassport({ signature: "rsa-2048-sha256" })

describe("revoked DSCs, end to end on a Sepolia fork", () => {
  let testEnv: TestEnv
  let certificates: PackagedCertificatesFile

  beforeAll(async () => {
    testEnv = await startTestEnv()
    certificates = await revokeSigner(testEnv)
    await testEnv.fork.registerCertificateRoot(certificates, testEnv.registry)
  }, 60_000)

  afterAll(() => testEnv?.stop())

  test("a passport whose DSC is revoked cannot be proven", async () => {
    const answer = testEnv.runHeadlessApp({
      passport: REVOKED_SIGNER_PASSPORT,
      query: (query) => query.disclose("nationality"),
      overrides: { certificates },
    })

    await expect(answer).rejects.toThrow("The DSC is revoked")
  }, 60_000)

  test("a passport whose DSC the same CSCA issued verifies", async () => {
    const app = await testEnv.runHeadlessApp({
      passport: VALID_SIGNER_PASSPORT,
      query: (query) => query.disclose("nationality"),
      overrides: { certificates },
    })

    const { proofs, result: queryResult } = app.request.result()!
    const verification = await testEnv.verify({
      proofs,
      queryResult,
      originalQuery: app.request.query,
    })
    expect(verification.verified).toBe(true)
  }, 180_000)
})

/** Sepolia's packaged certificates with the DSC of `REVOKED_SIGNER_PASSPORT` revoked */
async function revokeSigner({ registry }: TestEnv): Promise<PackagedCertificatesFile> {
  const published = await registry.getCertificates()
  const { masterlists = [], revocations = [] } = published.version === 1 ? published : {}
  const [revokedCsca, validCsca] = await Promise.all(
    [REVOKED_SIGNER_PASSPORT, VALID_SIGNER_PASSPORT].map((passport) =>
      getCscaForPassportAsync(passport.sod.certificate, published.certificates),
    ),
  )
  expect(revokedCsca!.fingerprint).toBe(validCsca!.fingerprint)

  return createPackagedCertificatesFile({
    timestamp: published.timestamp,
    certificates: published.certificates,
    masterlists,
    revocations: [
      ...revocations,
      {
        fingerprint: revokedCsca!.fingerprint!,
        serial: REVOKED_SIGNER_PASSPORT.sod.certificate.tbs.serialNumber.toHex(),
      },
    ],
  })
}
