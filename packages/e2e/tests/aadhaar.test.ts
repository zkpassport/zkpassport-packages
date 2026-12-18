/**
 * An Aadhaar's address, end to end on a fork of Sepolia:
 *
 *   a certificate root that adds a UIDAI test key to Sepolia's certificates is registered on the
 *   fork → SDK request() for the address → bridge → headless app proves the Aadhaar QR, a strict
 *   face match attested with the test App Attest root, and the address the QR signs → SDK verify()
 *
 * No circuits release has the address circuits yet, so these tests run only on packaged circuits
 * that do (LOCAL_CIRCUITS_DIR).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  type PackagedCertificatesFile,
  type ProofMode,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"
import { createPackagedCertificatesFile } from "@zkpassport/utils/registry"
import { localCircuitsHave } from "../src/packaged-circuits"
import { startTestEnv, type TestEnv } from "../src/test-env"
import { createMockAadhaar } from "../src/utils"

describe.skipIf(!localCircuitsHave("address_aadhaar"))(
  "an Aadhaar's address, end to end on a Sepolia fork",
  () => {
    let testEnv: TestEnv
    let certificates: PackagedCertificatesFile
    const { passport, uidaiCertificate } = createMockAadhaar()

    beforeAll(async () => {
      testEnv = await startTestEnv()
      const sepolia = await testEnv.registry.getCertificates()
      certificates = await createPackagedCertificatesFile({
        timestamp: Math.floor(Date.now() / 1000),
        certificates: [...sepolia.certificates, uidaiCertificate],
        masterlists: sepolia.version === 1 ? sepolia.masterlists : [],
        ...(sepolia.version === 1 && { revocations: sepolia.revocations }),
      })
      await testEnv.fork.registerCertificateRoot(certificates, testEnv.registry)
    }, 120_000)

    afterAll(() => testEnv?.stop())

    const modes: { mode: ProofMode; proofs: string[] }[] = [
      {
        mode: "fast",
        proofs: ["aadhaar_id", "facematch_ios", "address_aadhaar", "disclose_bytes"],
      },
      { mode: "compressed", proofs: ["outer_aadhaar_count_4"] },
    ]

    for (const { mode, proofs: expectedProofs } of modes) {
      test(`in ${mode} mode, the address the QR signs is disclosed with a face match`, async () => {
        const app = await testEnv.runHeadlessApp({
          passport,
          query: (query) => query.disclose("address"),
          mode,
          overrides: { certificates },
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(expectedProofs)
        const { proofs, result: queryResult } = app.request.result()!
        expect(queryResult.address).toEqual({
          disclose: { result: passport.address!.address.text },
          verificationMethod: VerificationMethod.UIDAI_AADHAAR,
          source: "document",
          holderLink: "same_document",
        })

        const verification = await testEnv.verify({
          proofs,
          queryResult,
          originalQuery: app.request.query,
          allowedVerificationMethods: [VerificationTier.GOVERNMENT_SIGNED],
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
        expect(verification.verificationMethod).toBe(VerificationMethod.UIDAI_AADHAAR)
      }, 600_000)
    }
  },
)
