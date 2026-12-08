/**
 * Proof of address from a passport's chip, end to end on a fork of Sepolia:
 *
 *   SDK request() for the address → bridge → headless app proves the address the mock passport's
 *   DG11 signs with the chip address circuit → SDK verify() against Sepolia's registries
 *
 * No circuits release has the address circuits yet, so these tests run only on packaged circuits
 * that do (LOCAL_CIRCUITS_DIR).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import type { ProofMode } from "@zkpassport/utils"
import type { HeadlessApp } from "../src/headless-app"
import { localCircuitsHave } from "../src/packaged-circuits"
import { startTestEnv, type TestEnv } from "../src/test-env"
import { CHIP_ADDRESS_CIRCUIT, createMockPassportWithAddress } from "../src/utils"

describe.skipIf(!localCircuitsHave(CHIP_ADDRESS_CIRCUIT))(
  "proof of address from a chip, end to end on a Sepolia fork",
  () => {
    let testEnv: TestEnv

    beforeAll(async () => {
      testEnv = await startTestEnv()
    }, 60_000)

    afterAll(() => testEnv?.stop())

    const modes: { mode: ProofMode; proofs: string[] }[] = [
      {
        mode: "fast",
        proofs: [
          "sig_check_dsc_tbs_700_rsa_pkcs_2048_sha256",
          "sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256",
          "data_check_integrity_sa_sha256_dg_sha256",
          CHIP_ADDRESS_CIRCUIT,
          "disclose_bytes",
        ],
      },
      { mode: "compressed", proofs: ["outer_count_5"] },
      { mode: "compressed-evm", proofs: ["outer_evm_count_5"] },
    ]

    for (const { mode, proofs: expectedProofs } of modes) {
      test(`in ${mode} mode, the address DG11 signs is disclosed and verifies`, async () => {
        const app: HeadlessApp = await testEnv.runHeadlessApp({
          passport: createMockPassportWithAddress(),
          query: (query) => query.disclose("address"),
          mode,
        })

        expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual(expectedProofs)
        const { proofs, result: queryResult } = app.request.result()!
        expect(queryResult.address).toEqual({
          disclose: { result: "HEIDESTRASSE 17\n51147 KÖLN" },
          verificationMethod: 100,
          source: "document",
          holderLink: "same_document",
        })

        const verification = await testEnv.verify({
          proofs,
          queryResult,
          originalQuery: app.request.query,
        })
        expect(verification.queryResultErrors).toBeUndefined()
        expect(verification.verified).toBe(true)
      }, 600_000)
    }
  },
)
