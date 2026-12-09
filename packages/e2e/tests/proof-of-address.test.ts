/**
 * Proof of address from a passport's chip, end to end on a fork of Sepolia:
 *
 *   SDK request() for the address → bridge → headless app proves the address the mock passport's
 *   DG11 signs with the chip address circuit → SDK verify() against Sepolia's registries
 *
 * No circuits release has the address circuits yet, so these tests run only on packaged circuits
 * that do (LOCAL_CIRCUITS_DIR).
 */
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import type { PassportViewModel, ProofMode } from "@zkpassport/utils"
import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { encodeAddress } from "@zkpassport/utils/proof-of-address"
import type { HeadlessApp } from "../src/headless-app"
import { startTestEnv, type TestEnv } from "../src/test-env"

const ADDRESS_CIRCUIT = "address_chip_dg_sha256_sig_256"

// A DG11 with a tag list, a name and an address whose lines include an empty one, in a long-form
// length: a chip may sign these bytes, and parsing and encoding DG11 again changes them
const text = (value: string) => Array.from(new TextEncoder().encode(value))
const NAME = text("SMITH<<JOHN<MILLER")
const ADDRESS_LINES = text("HEIDESTRASSE 17<<51147 KÖLN")
const ELEMENTS = [
  ...[0x5c, 0x04, 0x5f, 0x0e, 0x5f, 0x42],
  ...[0x5f, 0x0e, NAME.length, ...NAME],
  ...[0x5f, 0x42, 0x81, ADDRESS_LINES.length, ...ADDRESS_LINES],
]
const DG11 = Uint8Array.from([0x6b, ELEMENTS.length, ...ELEMENTS])

const passportWithAddress = (): PassportViewModel => ({
  ...createMockPassport({ dg11: DG11 }),
  address: {
    address: encodeAddress({ source: "dg11", dg11: DG11 }),
    verificationMethod: 100, // VerificationMethod.ICAO_CHIP
    capturedAt: Math.floor(Date.now() / 1000),
  },
})

describe.skipIf(!localCircuitsHave(ADDRESS_CIRCUIT))(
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
          ADDRESS_CIRCUIT,
          "disclose_bytes",
        ],
      },
      { mode: "compressed", proofs: ["outer_count_5"] },
      { mode: "compressed-evm", proofs: ["outer_evm_count_5"] },
    ]

    for (const { mode, proofs: expectedProofs } of modes) {
      test(`in ${mode} mode, the address DG11 signs is disclosed and verifies`, async () => {
        const app: HeadlessApp = await testEnv.runHeadlessApp({
          passport: passportWithAddress(),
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

/** Whether LOCAL_CIRCUITS_DIR holds packaged circuits whose manifest lists `circuit` */
function localCircuitsHave(circuit: string): boolean {
  const dir = process.env.LOCAL_CIRCUITS_DIR
  const manifest = dir && join(dir, "manifest.json")
  if (!manifest || !existsSync(manifest)) {
    return false
  }
  return circuit in JSON.parse(readFileSync(manifest, "utf-8")).circuits
}
