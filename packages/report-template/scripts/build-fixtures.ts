// Fills the certified template with zkPassport's test proofs, using the SDK's own filler, for the tests:
//   build/filled-valid.pdf    every kind of statement, the holder's details sealed
//   build/filled-partial.pdf  a proof that only discloses and binds, sealed
// Run after `bun run template`.
import { readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { createReportFromProofData, type ReportTemplate } from "@zkpassport/sdk/report"

const root = join(import.meta.dir, "..")
const fixture = (name: string) => readFileSync(join(root, "fixtures", "zkpassport", name), "utf8")
const set = join(root, "build", "set")
const { ZKPV } = await import(join(set, "verifier.mjs"))
const template: ReportTemplate = {
  pdf: new Uint8Array(readFileSync(join(set, "report-template.pdf"))),
  manifest: JSON.parse(readFileSync(join(set, "report-template.json"), "utf8")),
  verifier: ZKPV,
}
const hashes = JSON.parse(fixture("vks/vk-hashes.json")).verifiers as { contract: string; evmVerifiersJson: string }[]

for (const [out, name, contract] of [["filled-valid.pdf", "all_subproofs", "OuterCount13"], ["filled-partial.pdf", "valid", "OuterCount5"]]) {
  const report = await createReportFromProofData({
    template,
    data: {
      circuit: `${contract} (test fixture)`,
      vkeyHash: hashes.find((entry) => entry.contract === contract)!.evmVerifiersJson,
      publicInputs: JSON.parse(fixture(`${name}_public_inputs.json`)).inputs,
      proof: fixture(`${name}_proof.hex`).trim(),
      committedInputs: fixture(`${name}_committed_inputs.hex`).trim(),
    },
    domain: "zkpassport.id",
    scope: "bigproof",
    requester: "zkPassport demo",
    purpose: "Identity check before a new customer account is opened",
  })
  writeFileSync(join(root, "build", out), report.pdf)
  console.log(`filled build/${out} (${report.statements.length} statements, sealed: ${report.sealed})`)
}
