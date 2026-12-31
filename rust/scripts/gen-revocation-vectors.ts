// Generates the revocation differential test vectors from the TypeScript oracle
// (@zkpassport/utils) for rust/crates/zkpassport-core.
//
//   cd packages/zkpassport-utils && bun ../../rust/scripts/gen-revocation-vectors.ts
//
// Output: rust/vectors/revocations.json (consumed by tests/differential.rs)

import { writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import {
  getCscaForPassportAsync,
  getDSCCircuitInputs,
} from "../../packages/zkpassport-utils/src/circuit-matcher"
import { createMockPassport } from "../../packages/zkpassport-utils/src/mock-passports"
import {
  createPackagedCertificatesFile,
  getRevocationLeafHash,
} from "../../packages/zkpassport-utils/src/registry"
import type {
  IntermediateCertificateRevocation,
  PackagedCertificate,
} from "../../packages/zkpassport-utils/src/types"
import rootCerts from "../../packages/zkpassport-utils/tests/fixtures/root-certs-v1.json"

const passport = createMockPassport()
const csca = (await getCscaForPassportAsync(
  passport.sod.certificate,
  rootCerts.certificates as PackagedCertificate[],
))!
const dsc: IntermediateCertificateRevocation = {
  fingerprint: csca.fingerprint!,
  serial: passport.sod.certificate.tbs.serialNumber.toHex(),
}

const dscLeaf = await getRevocationLeafHash(dsc)
const before: IntermediateCertificateRevocation[] = []
const after: IntermediateCertificateRevocation[] = []
for (let serial = 0x1000; serial < 0x1008; serial++) {
  const other = { fingerprint: csca.fingerprint!, serial: `0x${serial.toString(16)}` }
  const isBefore = (await getRevocationLeafHash(other)) < dscLeaf
  ;(isBefore ? before : after).push(other)
}

const lists = {
  empty: [],
  before_the_first: after,
  between_two: [...before, ...after],
  after_the_last: before,
  revoked: [...before, dsc, ...after],
}
const cases = []
for (const [name, revocations] of Object.entries(lists)) {
  const file = await createPackagedCertificatesFile({
    timestamp: rootCerts.timestamp,
    certificates: [csca],
    masterlists: [],
    revocations,
  })
  const inputs = await getDSCCircuitInputs(passport, 1n, file).catch((error: Error) => {
    if (error.message !== "The DSC is revoked") throw error
    return undefined
  })
  cases.push({
    name,
    revocations,
    expected: inputs
      ? { root: inputs.revocation_tree_root, proof: inputs.revocation_proof }
      : null,
  })
}

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors", "revocations.json")
writeFileSync(out, JSON.stringify({ certificate: dsc, cases }, null, 1))
console.log(`wrote ${cases.length} cases → rust/vectors/revocations.json`)
