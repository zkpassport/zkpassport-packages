// zkPassport test fixtures (github.com/zkpassport/circuits@ca9d356, src/solidity/test/fixtures) as bundle v2, and the values
// the verifier derives from them.
// Usage: node scripts/zkp-fixture.mjs <all_subproofs|valid|salted> [--seal --website <domain> --subscope <id>]
//   prints JSON: bundleHex, circuit, label, values, and with --seal also sealedHex (the identity record sealed for the bank)
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { loadZKPV } from "../test/load.mjs";
import { sealIdentity } from "./seal.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const Z = (n) => fs.readFileSync(path.join(root, "fixtures", "zkpassport", n), "utf8");
export const FIXTURE_CIRCUIT = { all_subproofs: "OuterCount13", valid: "OuterCount5", salted: "OuterCount5", sdk: "OuterCount6", aadhaar: "OuterAadhaarCount3", tier2: "OuterAttestedIdCount2" };
const u16 = (n) => Buffer.from([n >> 8, n & 255]);

export function fixtureParts(k) {
  const pis = Buffer.concat(JSON.parse(Z(k + "_public_inputs.json")).inputs.map((h) => Buffer.from(h.replace(/^0x/, "").padStart(64, "0"), "hex")));
  const proof = Buffer.from(Z(k + "_proof.hex").trim().replace(/^0x/, ""), "hex");
  const committed = Buffer.from(Z(k + "_committed_inputs.hex").trim().replace(/^0x/, ""), "hex");
  const vkHash = Buffer.from(JSON.parse(Z("vks/vk-hashes.json")).verifiers.find((e) => e.contract === FIXTURE_CIRCUIT[k]).evmVerifiersJson.slice(2), "hex");
  return { pis, proof, committed, vkHash };
}

export function makeBundle({ pis, proof, committed, vkHash }) {
  return Buffer.concat([Buffer.from("ZKPP"), Buffer.from([2]), vkHash, u16(pis.length), pis, u16(proof.length), proof, u16(committed.length), committed]);
}

export function fixtureBundle(k) { return makeBundle(fixtureParts(k)); }

// Seals the fixture's identity record. The user-data lock uses the holder details that the proof discloses (the SDK
// knows them from the passport) and the request's website and application ID.
export function sealedFixture(k, { website, subscope }) {
  const parts = fixtureParts(k);
  const { ZKPV } = loadZKPV();
  const plain = ZKPV.verifyBundle(Array.from(makeBundle(parts)));
  const v = Object.fromEntries(plain.fields.map((f) => [f.name, f.value]));
  const n = parts.pis.length / 32, commitments = [];
  for (let i = 5; i < n - 4; i++) commitments.push(parts.pis.subarray(32 * i, 32 * i + 32));
  const { committed, sealed } = sealIdentity({
    committed: parts.committed, commitments,
    facts: { name: v.holderName, birthDate: v.birthDate, documentNumber: v.documentNumber, website, subscope },
  });
  return { bundle: makeBundle({ ...parts, committed }), sealed };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const k = args[0] || "all_subproofs";
  const opt = (name) => { const i = args.indexOf("--" + name); return i >= 0 ? args[i + 1] : undefined; };
  const { ZKPV } = loadZKPV();
  let bundle = fixtureBundle(k), sealed = null;
  if (args.includes("--seal")) ({ bundle, sealed } = sealedFixture(k, { website: opt("website"), subscope: opt("subscope") }));
  const r = ZKPV.verifyBundle(Array.from(bundle));
  if (r.status !== "valid") throw new Error(k + ": " + r.reason);
  process.stdout.write(JSON.stringify({
    bundleHex: bundle.toString("hex"), circuit: FIXTURE_CIRCUIT[k], label: r.label, values: Object.fromEntries(r.fields.map((f) => [f.name, f.value])),
    sealedHex: sealed ? Buffer.from(JSON.stringify(sealed)).toString("hex") : null,
  }));
}
