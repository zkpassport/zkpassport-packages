// The full verifier with the ES5 limb arithmetic and pairing, exactly as it ships, on bb 6 proofs:
// zkPassport's outer EVM proofs (non-ZK, from github.com/zkpassport/circuits@ca9d356 src/solidity/test/fixtures) and our
// own report circuit (ZK), both generated with bb 6.0.0.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV, fixtures } from "./load.mjs";

const { ZKPV } = loadZKPV();
const zk = (n) => fixtures("zkpassport/" + n);
const hexFile = (n) => Buffer.from(zk(n).toString("utf8").trim().replace(/^0x/, ""), "hex");
const piFile = (n) => Buffer.concat(JSON.parse(zk(n).toString("utf8")).inputs.map((h) => Buffer.from(h.replace(/^0x/, "").padStart(64, "0"), "hex")));
const OUTER = { valid: "OuterCount5", salted: "OuterCount5", all_subproofs: "OuterCount13" };
const outer = (k) => ({ vk: zk("vks/" + OUTER[k] + ".vk"), proof: hexFile(k + "_proof.hex"), pis: piFile(k + "_public_inputs.json") });
const flip = (buf, off, mask = 1) => { const b = Buffer.from(buf); b[off] ^= mask; return b; };

const verify = (v, p, i, zkFlag) => { const r = ZKPV.honk.verify(v, p, i, { zk: zkFlag }); return { ok: r.ok, reason: r.reason }; };

for (const k of Object.keys(OUTER)) {
  test("zkPassport outer proof '" + k + "' (" + OUTER[k] + ", non-ZK) verifies", () => {
    const o = outer(k);
    assert.deepEqual(verify(o.vk, o.proof, o.pis, false), { ok: true, reason: "proof is valid" });
  });
}

test("zkPassport outer proof: the ZK flavour, other public inputs and tampered words are rejected", () => {
  const o = outer("all_subproofs");
  assert.equal(verify(o.vk, o.proof, o.pis, true).ok, false);
  for (let i = 0; i < o.pis.length / 32; i++) assert.equal(verify(o.vk, o.proof, flip(o.pis, 32 * i + 31), false).ok, false, "public input " + i);
  for (let w = 0; w < o.proof.length / 32; w += 7) assert.equal(verify(o.vk, flip(o.proof, 32 * w + 31), o.pis, false).ok, false, "proof word " + w);
  const v = outer("valid");
  assert.equal(verify(v.vk, o.proof, o.pis, false).ok, false);
});

test("every zkPassport outer vk hashes to the value in their evm-verifiers.json", () => {
  const table = JSON.parse(zk("vks/vk-hashes.json")).verifiers;
  for (let n = 4; n <= 13; n++) {
    const e = table.find((x) => x.contract === "OuterCount" + n);
    assert.equal(ZKPV.vkHash(zk("vks/OuterCount" + n + ".vk")), e.evmVerifiersJson);
  }
});

test("our report circuit (bb 6.0.0, ZK): both holders verify, tampering is rejected", () => {
  const vk = fixtures("report/vk.bin");
  assert.deepEqual(verify(vk, fixtures("report/proof.bin"), fixtures("report/public_inputs.bin"), true), { ok: true, reason: "proof is valid" });
  assert.equal(verify(vk, fixtures("report/proof-sanctioned.bin"), fixtures("report/public_inputs-sanctioned.bin"), true).ok, true);
  assert.equal(verify(vk, fixtures("report/proof.bin"), fixtures("report/public_inputs-sanctioned.bin"), true).ok, false);
  assert.equal(verify(vk, fixtures("report/proof.bin"), fixtures("report/public_inputs.bin"), false).ok, false);
  const proof = fixtures("report/proof.bin");
  for (let w = 0; w < proof.length / 32; w += 11) assert.equal(verify(vk, flip(proof, 32 * w + 31), fixtures("report/public_inputs.bin"), true).ok, false, "proof word " + w);
});

test("every proof word tampered is rejected (full sweep)", { skip: !process.env.ZKPV_FULL_SWEEP }, () => {
  const o = outer("all_subproofs");
  for (let w = 0; w < o.proof.length / 32; w++) assert.equal(verify(o.vk, flip(o.proof, 32 * w + 31), o.pis, false).ok, false, "proof word " + w);
});
