// Runs the verifier core against BigInt reference maths (@noble/curves), so a failure here is in the port, not in the
// ES5 arithmetic.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV, fixtures } from "./load.mjs";
import { installStubMath } from "./stub-math.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "30", "40"] });
installStubMath(ZKPV);
const zk = (n) => fixtures("zkpassport/" + n);
const hexFile = (n) => Buffer.from(zk(n).toString("utf8").trim().replace(/^0x/, ""), "hex");
const piFile = (n) => Buffer.concat(JSON.parse(zk(n).toString("utf8")).inputs.map((h) => Buffer.from(h.replace(/^0x/, "").padStart(64, "0"), "hex")));
const OUTER = { valid: "OuterCount5", salted: "OuterCount5", all_subproofs: "OuterCount13" };
const outer = (k) => ({ vk: zk("vks/" + OUTER[k] + ".vk"), proof: hexFile(k + "_proof.hex"), pis: piFile(k + "_public_inputs.json") });
const flip = (buf, off, mask = 1) => { const b = Buffer.from(buf); b[off] ^= mask; return b; };

const verify = (v, p, i, zkFlag) => { const r = ZKPV.honk.verify(v, p, i, { zk: zkFlag }); return { ok: r.ok, reason: r.reason }; };

test("zkPassport all_subproofs outer proof verifies with reference maths, and tampering is rejected", () => {
  const o = outer("all_subproofs");
  assert.deepEqual(verify(o.vk, o.proof, o.pis, false), { ok: true, reason: "proof is valid" });
  for (let w = 0; w < o.proof.length / 32; w += 13) assert.equal(verify(o.vk, flip(o.proof, 32 * w + 31), o.pis, false).ok, false, "proof word " + w);
});

test("our report circuit (ZK) verifies with reference maths", () => {
  assert.deepEqual(verify(fixtures("report/vk.bin"), fixtures("report/proof.bin"), fixtures("report/public_inputs.bin"), true), { ok: true, reason: "proof is valid" });
});

test("wrong lengths and malformed input are rejected without throwing", () => {
  const o = outer("valid");
  assert.equal(verify(o.vk, o.proof.subarray(0, o.proof.length - 32), o.pis, false).ok, false);
  assert.equal(verify(o.vk, Buffer.concat([o.proof, Buffer.alloc(32)]), o.pis, false).ok, false);
  assert.equal(verify(o.vk, o.proof, o.pis.subarray(0, o.pis.length - 32), false).ok, false);
  assert.equal(verify(o.vk.subarray(0, 100), o.proof, o.pis, false).ok, false);
  assert.equal(verify(o.vk, Buffer.alloc(o.proof.length), o.pis, false).ok, false);
});
