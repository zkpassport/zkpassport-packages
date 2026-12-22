import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV, fixtures } from "./load.mjs";
import { makeStubVerifier } from "./acrobat-sim.mjs";
import { buildBundle, fixtureParts, tamperedProof, CIRCUIT_LABEL, PUBLIC_INPUT_NAMES } from "../scripts/make-sample-pdfs.mjs";

async function load() {
  const { ZKPV } = loadZKPV({ only: ["00", "60"] });
  const { stubs, control } = await makeStubVerifier();
  ZKPV.honk = stubs.honk;
  ZKPV.vkHash = stubs.vkHash;
  ZKPV.VKS = stubs.VKS;
  return { ZKPV, control, stubs };
}

const parts = fixtureParts();
const good = () => buildBundle(parts.vkHash, parts.publicInputs, parts.proof);
const word = (hex) => Buffer.from(hex.replace(/^0x/, "").padStart(64, "0"), "hex");

test("stub vkHash (keccak256 mod r) matches fixtures/vk_hash.bin", async () => {
  const { stubs } = await makeStubVerifier();
  assert.equal(stubs.vkHash(fixtures("vk.bin")), "0x" + fixtures("vk_hash.bin").toString("hex"));
});

test("parseBundle reads the fixture bundle", async () => {
  const { ZKPV } = await load();
  const b = ZKPV.parseBundle(good());
  assert.equal(b.version, 1);
  assert.equal(b.vkHash, "0x" + parts.vkHash.toString("hex"));
  assert.deepEqual(Buffer.from(b.publicInputs), parts.publicInputs);
  assert.deepEqual(Buffer.from(b.proof), parts.proof);
  assert.equal(b.publicInputs.length, 224);
  assert.equal(b.proof.length, 10304);
});

test("parseBundle accepts a plain Array and does not keep a view of the input", async () => {
  const { ZKPV } = await load();
  const input = Array.prototype.slice.call(good());
  const b = ZKPV.parseBundle(input);
  input[5 + 32 + 2] ^= 0xff;
  assert.equal(b.publicInputs[0], parts.publicInputs[0]);
});

test("parseBundle rejects malformed bundles with a clear message", async () => {
  const { ZKPV } = await load();
  const g = good();
  const piEnd = 5 + 32 + 2 + 224;
  const cases = [
    [null, /not a byte array/],
    [Buffer.alloc(0), /too short/],
    [Buffer.from("ZKP"), /too short/],
    [Buffer.concat([Buffer.from("ZKPX"), g.subarray(4)]), /does not start with ZKPP/],
    [Buffer.concat([g.subarray(0, 4), Buffer.from([3]), g.subarray(5)]), /version 3 is not supported/],
    [g.subarray(0, 20), /truncated in the vk hash/],
    [buildBundle(parts.vkHash, parts.publicInputs.subarray(0, 31), parts.proof), /not a multiple of 32/],
    [g.subarray(0, 100), /truncated in the public inputs/],
    [g.subarray(0, piEnd + 2 + 50), /truncated in the proof \(50 of 10304 bytes\)/],
    [Buffer.concat([g, Buffer.from([0])]), /1 extra bytes after the proof/],
    [buildBundle(parts.vkHash, parts.publicInputs, Buffer.alloc(0)), /proof is empty/],
  ];
  for (const [input, re] of cases) assert.throws(() => ZKPV.parseBundle(input), re, String(re));
});

test("verifyBundle accepts the fixture proof and formats the fields", async () => {
  const { ZKPV, control } = await load();
  const r = ZKPV.verifyBundle(good());
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.status, "valid");
  assert.equal(r.label, CIRCUIT_LABEL);
  assert.equal(r.vkHash, "0x" + parts.vkHash.toString("hex"));
  assert.deepEqual(Array.from(r.fields, (f) => f.name), PUBLIC_INPUT_NAMES);
  const v = Object.fromEntries(r.fields.map((f) => [f.name, f.value]));
  assert.equal(v.innerKeyHash, "0x10608d789d262f1d408dee95007d81769487007a1de00891159a55e9ceb9cb47");
  assert.equal(v.policyId, "1");
  assert.equal(v.nonce, "18465 (0x4821)");
  assert.equal(v.dataCommitment, "0x16cfae87070af9b427a1b9f2b336d8e1e07f893bb4275b25e608919473d9ba43");
  assert.equal(v.scope, "4660 (0x1234)");
  assert.equal(v.nullifier, "0x293ad2fd279ec24231c61fd7460518b903b9d0f09b87cab9b170a3de0fd77b75");
  assert.equal(v.over18, "Yes");
  assert.equal(control.calls.length, 1);
});

test("verifyBundle rejects a tampered proof", async () => {
  const { ZKPV } = await load();
  const r = ZKPV.verifyBundle(buildBundle(parts.vkHash, parts.publicInputs, tamperedProof(parts.proof)));
  assert.equal(r.ok, false);
  assert.equal(r.status, "invalid");
  assert.match(r.reason, /^proof is not valid: stub/);
  assert.equal(r.label, CIRCUIT_LABEL);
});

test("verifyBundle rejects changed public inputs", async () => {
  const { ZKPV } = await load();
  const pi = Buffer.from(parts.publicInputs);
  pi[6 * 32 + 31] = 0;
  const r = ZKPV.verifyBundle(buildBundle(parts.vkHash, pi, parts.proof));
  assert.equal(r.ok, false);
  assert.equal(r.status, "invalid");
});

test("verifyBundle: unknown vk hash is 'circuit not allowed' and the verifier is not called", async () => {
  const { ZKPV, control } = await load();
  const other = Buffer.from(parts.vkHash); other[31] ^= 1;
  const r = ZKPV.verifyBundle(buildBundle(other, parts.publicInputs, parts.proof));
  assert.equal(r.ok, false);
  assert.equal(r.status, "unknown-circuit");
  assert.match(r.reason, /^circuit not allowed/);
  assert.equal(r.vkHash, "0x" + other.toString("hex"));
  assert.equal(control.calls.length, 0);
});

test("verifyBundle: a table entry whose vk does not hash to its hash is an error", async () => {
  const { ZKPV, control } = await load();
  const vk = fixtures("vk.bin"); vk[100] ^= 1;
  ZKPV.VKS = [{ ...ZKPV.VKS[0], vk: vk.toString("hex") }];
  const r = ZKPV.verifyBundle(good());
  assert.equal(r.ok, false);
  assert.equal(r.status, "error");
  assert.match(r.reason, /verifier table is corrupt/);
  assert.equal(control.calls.length, 0);
});

test("verifyBundle: wrong public input count is not valid", async () => {
  const { ZKPV } = await load();
  const r = ZKPV.verifyBundle(buildBundle(parts.vkHash, parts.publicInputs.subarray(0, 192), parts.proof));
  assert.equal(r.ok, false);
  assert.equal(r.status, "invalid");
  assert.match(r.reason, /6 public inputs but the circuit has 7/);
});

test("verifyBundle: malformed bytes give status malformed, never throw", async () => {
  const { ZKPV } = await load();
  for (const input of [Buffer.from("hello"), Buffer.alloc(0), null, good().subarray(0, 300)]) {
    const r = ZKPV.verifyBundle(input);
    assert.equal(r.ok, false);
    assert.equal(r.status, "malformed");
    assert.match(r.reason, /^malformed bundle: /);
    assert.deepEqual(Array.from(r.fields), []);
  }
});

test("verifyBundle: an exception in the verifier is reported, not thrown", async () => {
  const { ZKPV, control } = await load();
  control.throwNext = true;
  const r = ZKPV.verifyBundle(good());
  assert.equal(r.ok, false);
  assert.equal(r.status, "error");
  assert.match(r.reason, /verifier error: stub verifier exploded/);
  ZKPV.vkHash = () => { throw new Error("no keccak"); };
  const r2 = ZKPV.verifyBundle(good());
  assert.equal(r2.status, "error");
  assert.match(r2.reason, /no keccak/);
});

test("verifyBundle: verifier result without ok === true is not valid", async () => {
  const { ZKPV } = await load();
  for (const ret of [undefined, null, {}, { ok: 1 }, { ok: "true" }]) {
    ZKPV.honk = { verify: () => ret };
    assert.equal(ZKPV.verifyBundle(good()).ok, false);
  }
});

test("verifyBundle: missing verifier core is an error, not a crash", async () => {
  const { ZKPV } = loadZKPV({ only: ["00", "60"] });
  const r = ZKPV.verifyBundle(good());
  assert.equal(r.ok, false);
  assert.equal(r.status, "unknown-circuit");
});

test("formatField rules", async () => {
  const { ZKPV } = await load();
  const f = ZKPV.bundleUtil.formatField;
  assert.equal(f("over18", word("0")), "No");
  assert.equal(f("over18", word("1")), "Yes");
  assert.equal(f("isAdult", word("1")), "Yes");
  assert.equal(f("isAdult", word("0")), "No");
  assert.equal(f("isAdult", word("2")), "2");
  assert.equal(f("count", word("1")), "1");
  assert.equal(f("count", word("0")), "0");
  assert.equal(f("count", word("a")), "10 (0xa)");
  assert.equal(f("x", word((2n ** 53n - 1n).toString(16))), "9007199254740991 (0x1fffffffffffff)");
  assert.equal(f("x", word((2n ** 53n).toString(16))), "0x0000000000000000000000000000000000000000000000000020000000000000");
  assert.equal(f("x", word("ff" + "00".repeat(31))), "0xff" + "00".repeat(31));
});

test("hex helpers round-trip and reject bad hex", async () => {
  const { ZKPV } = await load();
  const u = ZKPV.bundleUtil;
  assert.equal(u.bytesToHex(u.hexToBytes("0x00ff10AB")), "00ff10ab");
  assert.throws(() => u.hexToBytes("abc"), /odd length/);
  assert.throws(() => u.hexToBytes("zz"), /not hex/);
  assert.equal(u.normHash("0xABC"), "0x" + "0".repeat(61) + "abc");
});
