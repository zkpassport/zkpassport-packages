// Typed public inputs (report circuit v2): display formats, pinned values, required checks, check boxes.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";
import { makeDoc } from "./acrobat-sim.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "10", "20", "30", "40", "60", "70"] });
const word = (n) => BigInt(n).toString(16).padStart(64, "0");
const LIST_ROOT = word(0xabcdef), LIVE_KEY = word(0x1234567);
const SPEC = [
  ["innerKeyHash", "hash"], ["policyId", "hash"], ["scope", "hash"], ["nonce", "uint"], ["checkDate", "date8"],
  ["sanctionsListRoot", "hash", { value: "0x" + LIST_ROOT, label: "Test consolidated sanctions list, 2026-12-01" }],
  ["livenessKeyHash", "hash", { value: "0x" + LIVE_KEY, label: "zkPassport app liveness key (TEST)" }],
  ["nullifier", "hash"], ["dataCommitment", "hash"],
  ["over18", "bool", null, true], ["documentValid", "bool", null, true], ["nationality", "ascii3"], ["notSanctioned", "bool", null, true], ["livenessPassed", "bool", null, true],
];
const fakeVk = Buffer.alloc(64, 7);
const entry = {
  hash: ZKPV.vkHash(fakeVk), label: "Report circuit (test)", vk: fakeVk.toString("hex"),
  publicInputs: SPEC.map(([name, type, pin, required]) => ({ name, type, label: name, pin: pin || undefined, required: !!required })),
};
ZKPV.VKS = [entry];
ZKPV.honk = { verify: () => ({ ok: true, reason: "proof is valid" }) };

function bundle(values) {
  const pis = Buffer.from(values.map((v) => (typeof v === "string" ? v : word(v))).join(""), "hex");
  const proof = Buffer.alloc(32, 1);
  const out = Buffer.alloc(4 + 1 + 32 + 2 + pis.length + 2 + proof.length);
  let p = 0;
  out.write("ZKPP", p); p += 4; out[p++] = 1;
  Buffer.from(entry.hash.slice(2), "hex").copy(out, p); p += 32;
  out.writeUInt16BE(pis.length, p); p += 2; pis.copy(out, p); p += pis.length;
  out.writeUInt16BE(proof.length, p); p += 2; proof.copy(out, p);
  return Array.from(out);
}
const NONCE = 12345678901234567890n;
const good = () => [0x11, 0x22, 0x33, NONCE, 20261221, LIST_ROOT, LIVE_KEY, 0x44, 0x55, 1, 1, 0x55544f, 1, 1];

test("typed public inputs are formatted for display", () => {
  const r = ZKPV.verifyBundle(bundle(good()));
  assert.equal(r.ok, true);
  const v = Object.fromEntries(r.fields.map((f) => [f.name, f.value]));
  assert.equal(v.nonce, "12345678901234567890");
  assert.equal(v.checkDate, "2026-12-21");
  assert.equal(v.nationality, "UTO");
  assert.equal(v.over18, "Yes");
  assert.equal(v.scope, "0x" + word(0x33));
  assert.deepEqual(Array.from(r.failed), []);
});

test("a pinned value that differs makes the result NOT VALID", () => {
  const vals = good(); vals[5] = word(0xbad);
  const r = ZKPV.verifyBundle(bundle(vals));
  assert.equal(r.ok, false);
  assert.match(r.reason, /sanctionsListRoot that this verifier does not accept/);
  const vals2 = good(); vals2[6] = word(0xbad);
  assert.match(ZKPV.verifyBundle(bundle(vals2)).reason, /livenessKeyHash/);
});

test("a valid proof with a failed requirement lists it", () => {
  const vals = good(); vals[12] = 0;
  const r = ZKPV.verifyBundle(bundle(vals));
  assert.equal(r.ok, true);
  assert.deepEqual(Array.from(r.failed), ["notSanctioned"]);
});

function reportDoc(printed) {
  const fields = { "zkpv.status": { value: "Not checked" } };
  for (const [name, value] of Object.entries(printed)) fields["zkp." + name] = { value };
  for (const n of ["over18", "documentValid", "nationality", "notSanctioned", "livenessPassed"]) fields["zkpc." + n] = { type: "checkbox", value: "Off" };
  return makeDoc({ path: "/x.pdf", files: [], fields });
}
const PRINTED = {
  innerKeyHash: "0x" + word(0x11), policyId: "0x" + word(0x22), scope: "0x" + word(0x33), nonce: "12345678901234567890", checkDate: "2026-12-21",
  sanctionsListRoot: "0x" + LIST_ROOT, livenessKeyHash: "0x" + LIVE_KEY, nullifier: "0x" + word(0x44), dataCommitment: "0x" + word(0x55),
  over18: "Yes", documentValid: "Yes", nationality: "UTO", notSanctioned: "Yes", livenessPassed: "Yes",
};

test("check boxes are ticked for passed, matching checks only", () => {
  const r = ZKPV.verifyBundle(bundle(good()));
  const doc = reportDoc(PRINTED);
  const marks = ZKPV.fieldCheck.checkDoc(doc, r);
  ZKPV.fieldCheck.writeDoc(doc, ZKPV.fieldCheck.statusText(r, marks, "Test"), marks, null, r);
  for (const n of ["over18", "documentValid", "nationality", "notSanctioned", "livenessPassed"]) assert.equal(doc._fields["zkpc." + n].value, "Yes", n);
  assert.match(doc._fields["zkpv.status"].value, /^VALID\./);
});

test("a failed requirement leaves its box unticked and the status says the holder did not pass", () => {
  const vals = good(); vals[12] = 0;
  const r = ZKPV.verifyBundle(bundle(vals));
  const doc = reportDoc({ ...PRINTED, notSanctioned: "No" });
  const marks = ZKPV.fieldCheck.checkDoc(doc, r);
  ZKPV.fieldCheck.writeDoc(doc, ZKPV.fieldCheck.statusText(r, marks, "Test"), marks, null, r);
  assert.equal(doc._fields["zkpc.notSanctioned"].value, "Off");
  assert.equal(doc._fields["zkpc.over18"].value, "Yes");
  assert.match(doc._fields["zkpv.status"].value, /^VALID PROOF, BUT THE HOLDER DID NOT PASS: notSanctioned\./);
});

test("a wrong printed nationality is a mismatch, and no box is ticked for it", () => {
  const r = ZKPV.verifyBundle(bundle(good()));
  const doc = reportDoc({ ...PRINTED, nationality: "UTA" });
  const marks = ZKPV.fieldCheck.checkDoc(doc, r);
  ZKPV.fieldCheck.writeDoc(doc, ZKPV.fieldCheck.statusText(r, marks, "Test"), marks, null, r);
  assert.equal(doc._fields["zkpc.nationality"].value, "Off");
  assert.match(doc._fields["zkpv.status"].value, /^NOT VALID\. The proof is valid, but these printed values do not match it: nationality\./);
  assert.equal(ZKPV.fieldCheck.outcome(r, marks).kind, "mismatch");
});

test("an invalid proof ticks nothing", () => {
  ZKPV.honk = { verify: () => ({ ok: false, reason: "sumcheck failed" }) };
  const r = ZKPV.verifyBundle(bundle(good()));
  const doc = reportDoc(PRINTED);
  const marks = ZKPV.fieldCheck.checkDoc(doc, r);
  ZKPV.fieldCheck.writeDoc(doc, ZKPV.fieldCheck.statusText(r, marks, "Test"), marks, null, r);
  for (const n of ["over18", "notSanctioned"]) assert.equal(doc._fields["zkpc." + n].value, "Off");
  ZKPV.honk = { verify: () => ({ ok: true, reason: "proof is valid" }) };
});

test("typed values match only in their canonical printed form", () => {
  const C = ZKPV.fieldCheck, H = "0x" + word(0xab);
  assert.equal(C.compareTyped("date8", "2026-12-21", "0x" + word(20261221), "2026-12-21").ok, true);
  assert.equal(C.compareTyped("date8", "2026-12-21", "0x" + word(20261221), "20261221").ok, false);
  assert.equal(C.compareTyped("date8", "2026-12-21", "0x" + word(20261221), "2-0-2-6-1-2-2-1").ok, false);
  assert.equal(C.compareTyped("uint", "18465", "0x" + word(18465), "18465").ok, true);
  assert.equal(C.compareTyped("uint", "18465", "0x" + word(18465), "18 465").ok, true);
  assert.equal(C.compareTyped("uint", "18465", "0x" + word(18465), "0x4821").ok, false);
  assert.equal(C.compareTyped("uint", "18465", "0x" + word(18465), "018465").ok, false);
  assert.equal(C.compareTyped("ascii3", "UTO", "0x" + word(0x55544f), "uto").ok, false);
  assert.equal(C.compareTyped("hash", H, H, H).ok, true);
  assert.equal(C.compareTyped("hash", H, H, H.slice(0, 34) + " " + H.slice(34)).ok, true);
  assert.equal(C.compareTyped("hash", H, H, "0xab").ok, false);
  assert.equal(C.compareTyped("hash", H, H, "171").ok, false);
  assert.equal(C.compareTyped("bool", "Yes", "0x" + word(1), "yes").ok, false);
});

test("a proven value that the page does not show is a mismatch, not skipped", () => {
  const r = ZKPV.verifyBundle(bundle(good()));
  const printed = { ...PRINTED }; delete printed.nationality;
  const marks = ZKPV.fieldCheck.checkDoc(reportDoc(printed), r);
  const nat = marks.find((m) => m.name === "nationality");
  assert.equal(nat.ok, false);
  assert.match(nat.why, /does not show/);
  assert.equal(ZKPV.fieldCheck.outcome(r, marks).kind, "mismatch");
});

test("a check date in the future makes the proof NOT VALID", () => {
  const saved = ZKPV.latestCheckDate;
  ZKPV.latestCheckDate = () => 20261220;
  try {
    const r = ZKPV.verifyBundle(bundle(good()));
    assert.equal(r.ok, false);
    assert.match(r.reason, /check date 2026-12-21 is in the future/);
  } finally { ZKPV.latestCheckDate = saved; }
  assert.equal(ZKPV.verifyBundle(bundle(good())).ok, true);
});

test("rounded designs: transparent fields get coloured text, and text result fields show a word", () => {
  const vals = good(); vals[12] = 0;
  const r = ZKPV.verifyBundle(bundle(vals));
  const fields = { "zkpv.status": { value: "Not checked" } };
  for (const [name, value] of Object.entries({ ...PRINTED, notSanctioned: "No", nationality: "UTA" })) fields["zkp." + name] = { value };
  for (const n of ["over18", "documentValid", "nationality", "notSanctioned", "livenessPassed"]) fields["zkpc." + n] = { type: "text", value: "Not checked" };
  const doc = makeDoc({ path: "/x.pdf", files: [], fields });
  const marks = ZKPV.fieldCheck.checkDoc(doc, r);
  ZKPV.fieldCheck.writeDoc(doc, ZKPV.fieldCheck.statusText(r, marks, "Test"), marks, null, r);
  const F = doc._fields;
  assert.equal(F["zkpc.over18"].value, "Passed");
  assert.equal(F["zkpc.notSanctioned"].value, "Not proven");
  assert.equal(F["zkpc.nationality"].value, "Does not match");
  assert.deepEqual(Array.from(F["zkpc.over18"].textColor), ["RGB", 0.05, 0.5, 0.25]);
  assert.deepEqual(Array.from(F["zkpc.notSanctioned"].textColor), ["RGB", 0.7, 0.45, 0]);
  assert.deepEqual(Array.from(F["zkp.nationality"].textColor), ["RGB", 0.75, 0.1, 0.1]);
  assert.deepEqual(Array.from(F["zkp.nationality"].fillColor), ["T"]);
  assert.deepEqual(Array.from(F["zkpv.status"].textColor), ["RGB", 0.75, 0.1, 0.1]);
});
