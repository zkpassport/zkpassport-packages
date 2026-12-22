// Real zkPassport outer proofs (test passport, github.com/zkpassport/circuits@ca9d356 fixtures) through the bundle layer:
// proof, registry roots, date, committed inputs and the values derived from them.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";
import { fixtureBundle } from "../scripts/zkp-fixture.mjs";

const { ZKPV } = loadZKPV();
const verify = (b) => ZKPV.verifyBundle(Array.from(b));
const values = (r) => Object.fromEntries(r.fields.map((f) => [f.name, f.value]));

test("all_subproofs: valid, the disclosed details are decoded and every statement of the proof is listed", () => {
  const r = verify(fixtureBundle("all_subproofs"));
  assert.equal(r.status, "valid", r.reason);
  const v = values(r);
  assert.equal(v.checkDate, "2026-11-16");
  assert.equal(v.nationality, "AUS");
  assert.equal(v.holderName, "JOHNNY SILVERHAND");
  assert.equal(v.birthDate, "1988-11-12");
  assert.equal(v.documentNumber, "PA1234567");
  assert.deepEqual(Array.from(r.fields).filter((f) => /^claim\d+$/.test(f.name)).map((f) => f.value), [
    "Nationality is one of: AUS, FRA, USA, GBR", "Nationality is none of: ESP, ITA, PRT", "Issuing country is one of: AUS, FRA, USA, GBR",
    "Issuing country is none of: ESP, ITA, PRT", "Age is 18 or over", "Document expires on or after 2026-11-16",
    "Date of birth is on or before 2026-11-16", "Not on a sanctions list", "Face matches the document photo",
  ]);
  assert.equal(v.method, "Chip of a passport or ID card, signed by the issuing country");
});

test("a proof that only discloses and binds states nothing more, and shows what it is bound to", () => {
  const r = verify(fixtureBundle("valid"));
  assert.equal(r.status, "valid", r.reason);
  const v = values(r);
  assert.deepEqual(Array.from(r.fields).filter((f) => /^claim\d+$/.test(f.name)).map((f) => f.type), new Array(9).fill("blank"));
  assert.equal(v.boundData, "email:test@test.com,customer_id:1234567890");
  assert.equal(v.boundAddress, "0x04fb06e8bf44ec60b6a99d2f98551172b2f2ded8");
  assert.equal(v.boundChain, "31337");
});

test("changed committed inputs, a changed proof or a changed public input are rejected", () => {
  const b = fixtureBundle("all_subproofs");
  const c = Buffer.from(b); c[c.length - 50] ^= 1;
  assert.match(verify(c).reason, /do not match the proof's commitment/);
  const p = Buffer.from(b); p[600] ^= 1;
  assert.equal(verify(p).status, "invalid");
  const i = Buffer.from(b); i[5 + 32 + 2 + 31] ^= 1;
  assert.equal(verify(i).status, "invalid");
});

test("registry roots: without the test roots, the test passport's certificate root is not accepted", () => {
  const saved = ZKPV.TEST_ROOTS;
  ZKPV.TEST_ROOTS = null;
  try { assert.match(verify(fixtureBundle("all_subproofs")).reason, /certificate registry root of the proof is not one this verifier accepts/); }
  finally { ZKPV.TEST_ROOTS = saved; }
});

test("a proof date in the future is rejected", () => {
  const saved = ZKPV.latestCheckTime;
  ZKPV.latestCheckTime = () => Date.UTC(2026, 10, 15) / 1000;
  try { assert.match(verify(fixtureBundle("all_subproofs")).reason, /is in the future/); }
  finally { ZKPV.latestCheckTime = saved; }
});

test("the printed website and policy must hash to the proven scope and subscope", () => {
  const r = verify(fixtureBundle("all_subproofs"));
  const scope = r.fields.find((f) => f.name === "website"), sub = r.fields.find((f) => f.name === "subscope");
  assert.equal(ZKPV.fieldCheck.compareTyped("scope", scope.value, scope.raw, "zkpassport.id").ok, true);
  assert.equal(ZKPV.fieldCheck.compareTyped("scope", scope.value, scope.raw, "evil.example").ok, false);
  assert.equal(ZKPV.fieldCheck.compareTyped("scope", sub.value, sub.raw, "bigproof").ok, true);
});

test("a proof from the SDK (mock passport on Sepolia): the name is decoded from a mask that covers only its letters", () => {
  const r = verify(fixtureBundle("sdk"));
  assert.equal(r.status, "valid", r.reason);
  const v = values(r);
  assert.equal(v.holderName, "JOHN SMITH");
  assert.equal(v.birthDate, "1995-11-12");
  assert.equal(v.documentNumber, "ZP1111111");
  assert.equal(v.nationality, "ZKR");
});

test("a request without a subscope proves subscope 0, which prints as None", () => {
  const r = verify(fixtureBundle("sdk"));
  const f = r.fields.find((x) => x.name === "subscope");
  assert.equal(ZKPV.fieldCheck.compareTyped("scope", f.value, f.raw, "None").ok, true);
  assert.equal(ZKPV.fieldCheck.compareTyped("scope", f.value, f.raw, "bigproof").ok, false);
});

test("an Aadhaar proof is valid: passport layout, no nationality, and its face match attestation is checked", () => {
  const r = verify(fixtureBundle("aadhaar"));
  assert.equal(r.status, "valid", r.reason);
  const v = values(r);
  assert.equal(v.verificationMethod, "101");
  assert.equal(v.holderName, "RAHUL KUMAR SHARMA");
  assert.equal(v.birthDate, "1990-08-15");
  assert.equal(v.documentNumber, "XXXXX1234");
  assert.equal(v.nationality, "Not disclosed");
  assert.equal(v.method, "Aadhaar QR code, signed by UIDAI");
  assert.equal(v.claim1, "Face matches the document photo");
});

test("an ID read by camera is valid only with an accepted device attestation", () => {
  const r = verify(fixtureBundle("tier2"));
  assert.equal(r.status, "valid", r.reason);
  const v = values(r);
  assert.equal(v.verificationMethod, "200");
  assert.equal(v.holderName, "JANE DOE");
  assert.equal(v.nationality, "FRA");
  assert.equal(v.method, "ID read by camera on an attested iPhone, with a strict face match");

  const release = loadZKPV().ZKPV;
  release.TEST_ROOTS.attestation = null;
  const refused = release.verifyBundle(Array.from(fixtureBundle("tier2")));
  assert.equal(refused.status, "invalid");
  assert.match(refused.reason, /read by camera, and its attestation is not rooted in Apple's or Google's attestation key/);
  assert.match(release.verifyBundle(Array.from(fixtureBundle("aadhaar"))).reason, /has a face match, and its attestation is not rooted/);
});

test("a proof is refused under a circuit of another document family", () => {
  const b = Buffer.from(fixtureBundle("tier2"));
  const other = ZKPV.VKS.find((e) => e.family === "aadhaar" && e.label.includes(" 1 disclosure"));
  Buffer.from(other.hash.slice(2), "hex").copy(b, 5);
  assert.equal(verify(b).status, "invalid");
});

test("disclosed fields are read by document layout, and not at all when the document type is hidden", () => {
  const d = new Array(180).fill(0);
  assert.equal(ZKPV.mrzLayout(d, 100), null);
  d[0] = 1; d[90] = "P".charCodeAt(0);
  assert.deepEqual(Array.from(ZKPV.mrzLayout(d, 100).name), [5, 44]);
  d[90] = "I".charCodeAt(0);
  assert.deepEqual(Array.from(ZKPV.mrzLayout(d, 100).name), [60, 90]);
  assert.deepEqual(Array.from(ZKPV.mrzLayout(d, 101).name), [5, 44]);
});
