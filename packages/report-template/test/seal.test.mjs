// Sealed identity: the SDK seals the DISCLOSE record with a key made from the holder's details and the request.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";
import { sealedFixture } from "../scripts/zkp-fixture.mjs";
import crypto from "crypto";
import { unsealIdentity, sealIdentity, saltedDiscloseRecord, commitmentOf } from "../scripts/seal.mjs";
import { fixtureParts } from "../scripts/zkp-fixture.mjs";

const REQ = { website: "zkpassport.id", subscope: "bigproof" };
const HOLDER = { name: "JOHNNY SILVERHAND", birthDate: "1988-11-12", documentNumber: "PA1234567", ...REQ };
const { bundle, sealed } = sealedFixture("all_subproofs", REQ);
const { ZKPV } = loadZKPV();

test("the sealed bundle still verifies; the holder rows say Encrypted and the statements stay readable", () => {
  const r = ZKPV.verifyBundle(Array.from(bundle));
  assert.equal(r.status, "valid", r.reason);
  assert.equal(r.sealed, true);
  const v = Object.fromEntries(r.fields.map((f) => [f.name, f.value]));
  assert.equal(v.holderName, "Encrypted");
  assert.equal(v.birthDate, "Encrypted");
  assert.equal(v.documentNumber, "Encrypted");
  assert.equal(v.nationality, "Encrypted");
  assert.equal(v.claim1, "Nationality is one of: AUS, FRA, USA, GBR");
  assert.equal(Buffer.from(bundle).includes(Buffer.from("SILVERHAND")), false);
});

test("the holder's details open the record, in any reasonable spelling, and it matches the proof's commitment", () => {
  const { identity } = unsealIdentity(sealed, { ...HOLDER, name: "johnny  silverhand", documentNumber: "pa 1234567" });
  assert.deepEqual(identity, { name: "JOHNNY SILVERHAND", nationality: "AUS", documentNumber: "PA1234567", birthDate: "1988-11-12" });
});

test("salted scheme (proposed): the salt is sealed with the record, opens with the details, and the commitment checks", () => {
  // Synthetic: today's circuits do not make salted commitments, so the commitment here is computed, not proven.
  const parts = fixtureParts("all_subproofs");
  const rec = parts.committed.subarray(0, 3 + 180);
  const salt = crypto.randomBytes(32);
  const salted = saltedDiscloseRecord(Buffer.from(rec), salt);
  const committed = Buffer.concat([salted, parts.committed.subarray(rec.length)]);
  const commitments = [commitmentOf(salted)];
  const s = sealIdentity({ committed, commitments, facts: HOLDER }).sealed;
  assert.equal(s.scheme, "salted-v1");
  const opened = unsealIdentity(s, HOLDER);
  assert.equal(opened.scheme, "salted-v1");
  assert.equal(opened.identity.name, "JOHNNY SILVERHAND");
  assert.deepEqual(opened.record.subarray(3, 35), salt);
  assert.notDeepEqual(commitmentOf(Buffer.from(rec)), commitments[0]);
});

test("wrong details, another bank or application, or a changed record do not open it", () => {
  assert.throws(() => unsealIdentity(sealed, { ...HOLDER, birthDate: "1988-11-13" }), /do not open/);
  assert.throws(() => unsealIdentity(sealed, { ...HOLDER, website: "other.bank" }), /do not open/);
  assert.throws(() => unsealIdentity(sealed, { ...HOLDER, subscope: "another-application" }), /do not open/);
  const t = JSON.parse(JSON.stringify(sealed));
  const ct = Buffer.from(t.payload.ct, "base64"); ct[10] ^= 1; t.payload.ct = ct.toString("base64");
  assert.throws(() => unsealIdentity(t, HOLDER));
  const c = JSON.parse(JSON.stringify(sealed)); c.commitment = "0x" + "00".repeat(32);
  assert.throws(() => unsealIdentity(c, HOLDER));
});
