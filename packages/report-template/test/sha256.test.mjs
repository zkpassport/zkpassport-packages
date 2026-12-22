import test from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "35"] });
const hex = (a) => Buffer.from(a).toString("hex");

test("sha256 matches node crypto for every length 0..300 and some long inputs", () => {
  for (let n = 0; n <= 300; n++) {
    const b = crypto.randomBytes(n);
    assert.equal(hex(ZKPV.sha256(Array.from(b))), crypto.createHash("sha256").update(b).digest("hex"), "length " + n);
  }
  for (const n of [1000, 4096, 65537]) {
    const b = crypto.randomBytes(n);
    assert.equal(hex(ZKPV.sha256(Array.from(b))), crypto.createHash("sha256").update(b).digest("hex"));
  }
});

test("sha256Field drops the last byte (zkPassport scope hash of zkpassport.id)", () => {
  assert.equal(hex(ZKPV.sha256Field(Array.from(Buffer.from("zkpassport.id")))), "008d535e2a7f4ee38a4d12aa88bcf21d2c2f6fa051d12eafba6655bf37e8c11c");
});
