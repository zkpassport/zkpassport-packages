import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "70"] });
const C = ZKPV.fieldCheck;
const word = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");

test("decimalToHex matches BigInt for small and 254-bit values", () => {
  for (const d of ["0", "1", "15", "16", "18465", "4294967296", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]) {
    assert.equal(C.decimalToHex(d), BigInt(d).toString(16), d);
  }
});

test("hex, decimal and flag fields compare against the proven value", () => {
  assert.equal(C.compare("nonce", word(0x4821), "0x4821").ok, true);
  assert.equal(C.compare("nonce", word(0x4821), " 0X004821 ").ok, true);
  assert.equal(C.compare("nonce", word(0x4821), "18465").ok, true);
  assert.equal(C.compare("nonce", word(0x4821), "0x4822").ok, false);
  assert.equal(C.compare("nonce", word(0x4821), "").ok, false);
  assert.equal(C.compare("nonce", word(0x4821), "about 18k").ok, false);
  assert.equal(C.compare("over18", word(1), "Yes").ok, true);
  assert.equal(C.compare("over18", word(1), "No").ok, false);
  assert.equal(C.compare("over18", word(0), "no").ok, true);
  assert.equal(C.compare("over18", word(1), "maybe").ok, false);
  const big = "0x293ad2fd279ec24231c61fd7460518b903b9d0f09b87cab9b170a3de0fd77b75";
  assert.equal(C.compare("nullifier", big, big.toUpperCase().replace("0X", "0x")).ok, true);
  assert.equal(C.compare("nullifier", big, BigInt(big).toString(10)).ok, true);
});
