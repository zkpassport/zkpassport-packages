import test from "node:test";
import assert from "node:assert/strict";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "30"] });
const hex = (b) => Buffer.from(b).toString("hex");

test("keccak256 matches @noble/hashes for lengths around the 136-byte rate", () => {
  for (const n of [0, 1, 31, 32, 64, 135, 136, 137, 271, 272, 273, 1000, 4096]) {
    const data = new Uint8Array(n);
    for (let i = 0; i < n; i++) data[i] = (i * 131 + n * 7) & 0xff;
    assert.equal(hex(ZKPV.keccak256(Array.from(data))), hex(keccak_256(data)), "length " + n);
    assert.equal(hex(ZKPV.keccak256(data)), hex(keccak_256(data)), "Uint8Array length " + n);
  }
});

test("keccak256 of empty input is the known constant", () => {
  assert.equal(hex(ZKPV.keccak256([])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
});
