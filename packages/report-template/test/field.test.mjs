// Tests ZKPV.makeField, ZKPV.Fr and ZKPV.Fq against BigInt arithmetic.
import test from "node:test";
import assert from "node:assert/strict";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "10"] });
const MODS = {
  Fr: 21888242871839275222246405745257275088548364400416034343698204186575808495617n,
  Fq: 21888242871839275222246405745257275088696311157297823662689037894645226208583n,
};

let seed = 0x12345678;
function rnd32() { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed; }
function rndBig(bits) { let x = 0n; for (let i = 0; i < Math.ceil(bits / 32); i++) x = (x << 32n) | BigInt(rnd32()); return x & ((1n << BigInt(bits)) - 1n); }
const mod = (a, p) => ((a % p) + p) % p;
function modPow(b, e, p) { let r = 1n; b = mod(b, p); while (e > 0n) { if (e & 1n) r = r * b % p; b = b * b % p; e >>= 1n; } return r; }
const hex64 = (x) => "0x" + x.toString(16).padStart(64, "0");
const toBytes = (x) => { const o = []; for (let i = 31; i >= 0; i--) o.unshift(Number((x >> BigInt(8 * (31 - i))) & 0xffn)); return o; };

for (const name of ["Fr", "Fq"]) {
  const F = ZKPV[name], p = MODS[name];
  const el = (x) => F.fromHex(hex64(mod(x, p)));
  const big = (a) => BigInt(F.toHex(a));
  const samples = () => {
    const out = [0n, 1n, 2n, p - 1n, p - 2n, (p - 1n) / 2n, 1n << 200n, (1n << 253n) % p];
    for (let i = 0; i < 60; i++) out.push(rndBig(254) % p);
    return out;
  };

  test(name + ": constants and modulus", () => {
    assert.equal(big(F.ZERO), 0n);
    assert.equal(big(F.ONE), 1n);
    assert.deepEqual([...F.MODULUS_BYTES], toBytes(p));
    const N0 = F._N0, W = 1n << 24n;
    assert.equal(mod(BigInt(N0) * (p % W), W), W - 1n, "N0 = -p^-1 mod 2^24");
    assert.equal(BigInt(F.toHex(F._R2)) === 0n, false);
    const raw = F._R2; let v = 0n; for (let i = 10; i >= 0; i--) v = (v << 24n) + BigInt(raw[i]);
    assert.equal(v, modPow(2n, 528n, p), "R^2 mod p with R = 2^264");
  });

  test(name + ": add/sub/mul/sqr/neg against BigInt", () => {
    const xs = samples();
    for (let i = 0; i < xs.length; i++) {
      const a = xs[i], b = xs[(i * 7 + 3) % xs.length], ea = el(a), eb = el(b);
      assert.equal(big(F.add(ea, eb)), mod(a + b, p));
      assert.equal(big(F.sub(ea, eb)), mod(a - b, p));
      assert.equal(big(F.mul(ea, eb)), mod(a * b, p));
      assert.equal(big(F.sqr(ea)), mod(a * a, p));
      assert.equal(big(F.neg(ea)), mod(-a, p));
    }
  });

  test(name + ": 4000 random mul/sqr/add/sub, including near-modulus and sparse values", () => {
    const pick = () => {
      const k = rnd32() % 4;
      if (k === 0) return p - 1n - rndBig(rnd32() % 64);
      if (k === 1) return rndBig(rnd32() % 254 + 1) % p;
      if (k === 2) return (1n << BigInt(rnd32() % 254)) % p;
      return rndBig(254) % p;
    };
    for (let i = 0; i < 4000; i++) {
      const a = pick(), b = pick(), ea = el(a), eb = el(b);
      assert.equal(big(F.mul(ea, eb)), a * b % p);
      assert.equal(big(F.sqr(ea)), a * a % p);
      assert.equal(big(F.add(ea, eb)), mod(a + b, p));
      assert.equal(big(F.sub(ea, eb)), mod(a - b, p));
    }
  });

  test(name + ": operations do not mutate arguments", () => {
    const a = el(12345n), b = el(p - 7n), a0 = F.toHex(a), b0 = F.toHex(b);
    F.add(a, b); F.sub(a, b); F.mul(a, b); F.sqr(a); F.neg(a); F.inv(a); F.pow(a, 5); F.batchInv([a, b]);
    assert.equal(F.toHex(a), a0); assert.equal(F.toHex(b), b0);
  });

  test(name + ": inv, pow, batchInv", () => {
    const xs = samples().slice(0, 30);
    for (const a of xs) {
      const ea = el(a);
      assert.equal(big(F.inv(ea)), a === 0n ? 0n : modPow(a, p - 2n, p));
      for (const e of [0, 1, 2, 3, 17, 65537, 2147483647]) assert.equal(big(F.pow(ea, e)), modPow(a, BigInt(e), p));
    }
    const arr = xs.map(el), inv = F.batchInv(arr);
    assert.equal(inv.length, arr.length);
    for (let i = 0; i < xs.length; i++) assert.equal(big(inv[i]), xs[i] === 0n ? 0n : modPow(xs[i], p - 2n, p));
    assert.equal(F.batchInv([]).length, 0);
    assert.equal(big(F.batchInv([F.ZERO])[0]), 0n);
    assert.equal(F.isZero(F.inv(F.ZERO)), true);
  });

  test(name + ": fromBytes/toBytes/fromHex/toHex", () => {
    const allFF = new Array(32).fill(255);
    const cases = [0n, 1n, p - 1n, p, p + 1n, 2n * p + 5n, (1n << 256n) - 1n, rndBig(256), rndBig(256), rndBig(255)];
    for (const x of cases) {
      const bytes = toBytes(x);
      assert.equal(big(F.fromBytes(bytes, 0)), mod(x, p), "fromBytes " + x);
      assert.equal(big(F.fromBytes(Uint8Array.from([9, 9, 9, ...bytes]), 3)), mod(x, p), "fromBytes with offset");
      assert.equal(big(F.fromHex(hex64(x))), mod(x, p));
      assert.equal(big(F.fromHex(x.toString(16))), mod(x, p), "bare hex");
      assert.deepEqual([...F.toBytes(F.fromBytes(bytes, 0))], toBytes(mod(x, p)));
      assert.equal(F.toHex(F.fromBytes(bytes, 0)), hex64(mod(x, p)));
    }
    assert.equal(big(F.fromBytes(allFF, 0)), mod((1n << 256n) - 1n, p));
    assert.equal(F.toBytes(F.ONE).length, 32);
    assert.ok(Array.isArray(F.toBytes(F.ONE)));
    assert.equal(F.toHex(F.fromHex("0X0A")), hex64(10n));
    assert.equal(F.toHex(F.fromHex("")), hex64(0n));
    assert.throws(() => F.fromHex("0x" + "1".repeat(65)));
    assert.throws(() => F.fromHex("0xzz"));
  });

  test(name + ": fromInt, eq, isZero", () => {
    for (const n of [0, 1, -1, 2, -2, 255, -255, 16777215, 16777216, -16777216, 2147483647, -2147483647, 123456789, -987654321]) {
      assert.equal(big(F.fromInt(n)), mod(BigInt(n), p), "fromInt " + n);
    }
    assert.throws(() => F.fromInt(2147483648));
    assert.throws(() => F.fromInt(1.5));
    assert.equal(F.eq(F.fromInt(-1), el(p - 1n)), true);
    assert.equal(F.eq(F.fromInt(3), F.fromInt(4)), false);
    assert.equal(F.isZero(F.sub(F.fromInt(5), F.fromInt(5))), true);
    assert.equal(F.isZero(F.ONE), false);
  });
}

test("makeField works for another modulus", () => {
  const p = (1n << 127n) - 1n, F = ZKPV.makeField(hex64(p));
  const a = rndBig(126), b = rndBig(126);
  const big = (e) => BigInt(F.toHex(e));
  assert.equal(big(F.mul(F.fromHex(hex64(a)), F.fromHex(hex64(b)))), a * b % p);
  assert.equal(big(F.inv(F.fromHex(hex64(a)))), modPow(a, p - 2n, p));
});
