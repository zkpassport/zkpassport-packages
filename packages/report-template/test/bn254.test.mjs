// Tests ZKPV.G1, ZKPV.G2 and ZKPV.pairingCheck against @noble/curves bn254.
import test from "node:test";
import assert from "node:assert/strict";
import { bn254 } from "@noble/curves/bn254.js";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "10", "20"] });
const { Fq, Fr, G1, G2 } = ZKPV;
const { Fp2, Fp12 } = bn254.fields;
const P1 = bn254.G1.Point, P2 = bn254.G2.Point;
const p = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const r = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const X = 4965661367192848881n;

let seed = 0x9e3779b9;
function rnd32() { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed; }
function rndBig(bits) { let x = 0n; for (let i = 0; i < Math.ceil(bits / 32); i++) x = (x << 32n) | BigInt(rnd32()); return x & ((1n << BigInt(bits)) - 1n); }
const rndScalar = () => rndBig(256) % r;
const hex64 = (x) => "0x" + x.toString(16).padStart(64, "0");
const fq = (x) => Fq.fromHex(hex64(x));
const fr = (x) => Fr.fromHex(hex64(x));
const big = (e) => BigInt(Fq.toHex(e));
const toBytes = (x) => { const o = []; for (let i = 0; i < 32; i++) o.push(Number((x >> BigInt(8 * (31 - i))) & 0xffn)); return o; };

function g1(P) { if (P.is0()) return G1.INF; const a = P.toAffine(); return G1.fromAffine(fq(a.x), fq(a.y)); }
function g1Jac(P) { const k = rndScalar() % 1000n + 2n; return G1.add(g1(P.subtract(P1.BASE.multiply(k))), g1(P1.BASE.multiply(k))); }
function g2(Q) { const a = Q.toAffine(); return G2.fromCoords(fq(a.x.c0), fq(a.x.c1), fq(a.y.c0), fq(a.y.c1)); }
function same(mine, P) {
  const a = G1.toAffine(mine);
  if (P.is0()) return a.inf === true;
  const e = P.toAffine();
  return a.inf === false && big(a.x) === e.x && big(a.y) === e.y;
}
const randG1 = () => P1.BASE.multiply(rndScalar() || 1n);
const randG2 = () => P2.BASE.multiply(rndScalar() || 1n);
function gtToNoble(f) {
  const c2 = (x) => Fp2.create({ c0: big(x[0]), c1: big(x[1]) });
  const c6 = (x) => ({ c0: c2(x[0]), c1: c2(x[1]), c2: c2(x[2]) });
  return Fp12.create({ c0: c6(f[0]), c1: c6(f[1]) });
}

test("G1: generator, infinity, toAffine", () => {
  assert.ok(same(G1.GEN, P1.BASE));
  assert.ok(G1.isInf(G1.INF));
  assert.equal(G1.isInf(G1.GEN), false);
  const a = G1.toAffine(G1.INF);
  assert.equal(a.inf, true); assert.equal(Fq.isZero(a.x), true); assert.equal(Fq.isZero(a.y), true);
  assert.ok(G1.isInf(G1.fromAffine(Fq.ZERO, Fq.ZERO)));
});

test("G1: add/dbl/neg/eq against noble for random points", () => {
  for (let i = 0; i < 20; i++) {
    const A = randG1(), B = randG1(), a = g1Jac(A), b = g1Jac(B);
    assert.ok(same(G1.add(a, b), A.add(B)));
    assert.ok(same(G1.dbl(a), A.double()));
    assert.ok(same(G1.neg(a), A.negate()));
    assert.ok(G1.eq(a, g1(A)));
    assert.equal(G1.eq(a, b), false);
  }
});

test("G1: edge cases", () => {
  const A = randG1(), a = g1Jac(A), inf = G1.INF;
  assert.ok(same(G1.add(a, inf), A));
  assert.ok(same(G1.add(inf, a), A));
  assert.ok(G1.isInf(G1.add(inf, inf)));
  assert.ok(G1.isInf(G1.dbl(inf)));
  assert.ok(G1.isInf(G1.neg(inf)));
  assert.ok(same(G1.add(a, g1(A)), A.double()), "P + P via add");
  assert.ok(G1.isInf(G1.add(a, G1.neg(g1(A)))), "P + -P");
  assert.ok(G1.eq(inf, G1.INF));
  assert.equal(G1.eq(inf, a), false);
  assert.equal(G1.eq(a, inf), false);
  assert.ok(G1.isInf(G1.mul(a, Fr.ZERO)), "zero scalar");
  assert.ok(G1.isInf(G1.mul(inf, fr(12345n))), "infinity times scalar");
  assert.ok(same(G1.mul(a, fr(r - 1n)), A.negate()), "scalar r - 1");
  assert.ok(same(G1.mul(a, Fr.ONE), A));
  assert.ok(same(G1.mul(a, fr(2n)), A.double()));
});

test("G1: mul against noble", () => {
  for (let i = 0; i < 10; i++) {
    const A = randG1(), s = rndScalar();
    assert.ok(same(G1.mul(g1Jac(A), fr(s)), s === 0n ? P1.ZERO : A.multiply(s)));
  }
  assert.ok(same(G1.mul(G1.GEN, fr((1n << 253n) + 12345n)), P1.BASE.multiply((1n << 253n) + 12345n)));
});

function checkMsm(As, ss) {
  let exp = P1.ZERO;
  for (let i = 0; i < As.length; i++) if (ss[i] !== 0n && !As[i].is0()) exp = exp.add(As[i].multiply(ss[i]));
  const got = G1.msm(As.map((A, i) => (i % 2 ? g1Jac(A) : g1(A))), ss.map(fr));
  assert.ok(same(got, exp), "msm of size " + As.length);
}

test("G1: msm sizes 0, 1, 2, 62, 100", () => {
  assert.ok(G1.isInf(G1.msm([], [])));
  for (const n of [1, 2, 3, 62, 100]) {
    const As = [], ss = [];
    for (let i = 0; i < n; i++) { As.push(randG1()); ss.push(rndScalar()); }
    checkMsm(As, ss);
  }
});

test("G1: msm with infinity, zero scalars, repeated and opposite points", () => {
  const A = randG1(), B = randG1();
  checkMsm([A, A, A], [rndScalar(), rndScalar(), rndScalar()]);
  checkMsm([A, A], [5n, 5n]);
  checkMsm([A, A.negate()], [7n, 7n]);
  checkMsm([A, A], [3n, r - 3n]);
  checkMsm([A, P1.ZERO, B, A], [rndScalar(), rndScalar(), 0n, rndScalar()]);
  checkMsm([A, B], [0n, 0n]);
  checkMsm([A, B, A, B, A, B], [1n, 1n, 1n, 1n, r - 1n, 2n]);
  const As = [], ss = [];
  for (let i = 0; i < 62; i++) { As.push(i % 3 ? A : B); ss.push(i % 5 ? rndScalar() : r - 1n); }
  checkMsm(As, ss);
  assert.throws(() => G1.msm([G1.GEN], []));
});

test("G1: msm does not mutate its inputs", () => {
  const a = g1Jac(randG1()), s = fr(rndScalar()), before = Fq.toHex(a[0]) + Fr.toHex(s);
  G1.msm([a, a], [s, s]); G1.mul(a, s); G1.add(a, a); G1.dbl(a); G1.neg(a);
  assert.equal(Fq.toHex(a[0]) + Fr.toHex(s), before);
});

test("G1: fromAffine/fromBytes validation", () => {
  const A = randG1().toAffine();
  const ok = G1.fromBytes([...toBytes(A.x), ...toBytes(A.y)], 0);
  assert.ok(same(ok, P1.fromAffine(A)));
  assert.ok(same(G1.fromBytes([7, 7, ...toBytes(A.x), ...toBytes(A.y)], 2), P1.fromAffine(A)), "offset");
  assert.ok(G1.isInf(G1.fromBytes(new Array(64).fill(0), 0)));
  assert.throws(() => G1.fromBytes([...toBytes(A.x), ...toBytes((A.y + 1n) % p)], 0), /point not on curve/);
  assert.throws(() => G1.fromBytes([...toBytes(1n), ...toBytes(3n)], 0), /point not on curve/);
  assert.throws(() => G1.fromBytes([...toBytes(0n), ...toBytes(1n)], 0), /point not on curve/);
  assert.throws(() => G1.fromBytes([...toBytes(A.x + p), ...toBytes(A.y)], 0), "x >= p is rejected");
  assert.throws(() => G1.fromBytes([...toBytes(A.x), ...toBytes(A.y + p)], 0), "y >= p is rejected");
  assert.throws(() => G1.fromAffine(fq(1n), fq(3n)), /point not on curve/);
  assert.ok(same(G1.fromAffine(fq(1n), fq(p - 2n)), P1.BASE.negate()));
});

test("bn254 constants match BigInt recomputation", () => {
  const c = ZKPV._bn254;
  const mul2 = (a, b) => [((a[0] * b[0] - a[1] * b[1]) % p + p) % p, (a[0] * b[1] + a[1] * b[0]) % p];
  const pow2 = (a, e) => { let o = [1n, 0n]; while (e > 0n) { if (e & 1n) o = mul2(o, a); a = mul2(a, a); e >>= 1n; } return o; };
  for (let k = 1; k <= 3; k++) for (let i = 1; i <= 5; i++) {
    const g = pow2([9n, 1n], BigInt(i) * (p ** BigInt(k) - 1n) / 6n);
    assert.deepEqual([...c.GAMMA_HEX[k][i - 1]].map(BigInt), g, "gamma " + k + "," + i);
  }
  let v = 0n; for (let i = c.ATE_NAF.length - 1; i >= 0; i--) v = 2n * v + BigInt(c.ATE_NAF[i]);
  assert.equal(v, 6n * X + 2n);
  assert.equal(BigInt(c.SIX_X_SQ_HEX), 6n * X * X);
  const b = P2.BASE.toAffine(), lhs = Fp2.sqr(b.y), rhs = Fp2.add(Fp2.mul(Fp2.sqr(b.x), b.x), Fp2.create({ c0: big(c.BTWIST[0]), c1: big(c.BTWIST[1]) }));
  assert.ok(Fp2.eql(lhs, rhs), "b' = 3/(9+u)");
});

test("G2: fromCoords validation and EVM coordinate order", () => {
  const Q = randG2().toAffine();
  g2(P2.fromAffine(Q));
  assert.equal(G2.fromCoords(Fq.ZERO, Fq.ZERO, Fq.ZERO, Fq.ZERO).inf, true);
  assert.throws(() => G2.fromCoords(fq(Q.x.c0), fq(Q.x.c1), fq(Q.y.c0), fq((Q.y.c1 + 1n) % p)), /point not on curve/);
  assert.throws(() => G2.fromCoords(fq(Q.x.c1), fq(Q.x.c0), fq(Q.y.c1), fq(Q.y.c0)), "swapped re/im is not on the twist");
  // EIP-197 encodes each Fp2 coordinate as (im, re). Decode the generator as the precompile would.
  const evm = [
    "0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2", "0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
    "0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b", "0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
  ].map(Fq.fromHex);
  const gen = G2.fromCoords(evm[1], evm[0], evm[3], evm[2]);
  const G = P2.BASE.toAffine();
  assert.equal(big(gen.x[0]), G.x.c0); assert.equal(big(gen.x[1]), G.x.c1);
  // The [x]G2 point of the Aztec SRS, as the Solidity Honk verifiers store it (x_im, x_re, y_im, y_re).
  const srs = [
    "0x260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1", "0x0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0",
    "0x04fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4", "0x22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55",
  ].map(Fq.fromHex);
  G2.fromCoords(srs[1], srs[0], srs[3], srs[2]);
  assert.throws(() => G2.fromCoords(srs[0], srs[1], srs[2], srs[3]));
});

test("G2: fromCoords rejects twist points outside the r-torsion subgroup", () => {
  const b = Fp2.create({ c0: big(ZKPV._bn254.BTWIST[0]), c1: big(ZKPV._bn254.BTWIST[1]) });
  let found = 0;
  for (let x0 = 1n; found < 3 && x0 < 100n; x0++) {
    const x = Fp2.create({ c0: x0, c1: 3n });
    let y;
    try { y = Fp2.sqrt(Fp2.add(Fp2.mul(Fp2.sqr(x), x), b)); } catch (e) { continue; }
    if (!y || !Fp2.eql(Fp2.sqr(y), Fp2.add(Fp2.mul(Fp2.sqr(x), x), b))) continue;
    found++;
    assert.throws(() => G2.fromCoords(fq(x.c0), fq(x.c1), fq(y.c0), fq(y.c1)), /subgroup/);
  }
  assert.equal(found, 3);
});

test("pairing: GT values equal noble's pairing, bilinearity", () => {
  for (let i = 0; i < 3; i++) {
    const A = randG1(), B = randG2(), a = rndScalar(), b = rndScalar();
    const e = gtToNoble(ZKPV._bn254.pairing(g1Jac(A), g2(B)));
    assert.ok(Fp12.eql(e, bn254.pairing(A, B)), "e(P, Q) equals noble");
    const eab = gtToNoble(ZKPV._bn254.pairing(g1(A.multiply(a)), g2(B.multiply(b))));
    assert.ok(Fp12.eql(eab, Fp12.pow(e, (a * b) % r)), "e(aP, bQ) = e(P, Q)^(ab)");
    assert.equal(Fp12.eql(e, Fp12.ONE), false);
  }
});

test("pairingCheck: true and perturbed cases", () => {
  for (let i = 0; i < 3; i++) {
    const P = randG1(), Q = randG2(), a = rndScalar();
    assert.equal(ZKPV.pairingCheck([g1(P.multiply(a)), g1(P.negate())], [g2(Q), g2(Q.multiply(a))]), true);
    assert.equal(ZKPV.pairingCheck([g1(P.multiply(a + 1n)), g1(P.negate())], [g2(Q), g2(Q.multiply(a))]), false);
    assert.equal(ZKPV.pairingCheck([g1(P.multiply(a)), g1(P)], [g2(Q), g2(Q.multiply(a))]), false);
    assert.equal(ZKPV.pairingCheck([g1(P.multiply(a)), g1(P.negate())], [g2(Q), g2(Q.multiply(a).double())]), false);
  }
  const P = randG1(), Q = randG2();
  assert.equal(ZKPV.pairingCheck([g1(P)], [g2(Q)]), false);
  assert.equal(ZKPV.pairingCheck([], []), true);
  assert.equal(ZKPV.pairingCheck([G1.INF], [g2(Q)]), true);
  assert.equal(ZKPV.pairingCheck([g1(P)], [G2.fromCoords(Fq.ZERO, Fq.ZERO, Fq.ZERO, Fq.ZERO)]), true);
  assert.equal(ZKPV.pairingCheck([g1(P), G1.INF, g1(P.negate())], [g2(Q), g2(Q), g2(Q)]), true);
  assert.equal(ZKPV.pairingCheck([g1(P), g1(P), g1(P.multiply(3n).negate())], [g2(Q), g2(Q.double()), g2(Q)]), true);
  assert.throws(() => ZKPV.pairingCheck([g1(P)], []));
});

test("pairingCheck: EVM 0x08 input shape used by Solidity Honk verifiers", () => {
  // KZG check e(P0, G2) * e(P1, [tau]G2) == 1 with P0 = [tau]A and P1 = -A, encoded as the 384-byte precompile input.
  const tau = rndScalar(), A = randG1(), Gx = P2.BASE.multiply(tau);
  const enc = (P, Q) => { const a = P.toAffine(), q = Q.toAffine(); return [a.x, a.y, q.x.c1, q.x.c0, q.y.c1, q.y.c0].flatMap(toBytes); };
  const run = (input) => {
    const g1s = [], g2s = [];
    for (let o = 0; o < input.length; o += 192) {
      g1s.push(G1.fromBytes(input, o));
      const w = (k) => Fq.fromBytes(input, o + 64 + 32 * k);
      g2s.push(G2.fromCoords(w(1), w(0), w(3), w(2)));
    }
    return ZKPV.pairingCheck(g1s, g2s);
  };
  const good = [...enc(A.multiply(tau), P2.BASE), ...enc(A.negate(), Gx)];
  assert.equal(input2noble(good), true);
  assert.equal(run(good), true);
  const bad = [...enc(A.multiply(tau + 1n), P2.BASE), ...enc(A.negate(), Gx)];
  assert.equal(run(bad), false);
  function input2noble(input) {
    const pairs = [];
    for (let o = 0; o < input.length; o += 192) {
      const w = (k) => BigInt("0x" + Buffer.from(input.slice(o + 32 * k, o + 32 * k + 32)).toString("hex"));
      pairs.push({ g1: P1.fromAffine({ x: w(0), y: w(1) }), g2: P2.fromAffine({ x: Fp2.create({ c0: w(3), c1: w(2) }), y: Fp2.create({ c0: w(5), c1: w(4) }) }) });
    }
    return Fp12.eql(bn254.pairingBatch(pairs), Fp12.ONE);
  }
});
