// Test-only BigInt implementation of the SPEC.md math API (Fr, Fq, G1, G2, pairingCheck), backed by @noble/curves.
// Lets the verifier core be tested independently of the ES5 limb implementation.
import { bn254 } from "@noble/curves/bn254.js";
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
function mod(a, p) { a %= p; return a < 0n ? a + p : a; }
function modPow(b, e, p) { let r = 1n; b = mod(b, p); while (e > 0n) { if (e & 1n) r = r * b % p; b = b * b % p; e >>= 1n; } return r; }
function bytesToBig(bytes, off) { let x = 0n; for (let i = 0; i < 32; i++) x = (x << 8n) | BigInt(bytes[off + i]); return x; }
function bigToBytes(x) { const out = new Array(32); for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; } return out; }
export function makeStubField(p) {
  const F = {
    ZERO: { v: 0n }, ONE: { v: 1n },
    fromHex: (s) => ({ v: mod(BigInt(s.startsWith("0x") ? s : "0x" + s), p) }),
    fromBytes: (b, off) => ({ v: mod(bytesToBig(b, off || 0), p) }),
    toBytes: (a) => bigToBytes(a.v),
    toHex: (a) => "0x" + a.v.toString(16).padStart(64, "0"),
    fromInt: (n) => ({ v: mod(BigInt(n), p) }),
    add: (a, b) => ({ v: mod(a.v + b.v, p) }), sub: (a, b) => ({ v: mod(a.v - b.v, p) }), mul: (a, b) => ({ v: a.v * b.v % p }),
    sqr: (a) => ({ v: a.v * a.v % p }), neg: (a) => ({ v: mod(-a.v, p) }),
    inv: (a) => ({ v: a.v === 0n ? 0n : modPow(a.v, p - 2n, p) }),
    pow: (a, e) => ({ v: modPow(a.v, BigInt(e), p) }),
    eq: (a, b) => a.v === b.v, isZero: (a) => a.v === 0n,
    batchInv: (arr) => arr.map((a) => ({ v: a.v === 0n ? 0n : modPow(a.v, p - 2n, p) })),
    MODULUS_BYTES: bigToBytes(p),
  };
  return F;
}
export function installStubMath(ZKPV) {
  const Fr = makeStubField(R), Fq = makeStubField(Q);
  const Pt = bn254.G1.Point;
  const G1 = {
    INF: Pt.ZERO, GEN: Pt.BASE,
    fromAffine(x, y) { if (x.v === 0n && y.v === 0n) return Pt.ZERO; const p = Pt.fromAffine({ x: x.v, y: y.v }); p.assertValidity(); return p; },
    fromBytes(b, off) { off = off || 0; return G1.fromAffine(Fq.fromBytes(b, off), Fq.fromBytes(b, off + 32)); },
    add: (a, b) => a.add(b), neg: (a) => a.negate(), dbl: (a) => a.double(),
    mul: (a, s) => (s.v === 0n || a.is0() ? Pt.ZERO : a.multiplyUnsafe(s.v)),
    eq: (a, b) => a.equals(b), isInf: (a) => a.is0(),
    msm(points, scalars) { let acc = Pt.ZERO; for (let i = 0; i < points.length; i++) acc = acc.add(G1.mul(points[i], scalars[i])); return acc; },
    toAffine(a) { if (a.is0()) return { x: Fq.ZERO, y: Fq.ZERO, inf: true }; const t = a.toAffine(); return { x: { v: t.x }, y: { v: t.y }, inf: false }; },
  };
  const G2 = {
    fromCoords(xRe, xIm, yRe, yIm) { const p = bn254.G2.Point.fromAffine({ x: bn254.fields.Fp2.create({ c0: xRe.v, c1: xIm.v }), y: bn254.fields.Fp2.create({ c0: yRe.v, c1: yIm.v }) }); p.assertValidity(); return p; },
  };
  ZKPV.Fr = Fr; ZKPV.Fq = Fq; ZKPV.G1 = G1; ZKPV.G2 = G2;
  ZKPV.pairingCheck = (g1s, g2s) => bn254.fields.Fp12.eql(bn254.pairingBatch(g1s.map((g1, i) => ({ g1, g2: g2s[i] }))), bn254.fields.Fp12.ONE);
  return ZKPV;
}
