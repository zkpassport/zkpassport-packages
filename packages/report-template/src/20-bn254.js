/* 20-bn254.js: BN254 G1 (Jacobian coordinates), G2 (affine points on the D-type twist y^2 = x^3 + 3/(9+u))
 * and the optimal ate pairing check with the semantics of the EVM 0x08 precompile.
 * Tower: Fp2 = Fq[u]/(u^2+1), Fp6 = Fp2[v]/(v^3-(9+u)), Fp12 = Fp6[w]/(w^2-v), the same tower as @noble/curves and EIP-197. */
(function () {
  var Fq = ZKPV.Fq, Fr = ZKPV.Fr;
  var mul = Fq._mul, sqr = Fq._sqr, add = Fq._add, sub = Fq._sub, neg = Fq._neg, half = Fq._half, finv = Fq._inv;
  var cpy = Fq._copy, fe = Fq._alloc, isZ = Fq._isZero, feq = Fq._eq;
  var ONE = Fq.ONE, ZERO = Fq.ZERO;
  var B_G1 = Fq.fromInt(3);

  /* ---------------- G1: points are [X, Y, Z] Jacobian, infinity when Z = 0 ---------------- */
  function pt() { return [fe(), fe(), fe()]; }
  function ptCopy(a, o) { cpy(a[0], o[0]); cpy(a[1], o[1]); cpy(a[2], o[2]); }
  function ptSetInf(o) { cpy(ONE, o[0]); cpy(ONE, o[1]); cpy(ZERO, o[2]); }
  function ptClone(a) { var o = pt(); ptCopy(a, o); return o; }

  var dA = fe(), dB = fe(), dC = fe(), dD = fe(), dE = fe(), dF = fe(), dT = fe(), dX = fe();
  function jdbl(P, O) {
    var X = P[0], Y = P[1], Z = P[2];
    sqr(X, dA); sqr(Y, dB); sqr(dB, dC);
    add(X, dB, dT); sqr(dT, dT); sub(dT, dA, dT); sub(dT, dC, dT); add(dT, dT, dD);
    add(dA, dA, dE); add(dE, dA, dE); sqr(dE, dF);
    add(dD, dD, dT); sub(dF, dT, dX);
    mul(Y, Z, dT); add(dT, dT, O[2]);
    sub(dD, dX, dT); mul(dE, dT, dT);
    add(dC, dC, dC); add(dC, dC, dC); add(dC, dC, dC);
    sub(dT, dC, O[1]); cpy(dX, O[0]);
  }

  var aZ1Z1 = fe(), aZ2Z2 = fe(), aU1 = fe(), aU2 = fe(), aS1 = fe(), aS2 = fe(), aH = fe(), aI = fe(), aJ = fe(), aR = fe(), aV = fe(), aX = fe(), aY = fe(), aZ = fe(), aT = fe();
  function jadd(P, Q, O) {
    if (isZ(P[2])) { ptCopy(Q, O); return; }
    if (isZ(Q[2])) { ptCopy(P, O); return; }
    sqr(P[2], aZ1Z1); sqr(Q[2], aZ2Z2);
    mul(P[0], aZ2Z2, aU1); mul(Q[0], aZ1Z1, aU2);
    mul(P[1], Q[2], aS1); mul(aS1, aZ2Z2, aS1);
    mul(Q[1], P[2], aS2); mul(aS2, aZ1Z1, aS2);
    sub(aU2, aU1, aH); sub(aS2, aS1, aR);
    if (isZ(aH)) { if (isZ(aR)) jdbl(P, O); else ptSetInf(O); return; }
    add(aR, aR, aR);
    add(aH, aH, aI); sqr(aI, aI); mul(aH, aI, aJ); mul(aU1, aI, aV);
    sqr(aR, aX); sub(aX, aJ, aX); sub(aX, aV, aX); sub(aX, aV, aX);
    sub(aV, aX, aY); mul(aR, aY, aY); mul(aS1, aJ, aT); add(aT, aT, aT); sub(aY, aT, aY);
    add(P[2], Q[2], aZ); sqr(aZ, aZ); sub(aZ, aZ1Z1, aZ); sub(aZ, aZ2Z2, aZ); mul(aZ, aH, aZ);
    cpy(aX, O[0]); cpy(aY, O[1]); cpy(aZ, O[2]);
  }

  function jmadd(P, x, y, O) {
    if (isZ(P[2])) { cpy(x, O[0]); cpy(y, O[1]); cpy(ONE, O[2]); return; }
    sqr(P[2], aZ1Z1); mul(x, aZ1Z1, aU2); mul(y, P[2], aS2); mul(aS2, aZ1Z1, aS2);
    sub(aU2, P[0], aH); sub(aS2, P[1], aR);
    if (isZ(aH)) { if (isZ(aR)) jdbl(P, O); else ptSetInf(O); return; }
    add(aR, aR, aR);
    sqr(aH, aU1); add(aU1, aU1, aI); add(aI, aI, aI);
    mul(P[0], aI, aV);
    add(P[2], aH, aZ); sqr(aZ, aZ); sub(aZ, aZ1Z1, aZ); sub(aZ, aU1, aZ);
    mul(aH, aI, aJ);
    sqr(aR, aX); sub(aX, aJ, aX); sub(aX, aV, aX); sub(aX, aV, aX);
    sub(aV, aX, aY); mul(aR, aY, aY); mul(P[1], aJ, aT); add(aT, aT, aT); sub(aY, aT, aY);
    cpy(aX, O[0]); cpy(aY, O[1]); cpy(aZ, O[2]);
  }

  function onCurveG1(x, y) {
    var l = fe(), r = fe();
    sqr(y, l); sqr(x, r); mul(r, x, r); add(r, B_G1, r);
    return feq(l, r);
  }

  function lessThanModulus(bytes, off, mod) {
    for (var i = 0; i < 32; i++) {
      var b = bytes[off + i] & 255;
      if (b < mod[i]) return true;
      if (b > mod[i]) return false;
    }
    return false;
  }

  function getBits(l, pos, c, mask) {
    var li = (pos / 24) | 0, sh = pos - li * 24, v;
    if (li >= 11) return 0;
    v = l[li] >>> sh;
    if (sh + c > 24 && li + 1 < 11) v = v | (l[li + 1] << (24 - sh));
    return v & mask;
  }

  function msm(points, scalars) {
    if (!points || !scalars || points.length !== scalars.length) throw new Error("msm: arrays of equal length expected");
    var n = points.length, i, j, k, src = [], zs = [], sl = [];
    for (i = 0; i < n; i++) {
      if (isZ(points[i][2]) || Fr.isZero(scalars[i])) continue;
      var l = Fr._alloc();
      Fr._fromMont(scalars[i], l);
      src.push(points[i]); zs.push(points[i][2]); sl.push(l);
    }
    var m = src.length, res = pt();
    ptSetInf(res);
    if (m === 0) return res;
    var zinv = Fq.batchInv(zs), t = fe(), xs = [], ys = [], nys = [];
    for (i = 0; i < m; i++) {
      var x = fe(), y = fe(), ny = fe();
      sqr(zinv[i], t); mul(src[i][0], t, x); mul(t, zinv[i], t); mul(src[i][1], t, y); neg(y, ny);
      xs.push(x); ys.push(y); nys.push(ny);
    }
    var c = 1, best = -1, cc, cost;
    for (cc = 1; cc <= 16; cc++) {
      cost = (Math.ceil(254 / cc) + 1) * (m * 11 + (1 << cc) * 16);
      if (best < 0 || cost < best) { best = cost; c = cc; }
    }
    var nw = Math.ceil(254 / c) + 1, hb = 1 << (c - 1), full = 1 << c, mask = full - 1;
    var dig = new Int32Array(m * nw);
    for (i = 0; i < m; i++) {
      var carry = 0, v;
      for (j = 0; j < nw; j++) {
        v = getBits(sl[i], j * c, c, mask) + carry;
        if (v > hb) { v -= full; carry = 1; } else carry = 0;
        dig[i * nw + j] = v;
      }
    }
    var buckets = [], used = new Uint8Array(hb), run = pt(), sum = pt();
    for (k = 0; k < hb; k++) buckets.push(pt());
    for (j = nw - 1; j >= 0; j--) {
      if (!isZ(res[2])) for (k = 0; k < c; k++) jdbl(res, res);
      for (k = 0; k < hb; k++) used[k] = 0;
      var top = -1;
      for (i = 0; i < m; i++) {
        var d = dig[i * nw + j];
        if (d === 0) continue;
        var bi = d > 0 ? d - 1 : -d - 1, yy = d > 0 ? ys[i] : nys[i], bk = buckets[bi];
        if (used[bi]) jmadd(bk, xs[i], yy, bk);
        else { cpy(xs[i], bk[0]); cpy(yy, bk[1]); cpy(ONE, bk[2]); used[bi] = 1; if (bi > top) top = bi; }
      }
      if (top < 0) continue;
      ptSetInf(run); ptSetInf(sum);
      for (k = top; k >= 0; k--) {
        if (used[k]) jadd(run, buckets[k], run);
        jadd(sum, run, sum);
      }
      jadd(res, sum, res);
    }
    return res;
  }

  var G1 = {};
  G1.INF = pt(); ptSetInf(G1.INF);
  G1.GEN = [Fq.fromInt(1), Fq.fromInt(2), Fq.fromInt(1)];
  G1.fromAffine = function (x, y) {
    if (isZ(x) && isZ(y)) return ptClone(G1.INF);
    if (!onCurveG1(x, y)) throw new Error("point not on curve");
    var o = pt();
    cpy(x, o[0]); cpy(y, o[1]); cpy(ONE, o[2]);
    return o;
  };
  G1.fromBytes = function (bytes, offset) {
    var off = offset || 0, mod = Fq.MODULUS_BYTES;
    if (!lessThanModulus(bytes, off, mod) || !lessThanModulus(bytes, off + 32, mod)) throw new Error("point not on curve");
    return G1.fromAffine(Fq.fromBytes(bytes, off), Fq.fromBytes(bytes, off + 32));
  };
  G1.add = function (P, Q) { var o = pt(); jadd(P, Q, o); return o; };
  G1.dbl = function (P) { var o = pt(); jdbl(P, o); return o; };
  G1.neg = function (P) { var o = pt(); cpy(P[0], o[0]); neg(P[1], o[1]); cpy(P[2], o[2]); return o; };
  G1.mul = function (P, s) { return msm([P], [s]); };
  G1.msm = msm;
  G1.isInf = function (P) { return isZ(P[2]); };
  G1.eq = function (P, Q) {
    var pi = isZ(P[2]), qi = isZ(Q[2]);
    if (pi || qi) return pi && qi;
    var z1 = fe(), z2 = fe(), l = fe(), r = fe();
    sqr(P[2], z1); sqr(Q[2], z2);
    mul(P[0], z2, l); mul(Q[0], z1, r);
    if (!feq(l, r)) return false;
    mul(z1, P[2], z1); mul(z2, Q[2], z2);
    mul(P[1], z2, l); mul(Q[1], z1, r);
    return feq(l, r);
  };
  G1.toAffine = function (P) {
    if (isZ(P[2])) return { x: fe(), y: fe(), inf: true };
    var zi = fe(), z2 = fe(), x = fe(), y = fe();
    finv(P[2], zi); sqr(zi, z2); mul(P[0], z2, x); mul(z2, zi, z2); mul(P[1], z2, y);
    return { x: x, y: y, inf: false };
  };
  ZKPV.G1 = G1;

  /* ---------------- Fp2 = Fq[u]/(u^2+1): [re, im] ---------------- */
  function f2() { return [fe(), fe()]; }
  function f2of(re, im) { var o = f2(); cpy(re, o[0]); cpy(im, o[1]); return o; }
  function f2hex(re, im) { return [Fq.fromHex(re), Fq.fromHex(im)]; }
  function f2copy(a, o) { cpy(a[0], o[0]); cpy(a[1], o[1]); }
  function f2add(a, b, o) { add(a[0], b[0], o[0]); add(a[1], b[1], o[1]); }
  function f2sub(a, b, o) { sub(a[0], b[0], o[0]); sub(a[1], b[1], o[1]); }
  function f2neg(a, o) { neg(a[0], o[0]); neg(a[1], o[1]); }
  function f2dbl(a, o) { add(a[0], a[0], o[0]); add(a[1], a[1], o[1]); }
  function f2half(a, o) { half(a[0], o[0]); half(a[1], o[1]); }
  function f2conj(a, o) { cpy(a[0], o[0]); neg(a[1], o[1]); }
  function f2isZ(a) { return isZ(a[0]) && isZ(a[1]); }
  function f2eq(a, b) { return feq(a[0], b[0]) && feq(a[1], b[1]); }
  function f2mulFp(a, s, o) { mul(a[0], s, o[0]); mul(a[1], s, o[1]); }
  var m2a = fe(), m2b = fe(), m2c = fe(), m2d = fe();
  function f2mul(a, b, o) {
    mul(a[0], b[0], m2a); mul(a[1], b[1], m2b);
    add(a[0], a[1], m2c); add(b[0], b[1], m2d); mul(m2c, m2d, m2c);
    sub(m2c, m2a, m2c); sub(m2c, m2b, o[1]); sub(m2a, m2b, o[0]);
  }
  var s2a = fe(), s2b = fe(), s2c = fe();
  function f2sqr(a, o) {
    add(a[0], a[1], s2a); sub(a[0], a[1], s2b); mul(a[0], a[1], s2c);
    mul(s2a, s2b, o[0]); add(s2c, s2c, o[1]);
  }
  var x2a = fe(), x2b = fe();
  function f2mulXi(a, o) {
    add(a[0], a[0], x2a); add(x2a, x2a, x2a); add(x2a, x2a, x2a); add(x2a, a[0], x2a);
    add(a[1], a[1], x2b); add(x2b, x2b, x2b); add(x2b, x2b, x2b); add(x2b, a[1], x2b);
    add(x2b, a[0], x2b); sub(x2a, a[1], o[0]); cpy(x2b, o[1]);
  }
  var i2a = fe(), i2b = fe();
  function f2inv(a, o) {
    sqr(a[0], i2a); sqr(a[1], i2b); add(i2a, i2b, i2a); finv(i2a, i2a);
    mul(a[0], i2a, o[0]); mul(a[1], i2a, i2b); neg(i2b, o[1]);
  }

  /* ---------------- Fp6 = Fp2[v]/(v^3 - xi): [c0, c1, c2] ---------------- */
  function f6() { return [f2(), f2(), f2()]; }
  function f6copy(a, o) { f2copy(a[0], o[0]); f2copy(a[1], o[1]); f2copy(a[2], o[2]); }
  function f6add(a, b, o) { f2add(a[0], b[0], o[0]); f2add(a[1], b[1], o[1]); f2add(a[2], b[2], o[2]); }
  function f6sub(a, b, o) { f2sub(a[0], b[0], o[0]); f2sub(a[1], b[1], o[1]); f2sub(a[2], b[2], o[2]); }
  function f6neg(a, o) { f2neg(a[0], o[0]); f2neg(a[1], o[1]); f2neg(a[2], o[2]); }
  var m6t0 = f2(), m6t1 = f2(), m6t2 = f2(), m6u = f2(), m6v = f2(), m6c0 = f2(), m6c1 = f2();
  function f6mul(a, b, o) {
    f2mul(a[0], b[0], m6t0); f2mul(a[1], b[1], m6t1); f2mul(a[2], b[2], m6t2);
    f2add(a[1], a[2], m6u); f2add(b[1], b[2], m6v); f2mul(m6u, m6v, m6c0);
    f2sub(m6c0, m6t1, m6c0); f2sub(m6c0, m6t2, m6c0); f2mulXi(m6c0, m6c0); f2add(m6c0, m6t0, m6c0);
    f2add(a[0], a[1], m6u); f2add(b[0], b[1], m6v); f2mul(m6u, m6v, m6c1);
    f2sub(m6c1, m6t0, m6c1); f2sub(m6c1, m6t1, m6c1); f2mulXi(m6t2, m6u); f2add(m6c1, m6u, m6c1);
    f2add(a[0], a[2], m6u); f2add(b[0], b[2], m6v); f2mul(m6u, m6v, o[2]);
    f2sub(o[2], m6t0, o[2]); f2sub(o[2], m6t2, o[2]); f2add(o[2], m6t1, o[2]);
    f2copy(m6c0, o[0]); f2copy(m6c1, o[1]);
  }
  var q6s0 = f2(), q6s1 = f2(), q6s2 = f2(), q6s3 = f2(), q6s4 = f2();
  function f6sqr(a, o) {
    f2sqr(a[0], q6s0);
    f2mul(a[0], a[1], q6s1); f2dbl(q6s1, q6s1);
    f2sub(a[0], a[1], q6s2); f2add(q6s2, a[2], q6s2); f2sqr(q6s2, q6s2);
    f2mul(a[1], a[2], q6s3); f2dbl(q6s3, q6s3);
    f2sqr(a[2], q6s4);
    f2add(q6s1, q6s2, o[2]); f2add(o[2], q6s3, o[2]); f2sub(o[2], q6s0, o[2]); f2sub(o[2], q6s4, o[2]);
    f2mulXi(q6s3, q6s3); f2add(q6s0, q6s3, o[0]);
    f2mulXi(q6s4, q6s4); f2add(q6s1, q6s4, o[1]);
  }
  var b6t0 = f2(), b6t1 = f2(), b6u = f2(), b6v = f2(), b6c0 = f2(), b6c1 = f2();
  function f6mulBy01(a, b0, b1, o) {
    f2mul(a[0], b0, b6t0); f2mul(a[1], b1, b6t1);
    f2add(a[1], a[2], b6u); f2mul(b6u, b1, b6c0); f2sub(b6c0, b6t1, b6c0); f2mulXi(b6c0, b6c0); f2add(b6c0, b6t0, b6c0);
    f2add(a[0], a[1], b6u); f2add(b0, b1, b6v); f2mul(b6u, b6v, b6c1); f2sub(b6c1, b6t0, b6c1); f2sub(b6c1, b6t1, b6c1);
    f2add(a[0], a[2], b6u); f2mul(b6u, b0, o[2]); f2sub(o[2], b6t0, o[2]); f2add(o[2], b6t1, o[2]);
    f2copy(b6c0, o[0]); f2copy(b6c1, o[1]);
  }
  function f6mulBy0(a, b0, o) { f2mul(a[0], b0, o[0]); f2mul(a[1], b0, o[1]); f2mul(a[2], b0, o[2]); }
  var v6t = f2();
  function f6mulByV(a, o) { f2mulXi(a[2], v6t); f2copy(a[1], o[2]); f2copy(a[0], o[1]); f2copy(v6t, o[0]); }
  var n6t0 = f2(), n6t1 = f2(), n6t2 = f2(), n6u = f2(), n6d = f2();
  function f6inv(a, o) {
    f2sqr(a[0], n6t0); f2mul(a[1], a[2], n6u); f2mulXi(n6u, n6u); f2sub(n6t0, n6u, n6t0);
    f2sqr(a[2], n6t1); f2mulXi(n6t1, n6t1); f2mul(a[0], a[1], n6u); f2sub(n6t1, n6u, n6t1);
    f2sqr(a[1], n6t2); f2mul(a[0], a[2], n6u); f2sub(n6t2, n6u, n6t2);
    f2mul(a[2], n6t1, n6d); f2mul(a[1], n6t2, n6u); f2add(n6d, n6u, n6d); f2mulXi(n6d, n6d);
    f2mul(a[0], n6t0, n6u); f2add(n6d, n6u, n6d); f2inv(n6d, n6d);
    f2mul(n6t0, n6d, o[0]); f2mul(n6t1, n6d, o[1]); f2mul(n6t2, n6d, o[2]);
  }

  /* ---------------- Fp12 = Fp6[w]/(w^2 - v): [g, h] = g + h w ---------------- */
  function f12() { return [f6(), f6()]; }
  function f12one() { var o = f12(); cpy(ONE, o[0][0][0]); return o; }
  function f12copy(a, o) { f6copy(a[0], o[0]); f6copy(a[1], o[1]); }
  var m12a = f6(), m12b = f6(), m12c = f6(), m12d = f6();
  function f12mul(a, b, o) {
    f6mul(a[0], b[0], m12a); f6mul(a[1], b[1], m12b);
    f6add(a[0], a[1], m12c); f6add(b[0], b[1], m12d); f6mul(m12c, m12d, m12c);
    f6sub(m12c, m12a, m12c); f6sub(m12c, m12b, o[1]);
    f6mulByV(m12b, m12b); f6add(m12a, m12b, o[0]);
  }
  var q12a = f6(), q12b = f6(), q12c = f6();
  function f12sqr(a, o) {
    f6mul(a[0], a[1], q12a);
    f6add(a[0], a[1], q12b); f6mulByV(a[1], q12c); f6add(q12c, a[0], q12c);
    f6mul(q12b, q12c, q12b); f6sub(q12b, q12a, q12b); f6mulByV(q12a, q12c); f6sub(q12b, q12c, o[0]);
    f6add(q12a, q12a, o[1]);
  }
  var l12a = f6(), l12b = f6(), l12c = f6(), l12s = f2();
  function f12mulLine(f, l0, l1, l3) {
    f6mulBy0(f[0], l0, l12a);
    f6mulBy01(f[1], l1, l3, l12b);
    f6add(f[0], f[1], l12c); f2add(l0, l1, l12s); f6mulBy01(l12c, l12s, l3, l12c);
    f6sub(l12c, l12a, l12c); f6sub(l12c, l12b, f[1]);
    f6mulByV(l12b, l12b); f6add(l12a, l12b, f[0]);
  }
  function f12conj(a, o) { f6copy(a[0], o[0]); f6neg(a[1], o[1]); }
  var j12a = f6(), j12b = f6();
  function f12inv(a, o) {
    f6sqr(a[0], j12a); f6sqr(a[1], j12b); f6mulByV(j12b, j12b); f6sub(j12a, j12b, j12a); f6inv(j12a, j12a);
    f6mul(a[0], j12a, o[0]); f6mul(a[1], j12a, j12b); f6neg(j12b, o[1]);
  }
  function f12isOne(a) {
    if (!feq(a[0][0][0], ONE) || !isZ(a[0][0][1])) return false;
    return f2isZ(a[0][1]) && f2isZ(a[0][2]) && f2isZ(a[1][0]) && f2isZ(a[1][1]) && f2isZ(a[1][2]);
  }

  var GAMMA_HEX = [null,
    [["0x1284b71c2865a7dfe8b99fdd76e68b605c521e08292f2176d60b35dadcc9e470", "0x246996f3b4fae7e6a6327cfe12150b8e747992778eeec7e5ca5cf05f80f362ac"],
      ["0x2fb347984f7911f74c0bec3cf559b143b78cc310c2c3330c99e39557176f553d", "0x16c9e55061ebae204ba4cc8bd75a079432ae2a1d0b7c9dce1665d51c640fcba2"],
      ["0x063cf305489af5dcdc5ec698b6e2f9b9dbaae0eda9c95998dc54014671a0135a", "0x07c03cbcac41049a0704b5a7ec796f2b21807dc98fa25bd282d37f632623b0e3"],
      ["0x05b54f5e64eea80180f3c0b75a181e84d33365f7be94ec72848a1f55921ea762", "0x2c145edbe7fd8aee9f3a80b03b0b1c923685d2ea1bdec763c13b4711cd2b8126"],
      ["0x0183c1e74f798649e93a3661a4353ff4425c459b55aa1bd32ea2c810eab7692f", "0x12acf2ca76fd0675a27fb246c7729f7db080cb99678e2ac024c6b8ee6e0c2c4b"]],
    [["0x30644e72e131a0295e6dd9e7e0acccb0c28f069fbb966e3de4bd44e5607cfd49", "0x0000000000000000000000000000000000000000000000000000000000000000"],
      ["0x30644e72e131a0295e6dd9e7e0acccb0c28f069fbb966e3de4bd44e5607cfd48", "0x0000000000000000000000000000000000000000000000000000000000000000"],
      ["0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd46", "0x0000000000000000000000000000000000000000000000000000000000000000"],
      ["0x000000000000000059e26bcea0d48bacd4f263f1acdb5c4f5763473177fffffe", "0x0000000000000000000000000000000000000000000000000000000000000000"],
      ["0x000000000000000059e26bcea0d48bacd4f263f1acdb5c4f5763473177ffffff", "0x0000000000000000000000000000000000000000000000000000000000000000"]],
    [["0x19dc81cfcc82e4bbefe9608cd0acaa90894cb38dbe55d24ae86f7d391ed4a67f", "0x00abf8b60be77d7306cbeee33576139d7f03a5e397d439ec7694aa2bf4c0c101"],
      ["0x0856e078b755ef0abaff1c77959f25ac805ffd3d5d6942d37b746ee87bdcfb6d", "0x04f1de41b3d1766fa9f30e6dec26094f0fdf31bf98ff2631380cab2baaa586de"],
      ["0x2a275b6d9896aa4cdbf17f1dca9e5ea3bbd689a3bea870f45fcc8ad066dce9ed", "0x28a411b634f09b8fb14b900e9507e9327600ecc7d8cf6ebab94d0cb3b2594c64"],
      ["0x0bc58c6611c08dab19bee0f7b5b2444ee633094575b06bcb0e1a92bc3ccbf066", "0x23d5e999e1910a12feb0f6ef0cd21d04a44a9e08737f96e55fe3ed9d730c239f"],
      ["0x13c49044952c0905711699fa3b4d3f692ed68098967c84a5ebde847076261b43", "0x16db366a59b1dd0b9fb1b2282a48633d3e2ddaea200280211f25041384282499"]]];
  var GAM = [null];
  (function () {
    for (var k = 1; k <= 3; k++) {
      var row = [];
      for (var i = 0; i < 5; i++) row.push(f2hex(GAMMA_HEX[k][i][0], GAMMA_HEX[k][i][1]));
      GAM.push(row);
    }
  })();
  function frobC(x, odd, g, o) {
    if (odd) f2conj(x, o); else f2copy(x, o);
    if (g) f2mul(o, g, o);
  }
  function f12frob(a, k, o) {
    var odd = k & 1, G = GAM[k];
    frobC(a[0][0], odd, null, o[0][0]);
    frobC(a[1][0], odd, G[0], o[1][0]);
    frobC(a[0][1], odd, G[1], o[0][1]);
    frobC(a[1][1], odd, G[2], o[1][1]);
    frobC(a[0][2], odd, G[3], o[0][2]);
    frobC(a[1][2], odd, G[4], o[1][2]);
  }

  var cA2 = f2(), cB2 = f2(), cS = f2(), cT3 = f2(), cT4 = f2(), cT5 = f2(), cT6 = f2(), cT7 = f2(), cT8 = f2(), cT9 = f2(), cU = f2();
  function fp4sq(a, b, first, second) {
    f2sqr(a, cA2); f2sqr(b, cB2);
    f2add(a, b, cS); f2sqr(cS, cS); f2sub(cS, cA2, cS); f2sub(cS, cB2, second);
    f2mulXi(cB2, first); f2add(first, cA2, first);
  }
  function cycOut(t, x, minus, o) {
    if (minus) f2sub(t, x, cU); else f2add(t, x, cU);
    f2dbl(cU, cU); f2add(cU, t, o);
  }
  function f12cycSqr(a, o) {
    var g = a[0], h = a[1];
    fp4sq(g[0], h[1], cT3, cT4);
    fp4sq(h[0], g[2], cT5, cT6);
    fp4sq(g[1], h[2], cT7, cT8);
    f2mulXi(cT8, cT9);
    cycOut(cT3, g[0], true, o[0][0]);
    cycOut(cT5, g[1], true, o[0][1]);
    cycOut(cT7, g[2], true, o[0][2]);
    cycOut(cT9, h[0], false, o[1][0]);
    cycOut(cT4, h[1], false, o[1][1]);
    cycOut(cT6, h[2], false, o[1][2]);
  }

  function M(a, b) { var o = f12(); f12mul(a, b, o); return o; }
  function CS(a) { var o = f12(); f12cycSqr(a, o); return o; }
  function CSN(a, n) { var o = f12(); f12cycSqr(a, o); for (var i = 1; i < n; i++) f12cycSqr(o, o); return o; }
  function CONJ(a) { var o = f12(); f12conj(a, o); return o; }
  function FROB(a, k) { var o = f12(); f12frob(a, k, o); return o; }

  function expByX(num) {
    var x10 = CS(num), x100 = CS(x10), x1000 = CS(x100), x10000 = CS(x1000);
    var x10001 = M(x10000, num), x10011 = M(x10001, x10), x10100 = M(x10011, num), x11001 = M(x1000, x10001);
    var x100010 = CS(x10001), x100111 = M(x10011, x10100), x101001 = M(x10, x100111);
    var r = CSN(x100010, 6);
    r = M(M(r, x100), x11001);
    r = M(CSN(r, 7), x11001);
    r = CSN(r, 8);
    r = M(M(r, x101001), x10);
    r = M(CSN(r, 6), x10001);
    r = M(CSN(r, 8), x101001);
    r = M(CSN(r, 6), x101001);
    r = M(CSN(r, 10), x100111);
    r = M(M(CSN(r, 6), x101001), x1000);
    return r;
  }
  function powMinusX(a) { return CONJ(expByX(a)); }

  function finalExp(f) {
    var fi = f12();
    f12inv(f, fi);
    var r0 = M(CONJ(f), fi);
    var r = M(FROB(r0, 2), r0);
    var y1 = CS(powMinusX(r));
    var y2 = M(CS(y1), y1);
    var y4 = powMinusX(y2);
    var y6 = powMinusX(CS(y4));
    var y8 = M(M(CONJ(y6), y4), CONJ(y2));
    var y9 = M(y8, y1);
    return M(FROB(M(CONJ(r), y9), 3), M(FROB(y8, 2), M(FROB(y9, 1), M(M(y8, y4), r))));
  }

  /* ---------------- G2 (affine points on the twist) ---------------- */
  var BTW = f2hex("0x2b149d40ceb8aaae81be18991be06ac3b5b4c5e559dbefa33267e6dc24a138e5", "0x009713b03af0fed4cd2cafadeed8fdf4a74fa084e52d1852e4a2bd0685c315d2");
  var BTW3 = f2(); f2dbl(BTW, BTW3); f2add(BTW3, BTW, BTW3);
  var SIX_X_SQ_HEX = "0x000000000000000000000000000000006f4d8248eeb859fbf83e9682e87cfd46";
  var SIX_X_SQ_BITS = (function () {
    var s = SIX_X_SQ_HEX.substring(2), bits = [], i, j, v, started = false;
    for (i = 0; i < s.length; i++) {
      v = parseInt(s.charAt(i), 16);
      for (j = 3; j >= 0; j--) { var b = (v >> j) & 1; if (b) started = true; if (started) bits.push(b); }
    }
    return bits;
  })();
  var ATE_NAF = [0, 0, 0, 1, 0, 1, 0, -1, 0, 0, -1, 0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0, 0, 1, 0, -1, 0, 0, 0, 0, -1, 0, 0, 1, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, -1, 0, 1, 0, -1, 0, 0, 0, -1, 0, -1, 0, 0, 0, 1, 0, -1, 0, 1];

  function onTwist(x, y) {
    var l = f2(), r = f2();
    f2sqr(y, l); f2sqr(x, r); f2mul(r, x, r); f2add(r, BTW, r);
    return f2eq(l, r);
  }
  function psi(x, y, ox, oy) {
    f2conj(x, ox); f2mul(ox, GAM[1][1], ox);
    f2conj(y, oy); f2mul(oy, GAM[1][2], oy);
  }

  var gA = f2(), gB = f2(), gC = f2(), gD = f2(), gE = f2(), gF = f2(), gT = f2(), gX = f2();
  function g2dbl(P, O) {
    var X = P[0], Y = P[1], Z = P[2];
    f2sqr(X, gA); f2sqr(Y, gB); f2sqr(gB, gC);
    f2add(X, gB, gT); f2sqr(gT, gT); f2sub(gT, gA, gT); f2sub(gT, gC, gT); f2dbl(gT, gD);
    f2dbl(gA, gE); f2add(gE, gA, gE); f2sqr(gE, gF);
    f2dbl(gD, gT); f2sub(gF, gT, gX);
    f2mul(Y, Z, gT); f2dbl(gT, O[2]);
    f2sub(gD, gX, gT); f2mul(gE, gT, gT);
    f2dbl(gC, gC); f2dbl(gC, gC); f2dbl(gC, gC);
    f2sub(gT, gC, O[1]); f2copy(gX, O[0]);
  }
  var hZ1Z1 = f2(), hU2 = f2(), hS2 = f2(), hH = f2(), hR = f2(), hHH = f2(), hI = f2(), hJ = f2(), hV = f2(), hX = f2(), hY = f2(), hZ = f2(), hT = f2();
  function g2madd(P, x, y, O) {
    if (f2isZ(P[2])) { f2copy(x, O[0]); f2copy(y, O[1]); cpy(ONE, O[2][0]); cpy(ZERO, O[2][1]); return; }
    f2sqr(P[2], hZ1Z1); f2mul(x, hZ1Z1, hU2); f2mul(y, P[2], hS2); f2mul(hS2, hZ1Z1, hS2);
    f2sub(hU2, P[0], hH); f2sub(hS2, P[1], hR);
    if (f2isZ(hH)) {
      if (f2isZ(hR)) g2dbl(P, O);
      else { f2copy(x, O[0]); f2copy(y, O[1]); cpy(ZERO, O[2][0]); cpy(ZERO, O[2][1]); }
      return;
    }
    f2dbl(hR, hR);
    f2sqr(hH, hHH); f2dbl(hHH, hI); f2dbl(hI, hI);
    f2mul(P[0], hI, hV);
    f2add(P[2], hH, hZ); f2sqr(hZ, hZ); f2sub(hZ, hZ1Z1, hZ); f2sub(hZ, hHH, hZ);
    f2mul(hH, hI, hJ);
    f2sqr(hR, hX); f2sub(hX, hJ, hX); f2sub(hX, hV, hX); f2sub(hX, hV, hX);
    f2sub(hV, hX, hY); f2mul(hR, hY, hY); f2mul(P[1], hJ, hT); f2dbl(hT, hT); f2sub(hY, hT, hY);
    f2copy(hX, O[0]); f2copy(hY, O[1]); f2copy(hZ, O[2]);
  }
  function g2InSubgroup(x, y) {
    var T = [f2of(x[0], x[1]), f2of(y[0], y[1]), f2()], i;
    cpy(ONE, T[2][0]);
    for (i = 1; i < SIX_X_SQ_BITS.length; i++) {
      g2dbl(T, T);
      if (SIX_X_SQ_BITS[i]) g2madd(T, x, y, T);
    }
    if (f2isZ(T[2])) return false;
    var px = f2(), py = f2(), z2 = f2(), l = f2();
    psi(x, y, px, py);
    f2sqr(T[2], z2); f2mul(px, z2, l);
    if (!f2eq(l, T[0])) return false;
    f2mul(z2, T[2], z2); f2mul(py, z2, l);
    return f2eq(l, T[1]);
  }

  var G2 = {};
  G2.fromCoords = function (xRe, xIm, yRe, yIm) {
    var x = f2of(xRe, xIm), y = f2of(yRe, yIm);
    if (f2isZ(x) && f2isZ(y)) return { x: x, y: y, inf: true };
    if (!onTwist(x, y)) throw new Error("point not on curve");
    if (!g2InSubgroup(x, y)) throw new Error("point not in G2 subgroup");
    return { x: x, y: y, inf: false };
  };
  G2.isInf = function (Q) { return Q.inf; };
  ZKPV.G2 = G2;

  /* ---------------- Miller loop (homogeneous projective T on the twist) ---------------- */
  var L0 = f2(), L1 = f2(), L3 = f2();
  var dsA = f2(), dsB = f2(), dsC = f2(), dsE = f2(), dsF = f2(), dsG = f2(), dsH = f2(), dsJ = f2(), dsT = f2(), dsU = f2();
  function dblStep(s) {
    var X = s.X, Y = s.Y, Z = s.Z;
    f2mul(X, Y, dsA); f2half(dsA, dsA);
    f2sqr(Y, dsB); f2sqr(Z, dsC);
    f2mul(dsC, BTW3, dsE);
    f2dbl(dsE, dsF); f2add(dsF, dsE, dsF);
    f2add(dsB, dsF, dsG); f2half(dsG, dsG);
    f2add(Y, Z, dsH); f2sqr(dsH, dsH); f2sub(dsH, dsB, dsH); f2sub(dsH, dsC, dsH);
    f2sub(dsE, dsB, L3);
    f2sqr(X, dsJ);
    f2mulFp(dsH, s.nyP, L0); f2mulFp(dsJ, s.x3P, L1);
    f2sub(dsB, dsF, dsT); f2mul(dsA, dsT, X);
    f2sqr(dsG, dsT); f2sqr(dsE, dsU); f2dbl(dsU, dsC); f2add(dsC, dsU, dsC); f2sub(dsT, dsC, Y);
    f2mul(dsB, dsH, Z);
  }
  var asTh = f2(), asLa = f2(), asC = f2(), asD = f2(), asE = f2(), asF = f2(), asG = f2(), asH = f2(), asT = f2(), asU = f2();
  function addStep(s, qx, qy, update) {
    var X = s.X, Y = s.Y, Z = s.Z;
    f2mul(qy, Z, asT); f2sub(Y, asT, asTh);
    f2mul(qx, Z, asT); f2sub(X, asT, asLa);
    f2mulFp(asLa, s.nyP, L0); f2mulFp(asTh, s.xP, L1);
    f2mul(asLa, qy, asT); f2mul(asTh, qx, asU); f2sub(asT, asU, L3);
    if (!update) return;
    f2sqr(asTh, asC); f2sqr(asLa, asD); f2mul(asLa, asD, asE); f2mul(Z, asC, asF); f2mul(X, asD, asG);
    f2add(asE, asF, asH); f2dbl(asG, asT); f2sub(asH, asT, asH);
    f2mul(asLa, asH, X);
    f2sub(asG, asH, asT); f2mul(asTh, asT, asT); f2mul(Y, asE, asU); f2sub(asT, asU, Y);
    f2mul(Z, asE, Z);
  }

  function millerLoop(states) {
    var f = f12one(), i, j, s, d, n = states.length, first = true;
    for (i = ATE_NAF.length - 2; i >= 0; i--) {
      if (!first) f12sqr(f, f);
      first = false;
      for (j = 0; j < n; j++) { dblStep(states[j]); f12mulLine(f, L0, L1, L3); }
      d = ATE_NAF[i];
      if (d !== 0) {
        for (j = 0; j < n; j++) {
          s = states[j];
          addStep(s, s.qx, d > 0 ? s.qy : s.nqy, true);
          f12mulLine(f, L0, L1, L3);
        }
      }
    }
    var q1x = f2(), q1y = f2(), q2x = f2(), q2y = f2();
    for (j = 0; j < n; j++) {
      s = states[j];
      psi(s.qx, s.qy, q1x, q1y);
      addStep(s, q1x, q1y, true);
      f12mulLine(f, L0, L1, L3);
      f2mul(s.qx, GAM[2][1], q2x); f2mul(s.qy, GAM[2][2], q2y); f2neg(q2y, q2y);
      addStep(s, q2x, q2y, false);
      f12mulLine(f, L0, L1, L3);
    }
    return f;
  }

  function prepare(g1s, g2s) {
    if (!g1s || !g2s || g1s.length !== g2s.length) throw new Error("pairingCheck: arrays of equal length expected");
    var states = [], i;
    for (i = 0; i < g1s.length; i++) {
      var P = g1s[i], Q = g2s[i];
      if (isZ(P[2]) || Q.inf) continue;
      var a = G1.toAffine(P), s = { xP: a.x, x3P: fe(), nyP: fe(), qx: Q.x, qy: Q.y, nqy: f2(), X: f2(), Y: f2(), Z: f2() };
      add(a.x, a.x, s.x3P); add(s.x3P, a.x, s.x3P); neg(a.y, s.nyP);
      f2neg(Q.y, s.nqy); f2copy(Q.x, s.X); f2copy(Q.y, s.Y); cpy(ONE, s.Z[0]);
      states.push(s);
    }
    return states;
  }

  ZKPV.pairingCheck = function (g1s, g2s) {
    var states = prepare(g1s, g2s);
    if (states.length === 0) return true;
    return f12isOne(finalExp(millerLoop(states)));
  };

  ZKPV._bn254 = {
    GAMMA_HEX: GAMMA_HEX, ATE_NAF: ATE_NAF, SIX_X_SQ_HEX: SIX_X_SQ_HEX, BTWIST: BTW,
    pairing: function (P, Q) {
      var states = prepare([P], [Q]);
      if (states.length === 0) return f12one();
      return finalExp(millerLoop(states));
    },
    f12mul: function (a, b) { return M(a, b); },
    f12inv: function (a) { var o = f12(); f12inv(a, o); return o; },
    f12sqr: function (a) { var o = f12(); f12sqr(a, o); return o; },
    f12frob: FROB, f12cycSqr: CS, finalExp: finalExp, f12isOne: f12isOne
  };
})();
