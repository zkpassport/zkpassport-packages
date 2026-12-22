/* UltraHonk verifier (keccak transcript), ported from barretenberg's generated Solidity Honk verifiers (bb 6.0.0; the templates
 * are the same in bb 6.2.0): the ZK verifier (bb -t evm) and the non-ZK verifier (bb -t evm-no-zk).
 * Entry point: ZKPV.honk.verify(vkBytes, proofBytes, publicInputBytes, options) -> { ok, reason }.
 * options.zk: true (default) for -t evm proofs, false for -t evm-no-zk proofs. The caller takes it from the pinned circuit entry. */
(function () {
  var PAIRING_POINTS_SIZE = 8;
  var NUMBER_OF_SUBRELATIONS = 31;
  var NUMBER_OF_ALPHAS = NUMBER_OF_SUBRELATIONS - 1;
  var ZK_BATCHED_RELATION_PARTIAL_LENGTH = 9;
  var BATCHED_RELATION_PARTIAL_LENGTH = 8;
  var NUMBER_OF_ENTITIES = 41;
  var NUMBER_OF_ENTITIES_ZK = 42;
  var NUMBER_UNSHIFTED_ZK = 37;
  var NUMBER_UNSHIFTED = 36;
  var NUMBER_TO_BE_SHIFTED = 5;
  var NUM_VK_POINTS = 28;
  var NUM_WITNESS_ENTITIES = 9;
  var NUM_WITNESS_COMMITMENTS = 8;
  var LIBRA_COMMITMENTS = 3;
  var LIBRA_UNIVARIATES_LENGTH = 9;
  var SHIFTED_COMMITMENTS_START = 30;
  var SHIFTED_COMMITMENTS_START_NO_ZK = 29;
  var PUBLIC_INPUTS_OFFSET = 5;
  var SUBGROUP_SIZE = 256;
  var MAX_LOG_N = 25;
  var PERMUTATION_ARGUMENT_VALUE_SEPARATOR = 268435456;

  var W = {
    SIGMA_1: 0, SIGMA_2: 1, SIGMA_3: 2, SIGMA_4: 3, ID_1: 4, ID_2: 5, ID_3: 6, ID_4: 7, LAGRANGE_FIRST: 8, LAGRANGE_LAST: 9,
    Q_LOOKUP: 10, TABLE_1: 11, TABLE_2: 12, TABLE_3: 13, TABLE_4: 14, Q_M: 15, Q_R: 16, Q_O: 17, Q_C: 18, Q_L: 19, Q_4: 20,
    Q_ARITH: 21, Q_RANGE: 22, Q_ELLIPTIC: 23, Q_MEMORY: 24, Q_NNF: 25, Q_POSEIDON2_EXTERNAL: 26, Q_POSEIDON2_INTERNAL: 27,
    W_L: 28, W_R: 29, W_O: 30, W_4: 31, Z_PERM: 32, LOOKUP_INVERSES: 33, LOOKUP_READ_COUNTS: 34, LOOKUP_READ_TAGS: 35,
    W_L_SHIFT: 36, W_R_SHIFT: 37, W_O_SHIFT: 38, W_4_SHIFT: 39, Z_PERM_SHIFT: 40
  };

  var K = null;
  function constants() {
    if (K) return K;
    var F = ZKPV.Fr, Fq = ZKPV.Fq, i;
    K = {
      NEG_HALF: F.fromHex("0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000000"),
      GRUMPKIN_B_NEG: F.fromInt(17),
      LIMB_SIZE: F.fromHex("0x100000000000000000"),
      SUBLIMB_SHIFT: F.fromInt(16384),
      POSEIDON_DIAG: [
        F.fromHex("0x10dc6e9c006ea38b04b1e03b4bd9490c0d03f98929ca1d7fb56821fd19d3b6e7"),
        F.fromHex("0x0c28145b6a44df3e0149b3d0a30b3bb599df9756d4dd9b84a86b38cfb45a740b"),
        F.fromHex("0x00544b8338791518b2c7645a50392798b21f75bb60e3596170067d00141cac15"),
        F.fromHex("0x222c01175718386f2e2e82eb122789e352e105a3b8fa852613bc534433ee428b")
      ],
      BARY: [
        "0x9d80", "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51", "0x5a0",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31", "0x240",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31", "0x5a0",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51", "0x9d80"
      ],
      BARY8: [
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51", "0x2d0",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff11", "0x90",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff71", "0xf0",
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31", "0x13b0"
      ],
      SUBGROUP_GENERATOR: F.fromHex("0x07b0c561a6148404f086204a9f36ffb0617942546750f230c893619174a57a76"),
      SUBGROUP_GENERATOR_INVERSE: F.fromHex("0x204bd3277422fad364751ad938e2b5e6a54cf8c68712848a692c553d0329f5d6"),
      SMALL: []
    };
    for (i = 0; i < K.BARY.length; i++) K.BARY[i] = F.fromHex(K.BARY[i]);
    for (i = 0; i < K.BARY8.length; i++) K.BARY8[i] = F.fromHex(K.BARY8[i]);
    for (i = 0; i < 10; i++) K.SMALL.push(F.fromInt(i));
    K.G2_GEN = ZKPV.G2.fromCoords(
      Fq.fromHex("0x1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"),
      Fq.fromHex("0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"),
      Fq.fromHex("0x12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"),
      Fq.fromHex("0x090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"));
    K.G2_X = ZKPV.G2.fromCoords(
      Fq.fromHex("0x0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0"),
      Fq.fromHex("0x260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1"),
      Fq.fromHex("0x22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55"),
      Fq.fromHex("0x04fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4"));
    return K;
  }

  function Fail(reason) { this.reason = reason; }
  function fail(reason) { throw new Fail(reason); }

  function word(bytes, off) { var out = new Array(32), i; for (i = 0; i < 32; i++) out[i] = bytes[off + i]; return out; }
  function lessThan(a, b) { var i; for (i = 0; i < 32; i++) { if (a[i] < b[i]) return true; if (a[i] > b[i]) return false; } return false; }
  function topBytesZero(a, n) { var i; for (i = 0; i < n; i++) if (a[i] !== 0) return false; return true; }
  function isZeroWord(a) { return topBytesZero(a, 32); }
  function toInt(a) { var i, v = 0; for (i = 0; i < 26; i++) if (a[i] !== 0) fail("verification key header value too large"); for (i = 26; i < 32; i++) v = v * 256 + a[i]; return v; }
  function hexOf(bytes) { var s = "0x", i, h; for (i = 0; i < bytes.length; i++) { h = bytes[i].toString(16); s += h.length < 2 ? "0" + h : h; } return s; }

  function shiftRight(a, n) {
    var out = new Array(32), byteShift = Math.floor(n / 8), bitShift = n % 8, i, src, hi, lo;
    for (i = 31; i >= 0; i--) {
      src = i - byteShift;
      lo = src >= 0 ? a[src] : 0;
      hi = src - 1 >= 0 ? a[src - 1] : 0;
      out[i] = bitShift === 0 ? lo : (((lo >>> bitShift) | (hi << (8 - bitShift))) & 0xff);
    }
    return out;
  }

  function Reader(bytes) { this.b = bytes; this.off = 0; }
  Reader.prototype.fr = function () {
    if (this.off + 32 > this.b.length) fail("proof too short");
    var w = word(this.b, this.off); this.off += 32;
    if (!lessThan(w, ZKPV.Fr.MODULUS_BYTES)) fail("proof field element out of range");
    return { raw: w, v: ZKPV.Fr.fromBytes(w, 0) };
  };
  Reader.prototype.g1 = function () {
    if (this.off + 64 > this.b.length) fail("proof too short");
    var x = word(this.b, this.off), y = word(this.b, this.off + 32), pt;
    this.off += 64;
    if (!lessThan(x, ZKPV.Fq.MODULUS_BYTES) || !lessThan(y, ZKPV.Fq.MODULUS_BYTES)) fail("proof point coordinate out of range");
    try { pt = ZKPV.G1.fromAffine(ZKPV.Fq.fromBytes(x, 0), ZKPV.Fq.fromBytes(y, 0)); } catch (e) { fail("proof point is not on the curve"); }
    return { x: x, y: y, p: pt };
  };

  function parseVk(vkBytes) {
    var r, logN, nPub, offset, pts = [], i, x, y;
    if (vkBytes.length !== 32 * (3 + 2 * NUM_VK_POINTS)) fail("verification key has the wrong length");
    logN = toInt(word(vkBytes, 0)); nPub = toInt(word(vkBytes, 32)); offset = toInt(word(vkBytes, 64));
    if (logN < 3 || logN > MAX_LOG_N) fail("unsupported circuit size");
    if (nPub < PAIRING_POINTS_SIZE) fail("verification key has too few public inputs");
    for (i = 0; i < NUM_VK_POINTS; i++) {
      x = word(vkBytes, 96 + 64 * i); y = word(vkBytes, 128 + 64 * i);
      if (!lessThan(x, ZKPV.Fq.MODULUS_BYTES) || !lessThan(y, ZKPV.Fq.MODULUS_BYTES)) fail("verification key point out of range");
      try { pts.push(ZKPV.G1.fromAffine(ZKPV.Fq.fromBytes(x, 0), ZKPV.Fq.fromBytes(y, 0))); } catch (e) { fail("verification key point is not on the curve"); }
    }
    return { logN: logN, numPublicInputs: nPub, pubInputsOffset: offset, points: pts, hash: ZKPV.Fr.fromBytes(ZKPV.keccak256(vkBytes), 0) };
  }

  function layout(zk) {
    return zk
      ? { zk: true, relLen: ZK_BATCHED_RELATION_PARTIAL_LENGTH, numEvals: NUMBER_OF_ENTITIES_ZK, evalOffset: 1, unshifted: NUMBER_UNSHIFTED_ZK, shiftedStart: SHIFTED_COMMITMENTS_START }
      : { zk: false, relLen: BATCHED_RELATION_PARTIAL_LENGTH, numEvals: NUMBER_OF_ENTITIES, evalOffset: 0, unshifted: NUMBER_UNSHIFTED, shiftedStart: SHIFTED_COMMITMENTS_START_NO_ZK };
  }

  function expectedProofSize(logN, zk) {
    var n;
    if (zk === false) n = PAIRING_POINTS_SIZE + NUM_WITNESS_COMMITMENTS * 2 + logN * BATCHED_RELATION_PARTIAL_LENGTH + NUMBER_OF_ENTITIES + (logN - 1) * 2 + logN + 2 * 2;
    else n = NUM_WITNESS_ENTITIES * 2 + 2 * 3 + logN * ZK_BATCHED_RELATION_PARTIAL_LENGTH + NUMBER_OF_ENTITIES_ZK + 2 + logN + 4 + (logN - 1) * 2 + 2 * 2 + PAIRING_POINTS_SIZE;
    return n * 32;
  }

  function parseProof(bytes, logN, L) {
    var r = new Reader(bytes), p = {}, i, j, limb, row;
    if (bytes.length !== expectedProofSize(logN, L.zk)) fail("proof has the wrong length for this circuit");
    p.pairing = [];
    for (i = 0; i < PAIRING_POINTS_SIZE; i++) {
      limb = word(bytes, r.off); r.off += 32;
      if (!topBytesZero(limb, i % 2 === 0 ? 15 : 17)) fail("pairing point limb out of range");
      p.pairing.push({ raw: limb, v: ZKPV.Fr.fromBytes(limb, 0) });
    }
    if (L.zk) p.geminiMaskingPoly = r.g1();
    p.w1 = r.g1(); p.w2 = r.g1(); p.w3 = r.g1();
    p.lookupReadCounts = r.g1(); p.lookupReadTags = r.g1(); p.w4 = r.g1(); p.lookupInverses = r.g1(); p.zPerm = r.g1();
    if (L.zk) { p.libraCommitments = [r.g1()]; p.libraSum = r.fr(); }
    p.sumcheckUnivariates = [];
    for (i = 0; i < logN; i++) { row = []; for (j = 0; j < L.relLen; j++) row.push(r.fr()); p.sumcheckUnivariates.push(row); }
    p.sumcheckEvaluations = [];
    for (i = 0; i < L.numEvals; i++) p.sumcheckEvaluations.push(r.fr());
    if (L.zk) { p.libraEvaluation = r.fr(); p.libraCommitments.push(r.g1()); p.libraCommitments.push(r.g1()); }
    p.geminiFoldComms = [];
    for (i = 0; i < logN - 1; i++) p.geminiFoldComms.push(r.g1());
    p.geminiAEvaluations = [];
    for (i = 0; i < logN; i++) p.geminiAEvaluations.push(r.fr());
    if (L.zk) { p.libraPolyEvals = []; for (i = 0; i < 4; i++) p.libraPolyEvals.push(r.fr()); }
    p.shplonkQ = r.g1();
    p.kzgQuotient = r.g1();
    if (r.off !== bytes.length) fail("proof has trailing bytes");
    return p;
  }

  function Hasher() { this.data = []; }
  Hasher.prototype.w = function (b) { var i; for (i = 0; i < 32; i++) this.data.push(b[i]); return this; };
  Hasher.prototype.g = function (pt) { return this.w(pt.x).w(pt.y); };
  Hasher.prototype.f = function (el) { return this.w(ZKPV.Fr.toBytes(el)); };
  Hasher.prototype.challenge = function () { return ZKPV.Fr.fromBytes(ZKPV.keccak256(this.data), 0); };


  function transcript(p, pubWords, vk, L) {
    var F = ZKPV.Fr, t = {}, h, i, j, prev;
    h = new Hasher().w(F.toBytes(vk.hash));
    for (i = 0; i < pubWords.length; i++) h.w(pubWords[i]);
    for (i = 0; i < PAIRING_POINTS_SIZE; i++) h.w(p.pairing[i].raw);
    if (L.zk) h.g(p.geminiMaskingPoly);
    h.g(p.w1).g(p.w2).g(p.w3);
    prev = h.challenge(); t.eta = prev;
    prev = new Hasher().f(prev).challenge(); t.romLogupGamma = prev;

    prev = new Hasher().f(prev).g(p.lookupReadCounts).g(p.lookupReadTags).g(p.w4).challenge();
    t.beta = prev; prev = new Hasher().f(prev).challenge(); t.gamma = prev;

    prev = new Hasher().f(prev).g(p.lookupInverses).g(p.zPerm).challenge();
    t.alphas = [prev];
    for (i = 1; i < NUMBER_OF_ALPHAS; i++) t.alphas.push(F.mul(t.alphas[i - 1], t.alphas[0]));

    prev = new Hasher().f(prev).challenge();
    t.gateChallenges = [prev];
    for (i = 1; i < vk.logN; i++) t.gateChallenges.push(F.sqr(t.gateChallenges[i - 1]));

    if (L.zk) {
      prev = new Hasher().f(prev).g(p.libraCommitments[0]).w(p.libraSum.raw).challenge();
      t.libraChallenge = prev;
    }

    t.u = [];
    for (i = 0; i < vk.logN; i++) {
      h = new Hasher().f(prev);
      for (j = 0; j < L.relLen; j++) h.w(p.sumcheckUnivariates[i][j].raw);
      prev = h.challenge(); t.u.push(prev);
    }

    h = new Hasher().f(prev);
    for (i = 0; i < L.numEvals; i++) h.w(p.sumcheckEvaluations[i].raw);
    if (L.zk) h.w(p.libraEvaluation.raw).g(p.libraCommitments[1]).g(p.libraCommitments[2]);
    prev = h.challenge(); t.rho = prev;

    h = new Hasher().f(prev);
    for (i = 0; i < vk.logN - 1; i++) h.g(p.geminiFoldComms[i]);
    prev = h.challenge(); t.geminiR = prev;

    h = new Hasher().f(prev);
    for (i = 0; i < vk.logN; i++) h.w(p.geminiAEvaluations[i].raw);
    if (L.zk) for (i = 0; i < 4; i++) h.w(p.libraPolyEvals[i].raw);
    prev = h.challenge(); t.shplonkNu = prev;

    prev = new Hasher().f(prev).g(p.shplonkQ).challenge();
    t.shplonkZ = prev;
    return t;
  }

  function publicInputDelta(pubFr, pairing, beta, gamma, offset) {
    var F = ZKPV.Fr, num = F.ONE, den = F.ONE, i, x;
    var numAcc = F.add(gamma, F.mul(beta, F.fromInt(PERMUTATION_ARGUMENT_VALUE_SEPARATOR + offset)));
    var denAcc = F.sub(gamma, F.mul(beta, F.fromInt(offset + 1)));
    for (i = 0; i < pubFr.length + pairing.length; i++) {
      x = i < pubFr.length ? pubFr[i] : pairing[i - pubFr.length].v;
      num = F.mul(num, F.add(numAcc, x));
      den = F.mul(den, F.add(denAcc, x));
      numAcc = F.add(numAcc, beta);
      denAcc = F.sub(denAcc, beta);
    }
    if (F.isZero(den)) fail("public input delta is undefined");
    return F.mul(num, F.inv(den));
  }

  function relations(p, rp, alphas, dom) {
    var F = ZKPV.Fr, k = constants(), e = new Array(NUMBER_OF_SUBRELATIONS), i;
    var add = F.add, sub = F.sub, mul = F.mul, ONE = F.ONE;
    function wv(id) { return p[id]; }
    for (i = 0; i < NUMBER_OF_SUBRELATIONS; i++) e[i] = F.ZERO;
    var wl = wv(W.W_L), wr = wv(W.W_R), wo = wv(W.W_O), w4 = wv(W.W_4);
    var wls = wv(W.W_L_SHIFT), wrs = wv(W.W_R_SHIFT), wos = wv(W.W_O_SHIFT), w4s = wv(W.W_4_SHIFT);
    var qm = wv(W.Q_M), qc = wv(W.Q_C), ql = wv(W.Q_L), qr = wv(W.Q_R), qo = wv(W.Q_O), q4 = wv(W.Q_4);
    var two = k.SMALL[2], three = k.SMALL[3];

    var qArith = wv(W.Q_ARITH), acc;
    acc = mul(mul(sub(qArith, three), mul(mul(qm, wr), wl)), k.NEG_HALF);
    acc = add(add(add(add(add(acc, mul(ql, wl)), mul(qr, wr)), mul(qo, wo)), mul(q4, w4)), qc);
    acc = add(acc, mul(sub(qArith, ONE), w4s));
    e[6] = mul(mul(acc, qArith), dom);
    acc = add(sub(add(wl, w4), wls), qm);
    e[7] = mul(mul(mul(mul(acc, sub(qArith, two)), sub(qArith, ONE)), qArith), dom);

    var beta = rp.beta, gamma = rp.gamma;
    var num = add(add(wl, mul(wv(W.ID_1), beta)), gamma);
    num = mul(num, add(add(wr, mul(wv(W.ID_2), beta)), gamma));
    num = mul(num, add(add(wo, mul(wv(W.ID_3), beta)), gamma));
    num = mul(num, add(add(w4, mul(wv(W.ID_4), beta)), gamma));
    var den = add(add(wl, mul(wv(W.SIGMA_1), beta)), gamma);
    den = mul(den, add(add(wr, mul(wv(W.SIGMA_2), beta)), gamma));
    den = mul(den, add(add(wo, mul(wv(W.SIGMA_3), beta)), gamma));
    den = mul(den, add(add(w4, mul(wv(W.SIGMA_4), beta)), gamma));
    var zp = wv(W.Z_PERM), zps = wv(W.Z_PERM_SHIFT), lf = wv(W.LAGRANGE_FIRST), ll = wv(W.LAGRANGE_LAST);
    acc = mul(add(zp, lf), num);
    acc = sub(acc, mul(add(zps, mul(ll, rp.publicInputsDelta)), den));
    e[0] = mul(acc, dom);
    e[1] = mul(mul(ll, zps), dom);
    e[2] = mul(mul(lf, zp), dom);

    var betaSqr = mul(beta, beta);
    var tableTerm = add(add(add(add(wv(W.TABLE_1), gamma), mul(wv(W.TABLE_2), beta)), mul(wv(W.TABLE_3), betaSqr)), mul(mul(wv(W.TABLE_4), betaSqr), beta));
    var d1 = add(add(wl, gamma), mul(qr, wls));
    var d2 = add(wr, mul(qm, wrs));
    var d3 = add(wo, mul(qc, wos));
    var lookupTerm = add(add(add(d1, mul(d2, beta)), mul(d3, betaSqr)), mul(mul(qo, betaSqr), beta));
    var li = wv(W.LOOKUP_INVERSES), tags = wv(W.LOOKUP_READ_TAGS), qLookup = wv(W.Q_LOOKUP);
    var lookupInverse = mul(li, tableTerm), tableInverse = mul(li, lookupTerm);
    var xor = sub(add(tags, qLookup), mul(tags, qLookup));
    e[3] = mul(sub(mul(mul(lookupTerm, tableTerm), li), xor), dom);
    e[4] = sub(mul(qLookup, lookupInverse), mul(wv(W.LOOKUP_READ_COUNTS), tableInverse));
    e[5] = mul(sub(mul(tags, tags), tags), dom);

    var qRange = wv(W.Q_RANGE), deltas = [sub(wr, wl), sub(wo, wr), sub(w4, wo), sub(wls, w4)], dlt;
    for (i = 0; i < 4; i++) {
      dlt = deltas[i];
      acc = mul(mul(mul(dlt, sub(dlt, ONE)), sub(dlt, two)), sub(dlt, three));
      e[8 + i] = mul(mul(acc, qRange), dom);
    }

    var x1 = wr, y1 = wo, x2 = wls, y2 = w4s, y3 = wos, x3 = wrs, qSign = ql, qIsDouble = qm, qEll = wv(W.Q_ELLIPTIC);
    var xDiff = sub(x2, x1), y1Sqr = mul(y1, y1), notDouble = sub(ONE, qIsDouble);
    var y2Sqr = mul(y2, y2), y1y2 = mul(mul(y1, y2), qSign);
    var xAdd = mul(mul(add(add(x3, x2), x1), xDiff), xDiff);
    xAdd = add(add(sub(sub(xAdd, y2Sqr), y1Sqr), y1y2), y1y2);
    e[12] = mul(mul(mul(xAdd, dom), qEll), notDouble);
    var yAdd = add(mul(add(y1, y3), xDiff), mul(sub(x3, x1), sub(mul(y2, qSign), y1)));
    e[13] = mul(mul(mul(yAdd, dom), qEll), notDouble);
    var xPow4 = mul(add(y1Sqr, k.GRUMPKIN_B_NEG), x1);
    var y1Sqr4 = add(y1Sqr, y1Sqr); y1Sqr4 = add(y1Sqr4, y1Sqr4);
    var xDouble = sub(mul(add(add(x3, x1), x1), y1Sqr4), mul(xPow4, k.SMALL[9]));
    e[12] = add(e[12], mul(mul(mul(xDouble, dom), qEll), qIsDouble));
    var x1Sqr3 = mul(add(add(x1, x1), x1), x1);
    var yDouble = sub(mul(x1Sqr3, sub(x1, x3)), mul(add(y1, y1), add(y1, y3)));
    e[13] = add(e[13], mul(mul(mul(yDouble, dom), qEll), qIsDouble));

    var eta = rp.eta, eta2 = mul(eta, eta), eta3 = mul(eta2, eta), qMem = wv(W.Q_MEMORY), MINUS_ONE = F.neg(ONE);
    var mrc = add(add(add(mul(wo, eta3), mul(wr, eta2)), mul(wl, eta)), qc);
    var partial = mrc;
    mrc = sub(mrc, w4);
    var indexDelta = sub(wls, wl), recordDelta = sub(w4s, w4);
    var indexMono = mul(indexDelta, sub(indexDelta, ONE));
    var notIndexDelta = add(mul(indexDelta, MINUS_ONE), ONE);
    var adjMatch = mul(notIndexDelta, recordDelta);
    var qlqr = mul(ql, qr), memDom = mul(qMem, dom);
    e[15] = mul(mul(adjMatch, qlqr), memDom);
    e[16] = mul(mul(indexMono, qlqr), memDom);
    var romCheck = mul(mrc, qlqr);
    var accessType = sub(w4, partial);
    var accessCheck = mul(accessType, sub(accessType, ONE));
    var nextAccess = add(add(mul(wos, eta3), mul(wrs, eta2)), mul(wls, eta));
    nextAccess = sub(w4s, nextAccess);
    var valueDelta = sub(wos, wo);
    var adjRead = mul(mul(notIndexDelta, valueDelta), add(mul(nextAccess, MINUS_ONE), ONE));
    var nextBool = sub(mul(nextAccess, nextAccess), nextAccess);
    e[17] = mul(mul(adjRead, qo), memDom);
    e[18] = mul(mul(indexMono, qo), memDom);
    e[19] = mul(mul(nextBool, qo), memDom);
    var ramCheck = mul(accessCheck, qo);
    var tsDelta = sub(wrs, wr);
    var ramTs = sub(mul(notIndexDelta, tsDelta), wo);
    var memId = romCheck;
    memId = add(memId, mul(ramTs, mul(q4, ql)));
    memId = add(memId, mul(mrc, mul(qm, ql)));
    memId = add(memId, ramCheck);
    e[14] = mul(memId, memDom);

    var limbSub = add(mul(wl, wrs), mul(wls, wr));
    var g2 = sub(add(mul(wl, w4), mul(wr, wo)), wos);
    g2 = mul(add(sub(mul(g2, k.LIMB_SIZE), w4s), limbSub), q4);
    limbSub = add(mul(limbSub, k.LIMB_SIZE), mul(wls, wrs));
    var g1 = mul(sub(limbSub, add(wo, w4)), qo);
    var g3 = mul(sub(add(limbSub, w4), add(wos, w4s)), qm);
    var nnf = mul(add(add(g1, g2), g3), qr);
    var S = k.SUBLIMB_SHIFT;
    var la1 = mul(sub(add(mul(add(mul(add(mul(add(mul(wrs, S), wls), S), wo), S), wr), S), wl), w4), q4);
    var la2 = mul(sub(add(mul(add(mul(add(mul(add(mul(wos, S), wrs), S), wls), S), w4), S), wo), w4s), qm);
    var limbAcc = mul(add(la1, la2), qo);
    var qLogupTable = mul(qr, sub(ONE, ql)), qLogupRead = mul(q4, sub(ONE, ql));
    var romDenom = add(add(add(rp.romLogupGamma, wl), mul(wr, eta)), mul(qc, eta2));
    e[20] = mul(mul(add(qLogupTable, qLogupRead), sub(mul(w4, romDenom), ONE)), memDom);
    e[21] = mul(mul(sub(qLogupRead, mul(qLogupTable, wo)), w4), qMem);
    e[22] = mul(add(nnf, limbAcc), mul(wv(W.Q_NNF), dom));

    function pow5(x) { var x2 = mul(x, x); return mul(mul(x2, x2), x); }
    var u1 = pow5(add(wl, ql)), u2 = pow5(add(wr, qr)), u3 = pow5(add(wo, qo)), u4 = pow5(add(w4, q4));
    var t0 = add(u1, u2), t1 = add(u3, u4);
    var t2 = add(add(u2, u2), t1);
    var t3 = add(add(u4, u4), t0);
    var v4 = add(t1, t1); v4 = add(add(v4, v4), t3);
    var v2 = add(t0, t0); v2 = add(add(v2, v2), t2);
    var v1 = add(t3, v2), v3 = add(t2, v4);
    var qPosExt = mul(wv(W.Q_POSEIDON2_EXTERNAL), dom);
    e[23] = mul(qPosExt, sub(v1, wls));
    e[24] = mul(qPosExt, sub(v2, wrs));
    e[25] = mul(qPosExt, sub(v3, wos));
    e[26] = mul(qPosExt, sub(v4, w4s));

    var iu1 = pow5(add(wl, ql));
    var uSum = add(add(add(iu1, wr), wo), w4);
    var qPosInt = mul(wv(W.Q_POSEIDON2_INTERNAL), dom);
    e[27] = mul(qPosInt, sub(add(mul(iu1, k.POSEIDON_DIAG[0]), uSum), wls));
    e[28] = mul(qPosInt, sub(add(mul(wr, k.POSEIDON_DIAG[1]), uSum), wrs));
    e[29] = mul(qPosInt, sub(add(mul(wo, k.POSEIDON_DIAG[2]), uSum), wos));
    e[30] = mul(qPosInt, sub(add(mul(w4, k.POSEIDON_DIAG[3]), uSum), w4s));

    var total = e[0];
    for (i = 1; i < NUMBER_OF_SUBRELATIONS; i++) total = add(total, mul(e[i], alphas[i - 1]));
    return total;
  }

  function nextTargetSum(univariate, u, L) {
    var F = ZKPV.Fr, k = constants(), B = F.ONE, dens = [], i, sum = F.ZERO, invs, diff, bary = L.zk ? k.BARY : k.BARY8;
    for (i = 0; i < L.relLen; i++) {
      diff = F.sub(u, k.SMALL[i]);
      if (F.isZero(diff)) fail("sumcheck challenge is a barycentric domain point");
      B = F.mul(B, diff);
      dens.push(F.mul(bary[i], diff));
    }
    invs = F.batchInv(dens);
    for (i = 0; i < L.relLen; i++) sum = F.add(sum, F.mul(univariate[i].v, invs[i]));
    return F.mul(sum, B);
  }

  function verifySumcheck(p, t, logN, L) {
    var F = ZKPV.Fr, target = L.zk ? F.mul(t.libraChallenge, p.libraSum.v) : F.ZERO, pow = F.ONE, round, uni, evals = [], i, total, rowDisable;
    for (round = 0; round < logN; round++) {
      uni = p.sumcheckUnivariates[round];
      if (!F.eq(F.add(uni[0].v, uni[1].v), target)) fail("sumcheck round " + round + " failed");
      target = nextTargetSum(uni, t.u[round], L);
      pow = F.mul(pow, F.add(F.ONE, F.mul(t.u[round], F.sub(t.gateChallenges[round], F.ONE))));
    }
    for (i = 0; i < NUMBER_OF_ENTITIES; i++) evals.push(p.sumcheckEvaluations[i + L.evalOffset].v);
    total = relations(evals, t, t.alphas, pow);
    if (L.zk) {
      rowDisable = F.ONE;
      for (i = 2; i < logN; i++) rowDisable = F.mul(rowDisable, F.sub(F.ONE, t.u[i]));
      total = F.add(F.mul(total, F.sub(F.ONE, rowDisable)), F.mul(p.libraEvaluation.v, t.libraChallenge));
    }
    if (!F.eq(total, target)) fail("sumcheck final relation check failed");
  }

  function checkEvalsConsistency(libraPolyEvals, r, u, libraEval, logN) {
    var F = ZKPV.Fr, k = constants(), one = F.ONE, vanishing, lag = [], round, idx, cur, dens = [], invs, rootPower, cpe, numer, lf, llast, diff;
    vanishing = F.sub(F.pow(r, SUBGROUP_SIZE), one);
    if (F.isZero(vanishing)) fail("gemini challenge is in the subgroup");
    for (idx = 0; idx < SUBGROUP_SIZE; idx++) lag.push(F.ZERO);
    lag[0] = one;
    for (round = 0; round < logN; round++) {
      cur = 1 + LIBRA_UNIVARIATES_LENGTH * round;
      lag[cur] = one;
      for (idx = cur + 1; idx < cur + LIBRA_UNIVARIATES_LENGTH; idx++) lag[idx] = F.mul(lag[idx - 1], u[round]);
    }
    rootPower = one;
    for (idx = 0; idx < SUBGROUP_SIZE; idx++) { dens.push(F.sub(F.mul(rootPower, r), one)); rootPower = F.mul(rootPower, k.SUBGROUP_GENERATOR_INVERSE); }
    invs = F.batchInv(dens);
    cpe = F.ZERO;
    for (idx = 0; idx < SUBGROUP_SIZE; idx++) cpe = F.add(cpe, F.mul(lag[idx], invs[idx]));
    numer = F.mul(vanishing, F.inv(F.fromInt(SUBGROUP_SIZE)));
    cpe = F.mul(cpe, numer);
    lf = F.mul(invs[0], numer);
    llast = F.mul(invs[SUBGROUP_SIZE - 1], numer);
    diff = F.mul(lf, libraPolyEvals[2].v);
    diff = F.add(diff, F.mul(F.sub(r, k.SUBGROUP_GENERATOR_INVERSE), F.sub(F.sub(libraPolyEvals[1].v, libraPolyEvals[2].v), F.mul(libraPolyEvals[0].v, cpe))));
    diff = F.sub(F.add(diff, F.mul(llast, F.sub(libraPolyEvals[2].v, libraEval))), F.mul(vanishing, libraPolyEvals[3].v));
    return F.isZero(diff);
  }

  function zeroWord() { var w = new Array(32), i; for (i = 0; i < 32; i++) w[i] = 0; return w; }
  function coordWords(pt) {
    var a = ZKPV.G1.toAffine(pt);
    if (a.inf) return [zeroWord(), zeroWord()];
    return [ZKPV.Fq.toBytes(a.x), ZKPV.Fq.toBytes(a.y)];
  }

  function pairingPointFromLimbs(limbs, base) {
    var x = new Array(32), y = new Array(32), i, pt;
    for (i = 0; i < 15; i++) { x[i] = limbs[base + 1].raw[17 + i]; y[i] = limbs[base + 3].raw[17 + i]; }
    for (i = 0; i < 17; i++) { x[15 + i] = limbs[base].raw[15 + i]; y[15 + i] = limbs[base + 2].raw[15 + i]; }
    if (!lessThan(x, ZKPV.Fq.MODULUS_BYTES) || !lessThan(y, ZKPV.Fq.MODULUS_BYTES)) fail("pairing point coordinate out of range");
    if (isZeroWord(x) && isZeroWord(y)) fail("pairing point is the point at infinity");
    try { pt = ZKPV.G1.fromAffine(ZKPV.Fq.fromBytes(x, 0), ZKPV.Fq.fromBytes(y, 0)); } catch (e) { fail("pairing point is not on the curve"); }
    return { x: x, y: y, p: pt };
  }

  function verifyShplemini(p, vk, t, L) {
    var F = ZKPV.Fr, G1 = ZKPV.G1, k = constants(), logN = vk.logN, i, z = t.shplonkZ, nu = t.shplonkNu, r = t.geminiR;
    var powers = [r];
    for (i = 1; i < logN; i++) powers.push(F.sqr(powers[i - 1]));
    var toInvert = [], posIdx = 0, negIdx = logN, rIdx = 2 * logN, foldIdx = 2 * logN + 1, ipaIdx = 3 * logN + 1;
    for (i = 0; i < logN; i++) toInvert.push(F.sub(z, powers[i]));
    for (i = 0; i < logN; i++) toInvert.push(F.add(z, powers[i]));
    toInvert.push(r);
    for (i = 0; i < logN; i++) toInvert.push(F.add(F.mul(powers[i], F.sub(F.ONE, t.u[i])), t.u[i]));
    if (L.zk) {
      toInvert.push(F.sub(z, r));
      toInvert.push(F.sub(z, F.mul(k.SUBGROUP_GENERATOR, r)));
      toInvert.push(F.sub(z, F.ONE));
    }
    for (i = 0; i < toInvert.length; i++) if (F.isZero(toInvert[i])) fail("shplemini denominator is zero");
    var inv = F.batchInv(toInvert);

    var msmSize = L.unshifted + logN + (L.zk ? LIBRA_COMMITMENTS : 0) + 2, c;
    var scalars = new Array(msmSize), commitments = new Array(msmSize);
    var posInv = inv[posIdx], negInv = inv[negIdx];
    var unshifted = F.add(posInv, F.mul(nu, negInv));
    var shifted = F.mul(inv[rIdx], F.sub(posInv, F.mul(nu, negInv)));
    scalars[0] = F.ONE; commitments[0] = p.shplonkQ.p;
    var batching = F.ONE, batchedEval = F.ZERO, unNeg = F.neg(unshifted), shNeg = F.neg(shifted);
    for (i = 1; i <= L.unshifted; i++) {
      scalars[i] = F.mul(unNeg, batching);
      batchedEval = F.add(batchedEval, F.mul(p.sumcheckEvaluations[i - 1].v, batching));
      batching = F.mul(batching, t.rho);
    }
    for (i = 0; i < NUMBER_TO_BE_SHIFTED; i++) {
      scalars[L.shiftedStart + i] = F.add(scalars[L.shiftedStart + i], F.mul(shNeg, batching));
      batchedEval = F.add(batchedEval, F.mul(p.sumcheckEvaluations[L.unshifted + i].v, batching));
      batching = F.mul(batching, t.rho);
    }
    c = 1;
    if (L.zk) commitments[c++] = p.geminiMaskingPoly.p;
    for (i = 0; i < NUM_VK_POINTS; i++) commitments[c++] = vk.points[i];
    commitments[c++] = p.w1.p; commitments[c++] = p.w2.p; commitments[c++] = p.w3.p; commitments[c++] = p.w4.p;
    commitments[c++] = p.zPerm.p; commitments[c++] = p.lookupInverses.p; commitments[c++] = p.lookupReadCounts.p; commitments[c++] = p.lookupReadTags.p;
    if (c !== L.unshifted + 1 || L.shiftedStart !== c - 8) fail("verifier layout error");

    var fold = new Array(logN), acc = batchedEval, cp, u;
    for (i = logN; i > 0; i--) {
      cp = powers[i - 1]; u = t.u[i - 1];
      acc = F.sub(F.mul(F.mul(cp, acc), k.SMALL[2]), F.mul(p.geminiAEvaluations[i - 1].v, F.sub(F.mul(cp, F.sub(F.ONE, u)), u)));
      acc = F.mul(acc, inv[foldIdx + i - 1]);
      fold[i - 1] = acc;
    }
    var constTerm = F.add(F.mul(fold[0], posInv), F.mul(F.mul(p.geminiAEvaluations[0].v, nu), negInv));
    batching = F.sqr(nu);
    var boundary = L.unshifted + 1, sPos, sNeg;
    for (i = 0; i < logN - 1; i++) {
      posInv = inv[posIdx + i + 1]; negInv = inv[negIdx + i + 1];
      sPos = F.mul(batching, posInv);
      sNeg = F.mul(F.mul(batching, nu), negInv);
      scalars[boundary + i] = F.sub(F.neg(sNeg), sPos);
      constTerm = F.add(constTerm, F.add(F.mul(sNeg, p.geminiAEvaluations[i + 1].v), F.mul(sPos, fold[i + 1])));
      batching = F.mul(F.mul(batching, nu), nu);
      commitments[boundary + i] = p.geminiFoldComms[i].p;
    }
    boundary += logN - 1;

    if (L.zk) {
      var dens = [inv[ipaIdx], inv[ipaIdx + 1], inv[ipaIdx], inv[ipaIdx + 2], inv[ipaIdx]], bs = [], sf;
      for (i = 0; i < 5; i++) {
        sf = F.mul(dens[i], batching);
        bs.push(F.neg(sf));
        batching = F.mul(batching, nu);
        if (i < 3) constTerm = F.add(constTerm, F.mul(sf, p.libraPolyEvals[i].v));
        else if (i > 3) constTerm = F.add(constTerm, F.mul(sf, p.libraPolyEvals[i - 1].v));
      }
      scalars[boundary] = bs[0];
      scalars[boundary + 1] = F.add(F.add(bs[1], bs[2]), bs[3]);
      scalars[boundary + 2] = bs[4];
      for (i = 0; i < LIBRA_COMMITMENTS; i++) commitments[boundary + i] = p.libraCommitments[i].p;
      boundary += LIBRA_COMMITMENTS;
    }
    commitments[boundary] = G1.GEN; scalars[boundary] = constTerm; boundary++;

    if (L.zk && !checkEvalsConsistency(p.libraPolyEvals, r, t.u, p.libraEvaluation.v, logN)) fail("libra consistency check failed");

    commitments[boundary] = p.kzgQuotient.p; scalars[boundary] = z;

    var P0 = G1.msm(commitments, scalars);
    var P1 = G1.neg(p.kzgQuotient.p);

    var anyLimb = false;
    for (i = 0; i < PAIRING_POINTS_SIZE; i++) if (!isZeroWord(p.pairing[i].raw)) anyLimb = true;
    if (anyLimb) {
      var lhs = pairingPointFromLimbs(p.pairing, 0), rhs = pairingPointFromLimbs(p.pairing, 4);
      var c0 = coordWords(P0), c1 = coordWords(P1);
      var sep = new Hasher().w(lhs.x).w(lhs.y).w(rhs.x).w(rhs.y).w(c0[0]).w(c0[1]).w(c1[0]).w(c1[1]).challenge();
      P0 = G1.add(G1.mul(P0, sep), lhs.p);
      P1 = G1.add(G1.mul(P1, sep), rhs.p);
    }
    if (!ZKPV.pairingCheck([P0, P1], [k.G2_GEN, k.G2_X])) fail("pairing check failed");
  }

  function toBytes(x) {
    var out = [], i;
    if (typeof x === "string") {
      if (x.substr(0, 2) === "0x") x = x.substr(2);
      for (i = 0; i + 1 < x.length; i += 2) out.push(parseInt(x.substr(i, 2), 16));
      return out;
    }
    for (i = 0; i < x.length; i++) out.push(x[i] & 0xff);
    return out;
  }

  ZKPV.vkHash = function (vkBytes) { return ZKPV.Fr.toHex(ZKPV.Fr.fromBytes(ZKPV.keccak256(toBytes(vkBytes)), 0)); };

  ZKPV.honk = {
    verify: function (vkBytes, proofBytes, publicInputBytes, options) {
      try {
        var F = ZKPV.Fr, vk, p, t, i, pubWords = [], pubFr = [], w, nPub, L = layout(!(options && options.zk === false));
        vkBytes = toBytes(vkBytes); proofBytes = toBytes(proofBytes); publicInputBytes = toBytes(publicInputBytes);
        constants();
        vk = parseVk(vkBytes);
        if (vk.pubInputsOffset !== PUBLIC_INPUTS_OFFSET) fail("verification key has an unsupported public input offset");
        if (publicInputBytes.length % 32 !== 0) fail("public inputs are not whole 32-byte words");
        nPub = publicInputBytes.length / 32;
        if (nPub !== vk.numPublicInputs - PAIRING_POINTS_SIZE) fail("wrong number of public inputs");
        for (i = 0; i < nPub; i++) {
          w = word(publicInputBytes, 32 * i);
          if (!lessThan(w, F.MODULUS_BYTES)) fail("public input out of range");
          pubWords.push(w); pubFr.push(F.fromBytes(w, 0));
        }
        p = parseProof(proofBytes, vk.logN, L);
        t = transcript(p, pubWords, vk, L);
        t.publicInputsDelta = publicInputDelta(pubFr, p.pairing, t.beta, t.gamma, PUBLIC_INPUTS_OFFSET);
        verifySumcheck(p, t, vk.logN, L);
        verifyShplemini(p, vk, t, L);
        return { ok: true, reason: "proof is valid" };
      } catch (e) {
        if (e instanceof Fail) return { ok: false, reason: e.reason };
        return { ok: false, reason: "verifier error: " + (e && e.message ? e.message : String(e)) };
      }
    },
    _internal: { shiftRight: shiftRight, expectedProofSize: expectedProofSize }
  };
})();
