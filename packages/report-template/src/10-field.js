/* 10-field.js: prime fields Fr and Fq of BN254, as 11 limbs of 24 bits in Float64Array, Montgomery form with R = 2^264.
 * Every limb product is < 2^48, so a column of up to 22 products plus a carry stays below 2^53 and all arithmetic is exact.
 * The unrolled mul, sqr, add and sub bodies are generated. */
(function () {
  var NL = 11, W = 16777216, IW = 1 / 16777216;
  var HEXCH = "0123456789abcdef";

  function hexToBytes32(str) {
    if (typeof str !== "string") throw new Error("hex string expected");
    var s = str;
    if (s.substring(0, 2) === "0x" || s.substring(0, 2) === "0X") s = s.substring(2);
    s = s.toLowerCase();
    if (s.length > 64) throw new Error("hex value longer than 256 bits");
    var i, out = new Array(32), full = "";
    for (i = s.length; i < 64; i++) full += "0";
    full += s;
    for (i = 0; i < 32; i++) {
      var hi = HEXCH.indexOf(full.charAt(2 * i)), lo = HEXCH.indexOf(full.charAt(2 * i + 1));
      if (hi < 0 || lo < 0) throw new Error("invalid hex string");
      out[i] = hi * 16 + lo;
    }
    return out;
  }

  function bytesToLimbs(bytes, off, o) {
    var i, j;
    for (i = 0; i < 10; i++) {
      j = off + 31 - 3 * i;
      o[i] = (bytes[j] & 255) + (bytes[j - 1] & 255) * 256 + (bytes[j - 2] & 255) * 65536;
    }
    o[10] = (bytes[off + 1] & 255) + (bytes[off] & 255) * 256;
  }

  function limbsToBytes(l) {
    var out = new Array(32), i, j, v;
    for (i = 0; i < 10; i++) {
      v = l[i]; j = 31 - 3 * i;
      out[j] = v & 255; out[j - 1] = (v >>> 8) & 255; out[j - 2] = (v >>> 16) & 255;
    }
    v = l[10]; out[1] = v & 255; out[0] = (v >>> 8) & 255;
    return out;
  }

  ZKPV.makeField = function (modulusHex) {
    var MB = hexToBytes32(modulusHex);
    var PL = new Float64Array(NL);
    bytesToLimbs(MB, 0, PL);
    if (PL[10] >= 65536) throw new Error("modulus too large");
    if ((PL[0] & 1) === 0) throw new Error("modulus must be odd");
    var P0 = PL[0], P1 = PL[1], P2 = PL[2], P3 = PL[3], P4 = PL[4], P5 = PL[5], P6 = PL[6], P7 = PL[7], P8 = PL[8], P9 = PL[9], P10 = PL[10];
    var inv0 = 1, k;
    for (k = 0; k < 5; k++) inv0 = (inv0 * ((2 + W - (P0 * inv0) % W) % W)) % W;
    var N0 = (W - inv0) % W;

    function mul(a, b, o) {
      var a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7], a8 = a[8], a9 = a[9], a10 = a[10];
      var b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4], b5 = b[5], b6 = b[6], b7 = b[7], b8 = b[8], b9 = b[9], b10 = b[10];
      var p0 = P0, p1 = P1, p2 = P2, p3 = P3, p4 = P4, p5 = P5, p6 = P6, p7 = P7, p8 = P8, p9 = P9, p10 = P10;
      var r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, s, bw;
      var t, c, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10;
      t = a0 * b0;
      m0 = (t - ((t * IW) | 0) * W) * N0; m0 = m0 - ((m0 * IW) | 0) * W;
      c = (t + m0 * p0) * IW;
      t = c + a0 * b1 + a1 * b0 + m0 * p1;
      m1 = (t - ((t * IW) | 0) * W) * N0; m1 = m1 - ((m1 * IW) | 0) * W;
      c = (t + m1 * p0) * IW;
      t = c + a0 * b2 + a1 * b1 + a2 * b0 + m0 * p2 + m1 * p1;
      m2 = (t - ((t * IW) | 0) * W) * N0; m2 = m2 - ((m2 * IW) | 0) * W;
      c = (t + m2 * p0) * IW;
      t = c + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + m0 * p3 + m1 * p2 + m2 * p1;
      m3 = (t - ((t * IW) | 0) * W) * N0; m3 = m3 - ((m3 * IW) | 0) * W;
      c = (t + m3 * p0) * IW;
      t = c + a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0 + m0 * p4 + m1 * p3 + m2 * p2 + m3 * p1;
      m4 = (t - ((t * IW) | 0) * W) * N0; m4 = m4 - ((m4 * IW) | 0) * W;
      c = (t + m4 * p0) * IW;
      t = c + a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0 + m0 * p5 + m1 * p4 + m2 * p3 + m3 * p2 + m4 * p1;
      m5 = (t - ((t * IW) | 0) * W) * N0; m5 = m5 - ((m5 * IW) | 0) * W;
      c = (t + m5 * p0) * IW;
      t = c + a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0 + m0 * p6 + m1 * p5 + m2 * p4 + m3 * p3 + m4 * p2 + m5 * p1;
      m6 = (t - ((t * IW) | 0) * W) * N0; m6 = m6 - ((m6 * IW) | 0) * W;
      c = (t + m6 * p0) * IW;
      t = c + a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0 + m0 * p7 + m1 * p6 + m2 * p5 + m3 * p4 + m4 * p3 + m5 * p2 + m6 * p1;
      m7 = (t - ((t * IW) | 0) * W) * N0; m7 = m7 - ((m7 * IW) | 0) * W;
      c = (t + m7 * p0) * IW;
      t = c + a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0 + m0 * p8 + m1 * p7 + m2 * p6 + m3 * p5 + m4 * p4 + m5 * p3 + m6 * p2 + m7 * p1;
      m8 = (t - ((t * IW) | 0) * W) * N0; m8 = m8 - ((m8 * IW) | 0) * W;
      c = (t + m8 * p0) * IW;
      t = c + a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0 + m0 * p9 + m1 * p8 + m2 * p7 + m3 * p6 + m4 * p5 + m5 * p4 + m6 * p3 + m7 * p2 + m8 * p1;
      m9 = (t - ((t * IW) | 0) * W) * N0; m9 = m9 - ((m9 * IW) | 0) * W;
      c = (t + m9 * p0) * IW;
      t = c + a0 * b10 + a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1 + a10 * b0 + m0 * p10 + m1 * p9 + m2 * p8 + m3 * p7 + m4 * p6 + m5 * p5 + m6 * p4 + m7 * p3 + m8 * p2 + m9 * p1;
      m10 = (t - ((t * IW) | 0) * W) * N0; m10 = m10 - ((m10 * IW) | 0) * W;
      c = (t + m10 * p0) * IW;
      t = c + a1 * b10 + a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2 + a10 * b1 + m1 * p10 + m2 * p9 + m3 * p8 + m4 * p7 + m5 * p6 + m6 * p5 + m7 * p4 + m8 * p3 + m9 * p2 + m10 * p1; c = (t * IW) | 0; r0 = t - c * W;
      t = c + a2 * b10 + a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3 + a10 * b2 + m2 * p10 + m3 * p9 + m4 * p8 + m5 * p7 + m6 * p6 + m7 * p5 + m8 * p4 + m9 * p3 + m10 * p2; c = (t * IW) | 0; r1 = t - c * W;
      t = c + a3 * b10 + a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4 + a10 * b3 + m3 * p10 + m4 * p9 + m5 * p8 + m6 * p7 + m7 * p6 + m8 * p5 + m9 * p4 + m10 * p3; c = (t * IW) | 0; r2 = t - c * W;
      t = c + a4 * b10 + a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5 + a10 * b4 + m4 * p10 + m5 * p9 + m6 * p8 + m7 * p7 + m8 * p6 + m9 * p5 + m10 * p4; c = (t * IW) | 0; r3 = t - c * W;
      t = c + a5 * b10 + a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6 + a10 * b5 + m5 * p10 + m6 * p9 + m7 * p8 + m8 * p7 + m9 * p6 + m10 * p5; c = (t * IW) | 0; r4 = t - c * W;
      t = c + a6 * b10 + a7 * b9 + a8 * b8 + a9 * b7 + a10 * b6 + m6 * p10 + m7 * p9 + m8 * p8 + m9 * p7 + m10 * p6; c = (t * IW) | 0; r5 = t - c * W;
      t = c + a7 * b10 + a8 * b9 + a9 * b8 + a10 * b7 + m7 * p10 + m8 * p9 + m9 * p8 + m10 * p7; c = (t * IW) | 0; r6 = t - c * W;
      t = c + a8 * b10 + a9 * b9 + a10 * b8 + m8 * p10 + m9 * p9 + m10 * p8; c = (t * IW) | 0; r7 = t - c * W;
      t = c + a9 * b10 + a10 * b9 + m9 * p10 + m10 * p9; c = (t * IW) | 0; r8 = t - c * W;
      t = c + a10 * b10 + m10 * p10; c = (t * IW) | 0; r9 = t - c * W;
      r10 = c;
      if (r10 >= p10) {
        s = r0 - p0; if (s < 0) { d0 = s + W; bw = 1; } else { d0 = s; bw = 0; }
        s = r1 - p1 - bw; if (s < 0) { d1 = s + W; bw = 1; } else { d1 = s; bw = 0; }
        s = r2 - p2 - bw; if (s < 0) { d2 = s + W; bw = 1; } else { d2 = s; bw = 0; }
        s = r3 - p3 - bw; if (s < 0) { d3 = s + W; bw = 1; } else { d3 = s; bw = 0; }
        s = r4 - p4 - bw; if (s < 0) { d4 = s + W; bw = 1; } else { d4 = s; bw = 0; }
        s = r5 - p5 - bw; if (s < 0) { d5 = s + W; bw = 1; } else { d5 = s; bw = 0; }
        s = r6 - p6 - bw; if (s < 0) { d6 = s + W; bw = 1; } else { d6 = s; bw = 0; }
        s = r7 - p7 - bw; if (s < 0) { d7 = s + W; bw = 1; } else { d7 = s; bw = 0; }
        s = r8 - p8 - bw; if (s < 0) { d8 = s + W; bw = 1; } else { d8 = s; bw = 0; }
        s = r9 - p9 - bw; if (s < 0) { d9 = s + W; bw = 1; } else { d9 = s; bw = 0; }
        s = r10 - p10 - bw;
        if (s >= 0) { r0 = d0; r1 = d1; r2 = d2; r3 = d3; r4 = d4; r5 = d5; r6 = d6; r7 = d7; r8 = d8; r9 = d9; r10 = s; }
      }
      o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4; o[5] = r5; o[6] = r6; o[7] = r7; o[8] = r8; o[9] = r9; o[10] = r10;
    }
    function sqr(a, o) {
      var a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5], a6 = a[6], a7 = a[7], a8 = a[8], a9 = a[9], a10 = a[10];
      var p0 = P0, p1 = P1, p2 = P2, p3 = P3, p4 = P4, p5 = P5, p6 = P6, p7 = P7, p8 = P8, p9 = P9, p10 = P10;
      var r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, s, bw;
      var t, c, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10;
      t = a0 * a0;
      m0 = (t - ((t * IW) | 0) * W) * N0; m0 = m0 - ((m0 * IW) | 0) * W;
      c = (t + m0 * p0) * IW;
      t = c + a0 * a1 * 2 + m0 * p1;
      m1 = (t - ((t * IW) | 0) * W) * N0; m1 = m1 - ((m1 * IW) | 0) * W;
      c = (t + m1 * p0) * IW;
      t = c + a0 * a2 * 2 + a1 * a1 + m0 * p2 + m1 * p1;
      m2 = (t - ((t * IW) | 0) * W) * N0; m2 = m2 - ((m2 * IW) | 0) * W;
      c = (t + m2 * p0) * IW;
      t = c + (a0 * a3 + a1 * a2) * 2 + m0 * p3 + m1 * p2 + m2 * p1;
      m3 = (t - ((t * IW) | 0) * W) * N0; m3 = m3 - ((m3 * IW) | 0) * W;
      c = (t + m3 * p0) * IW;
      t = c + (a0 * a4 + a1 * a3) * 2 + a2 * a2 + m0 * p4 + m1 * p3 + m2 * p2 + m3 * p1;
      m4 = (t - ((t * IW) | 0) * W) * N0; m4 = m4 - ((m4 * IW) | 0) * W;
      c = (t + m4 * p0) * IW;
      t = c + (a0 * a5 + a1 * a4 + a2 * a3) * 2 + m0 * p5 + m1 * p4 + m2 * p3 + m3 * p2 + m4 * p1;
      m5 = (t - ((t * IW) | 0) * W) * N0; m5 = m5 - ((m5 * IW) | 0) * W;
      c = (t + m5 * p0) * IW;
      t = c + (a0 * a6 + a1 * a5 + a2 * a4) * 2 + a3 * a3 + m0 * p6 + m1 * p5 + m2 * p4 + m3 * p3 + m4 * p2 + m5 * p1;
      m6 = (t - ((t * IW) | 0) * W) * N0; m6 = m6 - ((m6 * IW) | 0) * W;
      c = (t + m6 * p0) * IW;
      t = c + (a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4) * 2 + m0 * p7 + m1 * p6 + m2 * p5 + m3 * p4 + m4 * p3 + m5 * p2 + m6 * p1;
      m7 = (t - ((t * IW) | 0) * W) * N0; m7 = m7 - ((m7 * IW) | 0) * W;
      c = (t + m7 * p0) * IW;
      t = c + (a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) * 2 + a4 * a4 + m0 * p8 + m1 * p7 + m2 * p6 + m3 * p5 + m4 * p4 + m5 * p3 + m6 * p2 + m7 * p1;
      m8 = (t - ((t * IW) | 0) * W) * N0; m8 = m8 - ((m8 * IW) | 0) * W;
      c = (t + m8 * p0) * IW;
      t = c + (a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5) * 2 + m0 * p9 + m1 * p8 + m2 * p7 + m3 * p6 + m4 * p5 + m5 * p4 + m6 * p3 + m7 * p2 + m8 * p1;
      m9 = (t - ((t * IW) | 0) * W) * N0; m9 = m9 - ((m9 * IW) | 0) * W;
      c = (t + m9 * p0) * IW;
      t = c + (a0 * a10 + a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) * 2 + a5 * a5 + m0 * p10 + m1 * p9 + m2 * p8 + m3 * p7 + m4 * p6 + m5 * p5 + m6 * p4 + m7 * p3 + m8 * p2 + m9 * p1;
      m10 = (t - ((t * IW) | 0) * W) * N0; m10 = m10 - ((m10 * IW) | 0) * W;
      c = (t + m10 * p0) * IW;
      t = c + (a1 * a10 + a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6) * 2 + m1 * p10 + m2 * p9 + m3 * p8 + m4 * p7 + m5 * p6 + m6 * p5 + m7 * p4 + m8 * p3 + m9 * p2 + m10 * p1; c = (t * IW) | 0; r0 = t - c * W;
      t = c + (a2 * a10 + a3 * a9 + a4 * a8 + a5 * a7) * 2 + a6 * a6 + m2 * p10 + m3 * p9 + m4 * p8 + m5 * p7 + m6 * p6 + m7 * p5 + m8 * p4 + m9 * p3 + m10 * p2; c = (t * IW) | 0; r1 = t - c * W;
      t = c + (a3 * a10 + a4 * a9 + a5 * a8 + a6 * a7) * 2 + m3 * p10 + m4 * p9 + m5 * p8 + m6 * p7 + m7 * p6 + m8 * p5 + m9 * p4 + m10 * p3; c = (t * IW) | 0; r2 = t - c * W;
      t = c + (a4 * a10 + a5 * a9 + a6 * a8) * 2 + a7 * a7 + m4 * p10 + m5 * p9 + m6 * p8 + m7 * p7 + m8 * p6 + m9 * p5 + m10 * p4; c = (t * IW) | 0; r3 = t - c * W;
      t = c + (a5 * a10 + a6 * a9 + a7 * a8) * 2 + m5 * p10 + m6 * p9 + m7 * p8 + m8 * p7 + m9 * p6 + m10 * p5; c = (t * IW) | 0; r4 = t - c * W;
      t = c + (a6 * a10 + a7 * a9) * 2 + a8 * a8 + m6 * p10 + m7 * p9 + m8 * p8 + m9 * p7 + m10 * p6; c = (t * IW) | 0; r5 = t - c * W;
      t = c + (a7 * a10 + a8 * a9) * 2 + m7 * p10 + m8 * p9 + m9 * p8 + m10 * p7; c = (t * IW) | 0; r6 = t - c * W;
      t = c + a8 * a10 * 2 + a9 * a9 + m8 * p10 + m9 * p9 + m10 * p8; c = (t * IW) | 0; r7 = t - c * W;
      t = c + a9 * a10 * 2 + m9 * p10 + m10 * p9; c = (t * IW) | 0; r8 = t - c * W;
      t = c + a10 * a10 + m10 * p10; c = (t * IW) | 0; r9 = t - c * W;
      r10 = c;
      if (r10 >= p10) {
        s = r0 - p0; if (s < 0) { d0 = s + W; bw = 1; } else { d0 = s; bw = 0; }
        s = r1 - p1 - bw; if (s < 0) { d1 = s + W; bw = 1; } else { d1 = s; bw = 0; }
        s = r2 - p2 - bw; if (s < 0) { d2 = s + W; bw = 1; } else { d2 = s; bw = 0; }
        s = r3 - p3 - bw; if (s < 0) { d3 = s + W; bw = 1; } else { d3 = s; bw = 0; }
        s = r4 - p4 - bw; if (s < 0) { d4 = s + W; bw = 1; } else { d4 = s; bw = 0; }
        s = r5 - p5 - bw; if (s < 0) { d5 = s + W; bw = 1; } else { d5 = s; bw = 0; }
        s = r6 - p6 - bw; if (s < 0) { d6 = s + W; bw = 1; } else { d6 = s; bw = 0; }
        s = r7 - p7 - bw; if (s < 0) { d7 = s + W; bw = 1; } else { d7 = s; bw = 0; }
        s = r8 - p8 - bw; if (s < 0) { d8 = s + W; bw = 1; } else { d8 = s; bw = 0; }
        s = r9 - p9 - bw; if (s < 0) { d9 = s + W; bw = 1; } else { d9 = s; bw = 0; }
        s = r10 - p10 - bw;
        if (s >= 0) { r0 = d0; r1 = d1; r2 = d2; r3 = d3; r4 = d4; r5 = d5; r6 = d6; r7 = d7; r8 = d8; r9 = d9; r10 = s; }
      }
      o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4; o[5] = r5; o[6] = r6; o[7] = r7; o[8] = r8; o[9] = r9; o[10] = r10;
    }
    function add(a, b, o) {
      var p0 = P0, p1 = P1, p2 = P2, p3 = P3, p4 = P4, p5 = P5, p6 = P6, p7 = P7, p8 = P8, p9 = P9, p10 = P10;
      var r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, s, bw;
      r0 = a[0] + b[0]; r1 = a[1] + b[1]; r2 = a[2] + b[2]; r3 = a[3] + b[3]; r4 = a[4] + b[4]; r5 = a[5] + b[5]; r6 = a[6] + b[6]; r7 = a[7] + b[7]; r8 = a[8] + b[8]; r9 = a[9] + b[9]; r10 = a[10] + b[10];
      if (r0 >= W) { r0 -= W; r1 += 1; }
      if (r1 >= W) { r1 -= W; r2 += 1; }
      if (r2 >= W) { r2 -= W; r3 += 1; }
      if (r3 >= W) { r3 -= W; r4 += 1; }
      if (r4 >= W) { r4 -= W; r5 += 1; }
      if (r5 >= W) { r5 -= W; r6 += 1; }
      if (r6 >= W) { r6 -= W; r7 += 1; }
      if (r7 >= W) { r7 -= W; r8 += 1; }
      if (r8 >= W) { r8 -= W; r9 += 1; }
      if (r9 >= W) { r9 -= W; r10 += 1; }
      if (r10 >= p10) {
        s = r0 - p0; if (s < 0) { d0 = s + W; bw = 1; } else { d0 = s; bw = 0; }
        s = r1 - p1 - bw; if (s < 0) { d1 = s + W; bw = 1; } else { d1 = s; bw = 0; }
        s = r2 - p2 - bw; if (s < 0) { d2 = s + W; bw = 1; } else { d2 = s; bw = 0; }
        s = r3 - p3 - bw; if (s < 0) { d3 = s + W; bw = 1; } else { d3 = s; bw = 0; }
        s = r4 - p4 - bw; if (s < 0) { d4 = s + W; bw = 1; } else { d4 = s; bw = 0; }
        s = r5 - p5 - bw; if (s < 0) { d5 = s + W; bw = 1; } else { d5 = s; bw = 0; }
        s = r6 - p6 - bw; if (s < 0) { d6 = s + W; bw = 1; } else { d6 = s; bw = 0; }
        s = r7 - p7 - bw; if (s < 0) { d7 = s + W; bw = 1; } else { d7 = s; bw = 0; }
        s = r8 - p8 - bw; if (s < 0) { d8 = s + W; bw = 1; } else { d8 = s; bw = 0; }
        s = r9 - p9 - bw; if (s < 0) { d9 = s + W; bw = 1; } else { d9 = s; bw = 0; }
        s = r10 - p10 - bw;
        if (s >= 0) { r0 = d0; r1 = d1; r2 = d2; r3 = d3; r4 = d4; r5 = d5; r6 = d6; r7 = d7; r8 = d8; r9 = d9; r10 = s; }
      }
      o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4; o[5] = r5; o[6] = r6; o[7] = r7; o[8] = r8; o[9] = r9; o[10] = r10;
    }
    function sub(a, b, o) {
      var r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10;
      r0 = a[0] - b[0]; r1 = a[1] - b[1]; r2 = a[2] - b[2]; r3 = a[3] - b[3]; r4 = a[4] - b[4]; r5 = a[5] - b[5]; r6 = a[6] - b[6]; r7 = a[7] - b[7]; r8 = a[8] - b[8]; r9 = a[9] - b[9]; r10 = a[10] - b[10];
      if (r0 < 0) { r0 += W; r1 -= 1; }
      if (r1 < 0) { r1 += W; r2 -= 1; }
      if (r2 < 0) { r2 += W; r3 -= 1; }
      if (r3 < 0) { r3 += W; r4 -= 1; }
      if (r4 < 0) { r4 += W; r5 -= 1; }
      if (r5 < 0) { r5 += W; r6 -= 1; }
      if (r6 < 0) { r6 += W; r7 -= 1; }
      if (r7 < 0) { r7 += W; r8 -= 1; }
      if (r8 < 0) { r8 += W; r9 -= 1; }
      if (r9 < 0) { r9 += W; r10 -= 1; }
      if (r10 < 0) {
        r0 += P0; r1 += P1; r2 += P2; r3 += P3; r4 += P4; r5 += P5; r6 += P6; r7 += P7; r8 += P8; r9 += P9; r10 += P10;
        if (r0 >= W) { r0 -= W; r1 += 1; }
        if (r1 >= W) { r1 -= W; r2 += 1; }
        if (r2 >= W) { r2 -= W; r3 += 1; }
        if (r3 >= W) { r3 -= W; r4 += 1; }
        if (r4 >= W) { r4 -= W; r5 += 1; }
        if (r5 >= W) { r5 -= W; r6 += 1; }
        if (r6 >= W) { r6 -= W; r7 += 1; }
        if (r7 >= W) { r7 -= W; r8 += 1; }
        if (r8 >= W) { r8 -= W; r9 += 1; }
        if (r9 >= W) { r9 -= W; r10 += 1; }
      }
      o[0] = r0; o[1] = r1; o[2] = r2; o[3] = r3; o[4] = r4; o[5] = r5; o[6] = r6; o[7] = r7; o[8] = r8; o[9] = r9; o[10] = r10;
    }
    function alloc() { return new Float64Array(NL); }
    function copy(a, o) { for (var i = 0; i < NL; i++) o[i] = a[i]; }
    function isZero(a) {
      return a[0] === 0 && a[1] === 0 && a[2] === 0 && a[3] === 0 && a[4] === 0 && a[5] === 0 && a[6] === 0 && a[7] === 0 && a[8] === 0 && a[9] === 0 && a[10] === 0;
    }
    function eq(a, b) {
      for (var i = 0; i < NL; i++) if (a[i] !== b[i]) return false;
      return true;
    }
    var ZEROL = alloc();
    function neg(a, o) { sub(ZEROL, a, o); }
    function half(a, o) {
      var r = HALF_T, i, c = 0, s;
      if (a[0] & 1) {
        for (i = 0; i < NL; i++) { s = a[i] + PL[i] + c; if (s >= W) { s -= W; c = 1; } else c = 0; r[i] = s; }
      } else for (i = 0; i < NL; i++) r[i] = a[i];
      for (i = 0; i < NL - 1; i++) o[i] = (r[i] >>> 1) + (r[i + 1] & 1) * 8388608;
      o[NL - 1] = r[NL - 1] >>> 1;
    }
    var HALF_T = alloc();

    var RAW1 = alloc(); RAW1[0] = 1;
    var ONE = alloc(), R2 = alloc();
    copy(RAW1, ONE);
    for (k = 0; k < 264; k++) add(ONE, ONE, ONE);
    copy(ONE, R2);
    for (k = 0; k < 264; k++) add(R2, R2, R2);

    function fromMont(a, o) { mul(a, RAW1, o); }

    var EXP_PM2 = alloc();
    (function () {
      var i, s, b = 2;
      for (i = 0; i < NL; i++) { s = PL[i] - b; if (s < 0) { s += W; b = 1; } else b = 0; EXP_PM2[i] = s; }
    })();

    var POW_TAB = [];
    for (k = 0; k < 16; k++) POW_TAB.push(alloc());
    var POW_ACC = alloc();
    function powLimbs(a, e, nbits, o) {
      var i, w, bit, started = false, acc = POW_ACC;
      copy(ONE, POW_TAB[0]); copy(a, POW_TAB[1]);
      for (i = 2; i < 16; i++) mul(POW_TAB[i - 1], a, POW_TAB[i]);
      copy(ONE, acc);
      var nw = Math.ceil(nbits / 4);
      for (i = nw - 1; i >= 0; i--) {
        bit = 4 * i;
        w = (e[(bit / 24) | 0] >>> (bit % 24)) & 15;
        if (started) { sqr(acc, acc); sqr(acc, acc); sqr(acc, acc); sqr(acc, acc); }
        if (w) { if (started) mul(acc, POW_TAB[w], acc); else { copy(POW_TAB[w], acc); started = true; } }
      }
      copy(acc, o);
    }
    function inv(a, o) {
      if (isZero(a)) { copy(ZEROL, o); return; }
      powLimbs(a, EXP_PM2, 264, o);
    }

    var F = {};
    F.ZERO = alloc();
    F.ONE = ONE;
    F.MODULUS_BYTES = MB;
    F.LIMBS = NL;
    F.fromBytes = function (bytes, offset) {
      var t = alloc(), o = alloc();
      bytesToLimbs(bytes, offset || 0, t);
      mul(t, R2, o);
      return o;
    };
    F.fromHex = function (str) { return F.fromBytes(hexToBytes32(str), 0); };
    F.toBytes = function (a) { var t = alloc(); fromMont(a, t); return limbsToBytes(t); };
    F.toHex = function (a) {
      var b = F.toBytes(a), s = "0x", i;
      for (i = 0; i < 32; i++) s += HEXCH.charAt(b[i] >>> 4) + HEXCH.charAt(b[i] & 15);
      return s;
    };
    F.fromInt = function (n) {
      if (typeof n !== "number" || n !== Math.floor(n) || n >= 2147483648 || n <= -2147483648) throw new Error("fromInt: integer with |n| < 2^31 expected");
      var an = n < 0 ? -n : n, t = alloc(), o = alloc();
      t[0] = an % W; t[1] = (an - t[0]) / W;
      mul(t, R2, o);
      if (n < 0) neg(o, o);
      return o;
    };
    F.add = function (a, b) { var o = alloc(); add(a, b, o); return o; };
    F.sub = function (a, b) { var o = alloc(); sub(a, b, o); return o; };
    F.mul = function (a, b) { var o = alloc(); mul(a, b, o); return o; };
    F.sqr = function (a) { var o = alloc(); sqr(a, o); return o; };
    F.neg = function (a) { var o = alloc(); neg(a, o); return o; };
    F.inv = function (a) { var o = alloc(); inv(a, o); return o; };
    F.pow = function (a, e) {
      if (typeof e !== "number" || e < 0 || e !== Math.floor(e) || e >= 2147483648) throw new Error("pow: exponent must be an integer in [0, 2^31)");
      var el = [e % W, (e - e % W) / W], o = alloc();
      powLimbs(a, el, 32, o);
      return o;
    };
    F.eq = eq;
    F.isZero = isZero;
    F.batchInv = function (arr) {
      var n = arr.length, out = new Array(n), pre = new Array(n), acc = alloc(), t = alloc(), i;
      copy(ONE, acc);
      for (i = 0; i < n; i++) {
        pre[i] = alloc(); copy(acc, pre[i]);
        if (!isZero(arr[i])) mul(acc, arr[i], acc);
      }
      inv(acc, acc);
      for (i = n - 1; i >= 0; i--) {
        if (isZero(arr[i])) { out[i] = alloc(); continue; }
        out[i] = alloc();
        mul(acc, pre[i], out[i]);
        mul(acc, arr[i], t); copy(t, acc);
      }
      return out;
    };

    F._mul = mul; F._sqr = sqr; F._add = add; F._sub = sub; F._neg = neg; F._half = half; F._inv = inv;
    F._copy = copy; F._alloc = alloc; F._isZero = isZero; F._eq = eq; F._fromMont = fromMont;
    F._N0 = N0; F._R2 = R2; F._PL = PL;
    return F;
  };

  ZKPV.Fr = ZKPV.makeField("0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
  ZKPV.Fq = ZKPV.makeField("0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
})();
