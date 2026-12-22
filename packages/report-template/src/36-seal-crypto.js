/* Crypto for opening a sealed identity inside the PDF: HMAC-SHA256, PBKDF2, scrypt, AES-256-GCM and base64. ES5 only.
 * Matches node's crypto.scryptSync and aes-256-gcm (scripts/seal.mjs makes the sealed record). */
(function (Z) {
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function base64(s) {
    var out = [], buf = 0, bits = 0, i, v;
    s = String(s).replace(/[\s=]+/g, "");
    for (i = 0; i < s.length; i++) {
      v = B64.indexOf(s.charAt(i));
      if (v < 0) throw new Error("invalid base64");
      buf = (buf << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 255); }
    }
    return out;
  }

  function hmac(key, msg) {
    var k = key.length > 64 ? Z.sha256(key) : key, ip = [], op = [], i;
    for (i = 0; i < 64; i++) { ip.push((k[i] || 0) ^ 0x36); op.push((k[i] || 0) ^ 0x5c); }
    return Z.sha256(op.concat(Z.sha256(ip.concat(msg))));
  }

  // PBKDF2-HMAC-SHA256 with one iteration (all that scrypt needs).
  function pbkdf2once(pw, salt, len) {
    var out = [], i = 1, t;
    while (out.length < len) {
      t = hmac(pw, salt.concat([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]));
      out = out.concat(t); i++;
    }
    return Array.prototype.slice.call(out, 0, len);
  }

  function salsa8(B, x) {
    var i, j;
    for (i = 0; i < 16; i++) x[i] = B[i];
    for (i = 0; i < 8; i += 2) {
      j = x[0] + x[12]; x[4] ^= (j << 7) | (j >>> 25); j = x[4] + x[0]; x[8] ^= (j << 9) | (j >>> 23);
      j = x[8] + x[4]; x[12] ^= (j << 13) | (j >>> 19); j = x[12] + x[8]; x[0] ^= (j << 18) | (j >>> 14);
      j = x[5] + x[1]; x[9] ^= (j << 7) | (j >>> 25); j = x[9] + x[5]; x[13] ^= (j << 9) | (j >>> 23);
      j = x[13] + x[9]; x[1] ^= (j << 13) | (j >>> 19); j = x[1] + x[13]; x[5] ^= (j << 18) | (j >>> 14);
      j = x[10] + x[6]; x[14] ^= (j << 7) | (j >>> 25); j = x[14] + x[10]; x[2] ^= (j << 9) | (j >>> 23);
      j = x[2] + x[14]; x[6] ^= (j << 13) | (j >>> 19); j = x[6] + x[2]; x[10] ^= (j << 18) | (j >>> 14);
      j = x[15] + x[11]; x[3] ^= (j << 7) | (j >>> 25); j = x[3] + x[15]; x[7] ^= (j << 9) | (j >>> 23);
      j = x[7] + x[3]; x[11] ^= (j << 13) | (j >>> 19); j = x[11] + x[7]; x[15] ^= (j << 18) | (j >>> 14);
      j = x[0] + x[3]; x[1] ^= (j << 7) | (j >>> 25); j = x[1] + x[0]; x[2] ^= (j << 9) | (j >>> 23);
      j = x[2] + x[1]; x[3] ^= (j << 13) | (j >>> 19); j = x[3] + x[2]; x[0] ^= (j << 18) | (j >>> 14);
      j = x[5] + x[4]; x[6] ^= (j << 7) | (j >>> 25); j = x[6] + x[5]; x[7] ^= (j << 9) | (j >>> 23);
      j = x[7] + x[6]; x[4] ^= (j << 13) | (j >>> 19); j = x[4] + x[7]; x[5] ^= (j << 18) | (j >>> 14);
      j = x[10] + x[9]; x[11] ^= (j << 7) | (j >>> 25); j = x[11] + x[10]; x[8] ^= (j << 9) | (j >>> 23);
      j = x[8] + x[11]; x[9] ^= (j << 13) | (j >>> 19); j = x[9] + x[8]; x[10] ^= (j << 18) | (j >>> 14);
      j = x[15] + x[14]; x[12] ^= (j << 7) | (j >>> 25); j = x[12] + x[15]; x[13] ^= (j << 9) | (j >>> 23);
      j = x[13] + x[12]; x[14] ^= (j << 13) | (j >>> 19); j = x[14] + x[13]; x[15] ^= (j << 18) | (j >>> 14);
    }
    for (i = 0; i < 16; i++) B[i] = (B[i] + x[i]) | 0;
  }

  // BlockMix: B (2r blocks of 16 words) -> Y, using X as scratch; result back in B.
  function blockMix(B, Y, X, x, r) {
    var i, j, k;
    for (k = 0; k < 16; k++) X[k] = B[(2 * r - 1) * 16 + k];
    for (i = 0; i < 2 * r; i++) {
      for (k = 0; k < 16; k++) X[k] ^= B[i * 16 + k];
      salsa8(X, x);
      j = (i & 1) ? r + (i >> 1) : (i >> 1);
      for (k = 0; k < 16; k++) Y[j * 16 + k] = X[k];
    }
    for (k = 0; k < 32 * r; k++) B[k] = Y[k];
  }

  Z.scrypt = function (password, salt, N, r, p, dkLen) {
    if (N < 2 || (N & (N - 1)) !== 0) throw new Error("scrypt N must be a power of 2");
    var B = pbkdf2once(password, salt, 128 * r * p), W = 32 * r, V = new Int32Array(W * N), X = new Int32Array(W), Y = new Int32Array(W);
    var T = new Int32Array(16), x = new Int32Array(16), i, j, k, q, off, out = [];
    for (q = 0; q < p; q++) {
      off = q * 128 * r;
      for (k = 0; k < W; k++) X[k] = B[off + 4 * k] | (B[off + 4 * k + 1] << 8) | (B[off + 4 * k + 2] << 16) | (B[off + 4 * k + 3] << 24);
      for (i = 0; i < N; i++) { V.set(X, i * W); blockMix(X, Y, T, x, r); }
      for (i = 0; i < N; i++) {
        j = X[(2 * r - 1) * 16] & (N - 1);
        for (k = 0; k < W; k++) X[k] ^= V[j * W + k];
        blockMix(X, Y, T, x, r);
      }
      for (k = 0; k < W; k++) { B[off + 4 * k] = X[k] & 255; B[off + 4 * k + 1] = (X[k] >>> 8) & 255; B[off + 4 * k + 2] = (X[k] >>> 16) & 255; B[off + 4 * k + 3] = (X[k] >>> 24) & 255; }
    }
    out = pbkdf2once(password, B, dkLen);
    return out;
  };

  // ---- AES-256 (encryption direction only, which is all that GCM needs) ----
  var SBOX = null;
  function sbox() {
    var s = [], p = 1, q = 1, x;
    if (SBOX) return SBOX;
    do {
      p = p ^ ((p << 1) & 255) ^ (p & 0x80 ? 0x1b : 0);
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 0x80) q ^= 0x09;
      x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
      s[p] = (x ^ 0x63) & 255;
    } while (p !== 1);
    s[0] = 0x63;
    SBOX = s;
    return s;
  }
  function xt(a) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 255; }

  function expandKey(key) {
    var S = sbox(), w = Array.prototype.slice.call(key, 0), i, t, rcon = 1;
    for (i = 32; i < 240; i += 4) {
      t = [w[i - 4], w[i - 3], w[i - 2], w[i - 1]];
      if (i % 32 === 0) { t = [S[t[1]] ^ rcon, S[t[2]], S[t[3]], S[t[0]]]; rcon = xt(rcon); }
      else if (i % 32 === 16) t = [S[t[0]], S[t[1]], S[t[2]], S[t[3]]];
      w.push(w[i - 32] ^ t[0], w[i - 31] ^ t[1], w[i - 30] ^ t[2], w[i - 29] ^ t[3]);
    }
    return w;
  }

  function encryptBlock(w, input) {
    var S = sbox(), s = [], t = [], round, c, i, a0, a1, a2, a3;
    for (i = 0; i < 16; i++) s[i] = input[i] ^ w[i];
    for (round = 1; round <= 14; round++) {
      for (i = 0; i < 16; i++) t[i] = S[s[(i + 4 * (i % 4)) % 16]];
      if (round < 14) {
        for (c = 0; c < 4; c++) {
          a0 = t[4 * c]; a1 = t[4 * c + 1]; a2 = t[4 * c + 2]; a3 = t[4 * c + 3];
          t[4 * c] = xt(a0) ^ xt(a1) ^ a1 ^ a2 ^ a3;
          t[4 * c + 1] = a0 ^ xt(a1) ^ xt(a2) ^ a2 ^ a3;
          t[4 * c + 2] = a0 ^ a1 ^ xt(a2) ^ xt(a3) ^ a3;
          t[4 * c + 3] = xt(a0) ^ a0 ^ a1 ^ a2 ^ xt(a3);
        }
      }
      for (i = 0; i < 16; i++) s[i] = t[i] ^ w[16 * round + i];
    }
    return s;
  }

  // Multiplication in GF(2^128) with the GCM bit order.
  function gmul(X, Y) {
    var Zr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], V = Array.prototype.slice.call(Y, 0), i, j, lsb;
    for (i = 0; i < 128; i++) {
      if ((X[i >> 3] >> (7 - (i & 7))) & 1) for (j = 0; j < 16; j++) Zr[j] ^= V[j];
      lsb = V[15] & 1;
      for (j = 15; j > 0; j--) V[j] = (V[j] >>> 1) | ((V[j - 1] & 1) << 7);
      V[0] >>>= 1;
      if (lsb) V[0] ^= 0xe1;
    }
    return Zr;
  }

  function ghash(H, aad, ct) {
    var Y = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    function absorb(data) {
      var i, j;
      for (i = 0; i < data.length; i += 16) {
        for (j = 0; j < 16; j++) Y[j] ^= i + j < data.length ? data[i + j] : 0;
        Y = gmul(Y, H);
      }
    }
    function len64(n) { var bits = n * 8, hi = Math.floor(bits / 4294967296), lo = bits >>> 0; return [(hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255, (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255]; }
    absorb(aad); absorb(ct);
    absorb(len64(aad.length).concat(len64(ct.length)));
    return Y;
  }

  // AES-256-GCM decryption with a 12-byte IV. Throws if the tag does not match.
  Z.aesGcmDecrypt = function (key, iv, ct, tag, aad) {
    var w = expandKey(key), H = encryptBlock(w, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), J0 = iv.concat([0, 0, 0, 1]);
    var S = ghash(H, aad || [], ct), E = encryptBlock(w, J0), diff = 0, i, j, ctr = Array.prototype.slice.call(J0, 0), ks, out = [], n;
    for (i = 0; i < 16; i++) diff |= (S[i] ^ E[i]) ^ tag[i];
    if (diff !== 0 || tag.length !== 16) throw new Error("authentication failed");
    for (i = 0; i < ct.length; i += 16) {
      n = ((ctr[12] << 24) | (ctr[13] << 16) | (ctr[14] << 8) | ctr[15]) + 1;
      ctr[12] = (n >>> 24) & 255; ctr[13] = (n >>> 16) & 255; ctr[14] = (n >>> 8) & 255; ctr[15] = n & 255;
      ks = encryptBlock(w, ctr);
      for (j = 0; j < 16 && i + j < ct.length; j++) out.push(ct[i + j] ^ ks[j]);
    }
    return out;
  };

  Z.sealCrypto = { base64: base64, hmac: hmac };
})(ZKPV);
