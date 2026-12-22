/* Keccak-256 (the Ethereum variant, padding 0x01), 64-bit lanes held as two 32-bit halves. */
(function () {
  var RC = [
    0x00000001, 0x00000000, 0x00008082, 0x00000000, 0x0000808a, 0x80000000, 0x80008000, 0x80000000,
    0x0000808b, 0x00000000, 0x80000001, 0x00000000, 0x80008081, 0x80000000, 0x00008009, 0x80000000,
    0x0000008a, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000,
    0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000,
    0x00008002, 0x80000000, 0x00000080, 0x80000000, 0x0000800a, 0x00000000, 0x8000000a, 0x80000000,
    0x80008081, 0x80000000, 0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000
  ];
  var ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
  var PI = new Array(25);
  (function () { var x, y; for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) PI[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5); })();
  var B = new Int32Array(50), C = new Int32Array(10);

  function permute(s) {
    var round, x, y, i, lo, hi, n, t, dlo, dhi, dst;
    for (round = 0; round < 24; round++) {
      for (x = 0; x < 5; x++) {
        C[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        C[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (x = 0; x < 5; x++) {
        lo = C[2 * ((x + 1) % 5)]; hi = C[2 * ((x + 1) % 5) + 1];
        dlo = C[2 * ((x + 4) % 5)] ^ ((lo << 1) | (hi >>> 31));
        dhi = C[2 * ((x + 4) % 5) + 1] ^ ((hi << 1) | (lo >>> 31));
        for (y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dlo; s[2 * (x + y) + 1] ^= dhi; }
      }
      for (i = 0; i < 25; i++) {
        lo = s[2 * i]; hi = s[2 * i + 1]; n = ROT[i];
        if (n >= 32) { t = lo; lo = hi; hi = t; n -= 32; }
        dst = 2 * PI[i];
        if (n === 0) { B[dst] = lo; B[dst + 1] = hi; }
        else { B[dst] = (lo << n) | (hi >>> (32 - n)); B[dst + 1] = (hi << n) | (lo >>> (32 - n)); }
      }
      for (y = 0; y < 25; y += 5) {
        for (x = 0; x < 5; x++) {
          s[2 * (x + y)] = B[2 * (x + y)] ^ (~B[2 * (((x + 1) % 5) + y)] & B[2 * (((x + 2) % 5) + y)]);
          s[2 * (x + y) + 1] = B[2 * (x + y) + 1] ^ (~B[2 * (((x + 1) % 5) + y) + 1] & B[2 * (((x + 2) % 5) + y) + 1]);
        }
      }
      s[0] ^= RC[2 * round]; s[1] ^= RC[2 * round + 1];
    }
  }

  ZKPV.keccak256 = function (bytes) {
    var rate = 136, s = new Int32Array(50), len = bytes.length, off = 0, i, j, lane, blockLen, buf, out;
    buf = new Array(rate);
    while (true) {
      blockLen = len - off;
      if (blockLen >= rate) {
        for (i = 0; i < rate; i++) buf[i] = bytes[off + i];
        off += rate;
      } else {
        for (i = 0; i < blockLen; i++) buf[i] = bytes[off + i];
        for (i = blockLen; i < rate; i++) buf[i] = 0;
        buf[blockLen] ^= 0x01;
        buf[rate - 1] ^= 0x80;
        off = len + 1;
      }
      for (j = 0; j < rate / 8; j++) {
        lane = 8 * j;
        s[2 * j] ^= buf[lane] | (buf[lane + 1] << 8) | (buf[lane + 2] << 16) | (buf[lane + 3] << 24);
        s[2 * j + 1] ^= buf[lane + 4] | (buf[lane + 5] << 8) | (buf[lane + 6] << 16) | (buf[lane + 7] << 24);
      }
      permute(s);
      if (off > len) break;
    }
    out = new Array(32);
    for (j = 0; j < 4; j++) {
      for (i = 0; i < 4; i++) { out[8 * j + i] = (s[2 * j] >>> (8 * i)) & 0xff; out[8 * j + 4 + i] = (s[2 * j + 1] >>> (8 * i)) & 0xff; }
    }
    return out;
  };
})();
