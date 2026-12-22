// The ES5 crypto that opens a sealed identity inside the PDF, against node's crypto.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import { loadZKPV } from "./load.mjs";

const { ZKPV } = loadZKPV({ only: ["00", "35", "36"] });
const A = (b) => Array.from(b);

test("HMAC-SHA256 and base64 match node", () => {
  for (const n of [0, 1, 63, 64, 65, 200]) {
    const k = crypto.randomBytes(n), m = crypto.randomBytes(n * 3 + 1);
    assert.deepEqual(Buffer.from(ZKPV.sealCrypto.hmac(A(k), A(m))), crypto.createHmac("sha256", k).update(m).digest());
    assert.deepEqual(Buffer.from(ZKPV.sealCrypto.base64(m.toString("base64"))), m);
  }
});

test("scrypt matches node for several parameters", () => {
  for (const [N, r, p, len] of [[16, 1, 1, 32], [1024, 8, 1, 32], [256, 4, 2, 64]]) {
    const pw = crypto.randomBytes(20), salt = crypto.randomBytes(16);
    assert.deepEqual(Buffer.from(ZKPV.scrypt(A(pw), A(salt), N, r, p, len)), crypto.scryptSync(pw, salt, len, { N, r, p }), "N=" + N);
  }
});

test("AES-256-GCM decryption matches node, and a wrong tag, key or AAD is rejected", () => {
  for (const n of [0, 1, 16, 32, 183, 1000]) {
    const key = crypto.randomBytes(32), iv = crypto.randomBytes(12), aad = crypto.randomBytes(n % 40), pt = crypto.randomBytes(n);
    const c = crypto.createCipheriv("aes-256-gcm", key, iv); c.setAAD(aad);
    const ct = Buffer.concat([c.update(pt), c.final()]), tag = c.getAuthTag();
    assert.deepEqual(Buffer.from(ZKPV.aesGcmDecrypt(A(key), A(iv), A(ct), A(tag), A(aad))), pt);
    const bad = Buffer.from(tag); bad[0] ^= 1;
    assert.throws(() => ZKPV.aesGcmDecrypt(A(key), A(iv), A(ct), A(bad), A(aad)), /authentication failed/);
    const k2 = Buffer.from(key); k2[5] ^= 1;
    assert.throws(() => ZKPV.aesGcmDecrypt(A(k2), A(iv), A(ct), A(tag), A(aad)));
    assert.throws(() => ZKPV.aesGcmDecrypt(A(key), A(iv), A(ct), A(tag), A(aad).concat([1])));
  }
});
