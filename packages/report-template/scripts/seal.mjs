// Sealed identity (proof of concept). The SDK takes the DISCLOSE record (name, date of birth, passport number...) out of the
// committed inputs, leaves a placeholder that keeps the record's place and type, and seals the record for the bank:
//   payload = AES-256-GCM(CEK, record), bound to the record's public commitment;
//   the random content key CEK is wrapped with a user-data lock: scrypt(holder name, date of birth, passport number, website,
//   application ID). Only someone who already knows the holder's details can open the record.
// unseal() opens the lock and checks the recovered record against the commitment in the proof.
// Commitment schemes:
//   "zkpassport-v1": today's zkPassport disclosure commitment, sha256(type | 180 | mask | bytes) >> 8. It is unsalted, so
//                    someone who can guess the details can test the guess against the public commitment without scrypt.
//   "salted-v1":     the proposed salted record, type | 212 | salt[32] | mask | bytes (docs/salted-commitment-proposal.md).
//                    The salt is random, made on the phone, committed by the proof and kept only inside the sealed record,
//                    so a guess can only be tested through the slow user-data key.
import crypto from "crypto";

export const SEALED_TYPE = 0xfe;

// The proposed salted DISCLOSE record: type | u16 212 | salt[32] | mask[90] | bytes[90]. Used by tests until zkPassport's
// circuits produce it.
export function saltedDiscloseRecord(unsaltedRecord, salt) {
  if (unsaltedRecord[0] !== 0 || unsaltedRecord.readUInt16BE(1) !== 180) throw new Error("not a DISCLOSE record");
  if (salt.length !== 32) throw new Error("the salt must be 32 bytes");
  return Buffer.concat([Buffer.from([0, 0, 212]), salt, unsaltedRecord.subarray(3)]);
}
export const commitmentOf = (record) => Buffer.concat([Buffer.from([0]), crypto.createHash("sha256").update(record).digest().subarray(0, 31)]);
const DISCLOSE = 0;
const LENGTHS = { "zkpassport-v1": 180, "salted-v1": 212 };
// N = 2^16 (64 MiB): about 0.3 s natively and about 4 s in Acrobat, which opens the record inside the PDF.
const SCRYPT = { N: 1 << 16, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
const b64 = (b) => Buffer.from(b).toString("base64");
const unb64 = (s) => Buffer.from(s, "base64");

// The facts that form the user-data key, in one canonical form, so that the bank can type them in any reasonable way.
export function userDataKeyInput({ name, birthDate, documentNumber, website, subscope }) {
  const nm = String(name).toUpperCase().replace(/[^A-Z]+/g, " ").trim();
  const dob = String(birthDate).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dob)) throw new Error("date of birth must be YYYY-MM-DD");
  const doc = String(documentNumber).toUpperCase().replace(/[^A-Z0-9]/g, "");
  return ["zkpv-seal-v1", nm, dob, doc, String(website).trim().toLowerCase(), String(subscope).trim()].join("|");
}

function records(committed) {
  const out = [];
  for (let o = 0; o < committed.length; ) {
    const len = committed[o] === SEALED_TYPE ? 1 : committed.readUInt16BE(o + 1);
    out.push({ offset: o, type: committed[o], bytes: committed.subarray(o, o + 3 + len) });
    o += 3 + len;
  }
  return out;
}

const gcm = (key, plain, aad) => {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", key, iv);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
};
const ungcm = (key, box, aad) => {
  const d = crypto.createDecipheriv("aes-256-gcm", key, unb64(box.iv));
  if (aad) d.setAAD(aad);
  d.setAuthTag(unb64(box.tag));
  return Buffer.concat([d.update(unb64(box.ct)), d.final()]);
};

// committed: Buffer of committed inputs; commitments: the proof's parameter commitments (Buffers of 32 bytes), in order.
export function sealIdentity({ committed, commitments, facts }) {
  const recs = records(committed);
  const k = recs.findIndex((r) => r.type === DISCLOSE);
  if (k < 0) throw new Error("no DISCLOSE record to seal");
  const record = recs[k].bytes;
  const commitment = commitments[k];
  const cek = crypto.randomBytes(32);
  const payload = gcm(cek, record, commitment);
  const salt = crypto.randomBytes(16);
  const userKey = crypto.scryptSync(userDataKeyInput(facts), salt, 32, SCRYPT);
  const scheme = record.readUInt16BE(1) === LENGTHS["salted-v1"] ? "salted-v1" : "zkpassport-v1";
  const sealed = {
    v: 1, record: k, scheme, commitment: "0x" + Buffer.from(commitment).toString("hex"), payload,
    locks: [
      { type: "user-data", kdf: { alg: "scrypt", N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: b64(salt) }, wrapped: gcm(userKey, cek, Buffer.from("user-data")) },
    ],
  };
  const placeholder = Buffer.from([SEALED_TYPE, 0, 1, DISCLOSE]);
  const out = Buffer.concat([committed.subarray(0, recs[k].offset), placeholder, committed.subarray(recs[k].offset + record.length)]);
  return { committed: out, sealed };
}

const sha256Field = (b) => Buffer.concat([Buffer.from([0]), crypto.createHash("sha256").update(b).digest().subarray(0, 31)]);

// Opens a sealed record with the holder's details (user-data lock). Returns the record and the identity it holds, after
// checking the record against the commitment in the proof.
// method is the proof's verification method (its last public input): an Aadhaar (101) uses the passport layout.
export function unsealIdentity(sealed, facts, method) {
  const lock = sealed.locks.find((l) => l.type === "user-data");
  const key = crypto.scryptSync(userDataKeyInput(facts), unb64(lock.kdf.salt), 32, { N: lock.kdf.N, r: lock.kdf.r, p: lock.kdf.p, maxmem: SCRYPT.maxmem });
  let cek;
  try { cek = ungcm(key, lock.wrapped, Buffer.from("user-data")); } catch (e) { throw new Error("these holder details do not open the record"); }
  const commitment = Buffer.from(sealed.commitment.slice(2), "hex");
  const record = ungcm(cek, sealed.payload, commitment);
  if (!sha256Field(record).equals(commitment)) throw new Error("the unsealed record does not match the proof's commitment");
  const scheme = sealed.scheme || "zkpassport-v1";
  if (record.readUInt16BE(1) !== LENGTHS[scheme]) throw new Error("the unsealed record does not have the length of scheme " + scheme);
  const d = record.subarray(scheme === "salted-v1" ? 3 + 32 : 3), mask = d.subarray(0, 90), bytes = d.subarray(90);
  const td3 = method === 101 || bytes[0] === 80;
  if (method !== 101 && mask[0] !== 1) throw new Error("the record does not say which kind of document it is");
  const at = td3 ? { name: [5, 44], number: [44, 53], nationality: [54, 57], birth: [57, 63] } : { name: [60, 90], number: [5, 14], nationality: [45, 48], birth: [30, 36] };
  const fieldAt = (a, b) => (mask.subarray(a, b).every((x) => x === 1) ? bytes.subarray(a, b).toString("latin1") : null);
  let nameEnd = at.name[0]; while (nameEnd < at.name[1] && mask[nameEnd] === 1) nameEnd++;
  const name = nameEnd > at.name[0] ? bytes.subarray(at.name[0], nameEnd).toString("latin1") : null, dob = fieldAt(...at.birth), doc = fieldAt(...at.number), nat = fieldAt(...at.nationality);
  const nameText = name && name.replace(/<+$/, "").split("<<").reverse().map((s) => s.replace(/</g, " ")).join(" ").trim();
  return {
    record, scheme,
    identity: {
      name: nameText, nationality: nat, documentNumber: doc && doc.replace(/<+$/, ""),
      birthDate: dob && ((+dob.slice(0, 2) > 30 ? "19" : "20") + dob.slice(0, 2) + "-" + dob.slice(2, 4) + "-" + dob.slice(4, 6)),
    },
  };
}
