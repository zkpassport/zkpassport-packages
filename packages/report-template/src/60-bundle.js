/* Bundle parsing and verification.
 * v1: "ZKPP" | version u8 = 1 | vk hash (32) | u16 BE public-input byte length | public inputs | u16 BE proof byte length | proof.
 * v2: v1 with version 2, followed by u16 BE committed-input byte length | committed inputs (zkPassport outer proofs: the
 * disclosure parameters and results that the proof's parameter commitments cover). */
(function (Z) {
  var MAGIC = [0x5a, 0x4b, 0x50, 0x50];
  var HEX = "0123456789abcdef";
  var TWO53 = 9007199254740992;

  function bytesToHex(bytes, start, end) {
    var s = "";
    var i;
    if (start === undefined) start = 0;
    if (end === undefined) end = bytes.length;
    for (i = start; i < end; i++) s += HEX.charAt((bytes[i] >> 4) & 15) + HEX.charAt(bytes[i] & 15);
    return s;
  }

  function hexToBytes(hex) {
    var h = String(hex);
    var n, out, i, hi, lo;
    if (h.charAt(0) === "0" && (h.charAt(1) === "x" || h.charAt(1) === "X")) h = h.substring(2);
    if (h.length % 2 !== 0) throw new Error("hex string has an odd length");
    n = h.length / 2;
    out = new Uint8Array(n);
    for (i = 0; i < n; i++) {
      hi = hexDigit(h.charCodeAt(2 * i));
      lo = hexDigit(h.charCodeAt(2 * i + 1));
      if (hi < 0 || lo < 0) throw new Error("hex string has a character that is not hex at position " + (2 * i));
      out[i] = (hi << 4) | lo;
    }
    return out;
  }

  function hexDigit(c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 97 && c <= 102) return c - 87;
    if (c >= 65 && c <= 70) return c - 55;
    return -1;
  }

  function normHash(h) {
    var s = String(h).toLowerCase();
    if (s.substring(0, 2) === "0x") s = s.substring(2);
    while (s.length < 64) s = "0" + s;
    return "0x" + s;
  }

  function copyBytes(bytes, start, end) {
    var out = new Uint8Array(end - start);
    var i;
    for (i = start; i < end; i++) out[i - start] = bytes[i];
    return out;
  }

  function parseBundle(bytes) {
    var len, pos, piLen, proofLen, version, vkHash, publicInputs, proof, i, committed, cLen;
    if (!bytes || typeof bytes.length !== "number") throw new Error("bundle is not a byte array");
    len = bytes.length;
    if (len < 5) throw new Error("bundle is too short (" + len + " bytes)");
    for (i = 0; i < 4; i++) {
      if (bytes[i] !== MAGIC[i]) throw new Error("bundle does not start with ZKPP");
    }
    version = bytes[4];
    if (version !== 1 && version !== 2) throw new Error("bundle version " + version + " is not supported (expected 1 or 2)");
    pos = 5;
    if (len < pos + 32 + 2) throw new Error("bundle is truncated in the vk hash");
    vkHash = "0x" + bytesToHex(bytes, pos, pos + 32);
    pos += 32;
    piLen = (bytes[pos] << 8) | bytes[pos + 1];
    pos += 2;
    if (piLen % 32 !== 0) throw new Error("public input length " + piLen + " is not a multiple of 32");
    if (len < pos + piLen + 2) throw new Error("bundle is truncated in the public inputs");
    publicInputs = copyBytes(bytes, pos, pos + piLen);
    pos += piLen;
    proofLen = (bytes[pos] << 8) | bytes[pos + 1];
    pos += 2;
    if (proofLen === 0) throw new Error("proof is empty");
    if (len < pos + proofLen) throw new Error("bundle is truncated in the proof (" + (len - pos) + " of " + proofLen + " bytes)");
    proof = copyBytes(bytes, pos, pos + proofLen);
    pos += proofLen;
    committed = null;
    if (version === 2) {
      if (len < pos + 2) throw new Error("bundle is truncated before the committed inputs");
      cLen = (bytes[pos] << 8) | bytes[pos + 1];
      pos += 2;
      if (len < pos + cLen) throw new Error("bundle is truncated in the committed inputs");
      committed = copyBytes(bytes, pos, pos + cLen);
      pos += cLen;
    }
    if (pos !== len) throw new Error("bundle has " + (len - pos) + " extra bytes after the " + (version === 2 ? "committed inputs" : "proof"));
    return { version: version, vkHash: vkHash, publicInputs: publicInputs, proof: proof, committedInputs: committed };
  }

  function isFlagName(name) {
    return name === "over18" || name.substring(0, 2) === "is";
  }

  function formatField(name, word) {
    var hex = bytesToHex(word, 0, 32);
    var i, v, small;
    small = true;
    for (i = 0; i < 25; i++) {
      if (word[i] !== 0) { small = false; break; }
    }
    if (small && word[25] >= 32) small = false;
    if (small) {
      v = 0;
      for (i = 25; i < 32; i++) v = v * 256 + word[i];
      if (v >= TWO53) small = false;
    }
    if (small && isFlagName(name) && (v === 0 || v === 1)) return v === 1 ? "Yes" : "No";
    if (small) {
      if (v < 10) return String(v);
      return String(v) + " (0x" + v.toString(16) + ")";
    }
    return "0x" + hex;
  }

  function hexToDecimal(hex) {
    var digits = [0], i, j, carry, v, s = "";
    for (i = 0; i < hex.length; i++) {
      carry = hexDigit(hex.charCodeAt(i));
      for (j = 0; j < digits.length; j++) { v = digits[j] * 16 + carry; digits[j] = v % 10; carry = Math.floor(v / 10); }
      while (carry > 0) { digits.push(carry % 10); carry = Math.floor(carry / 10); }
    }
    for (i = digits.length - 1; i >= 0; i--) s += digits[i];
    s = s.replace(/^0+(?=\d)/, "");
    return s;
  }

  function leadingZeroBytes(word) { var i; for (i = 0; i < 32; i++) if (word[i] !== 0) return i; return 32; }

  function formatTyped(type, word) {
    var hex = bytesToHex(word, 0, 32), d, i, s;
    if (type === "hash") return "0x" + hex;
    if (type === "uint") return hexToDecimal(hex);
    if (type === "date8") {
      d = hexToDecimal(hex);
      return d.length === 8 ? d.substr(0, 4) + "-" + d.substr(4, 2) + "-" + d.substr(6, 2) : d;
    }
    if (type === "bool") {
      if (leadingZeroBytes(word) >= 31 && word[31] <= 1) return word[31] === 1 ? "Yes" : "No";
      return "0x" + hex;
    }
    if (type === "ascii3") {
      if (leadingZeroBytes(word) >= 29) {
        s = "";
        for (i = 29; i < 32; i++) { if (word[i] < 32 || word[i] > 126) return "0x" + hex; s += String.fromCharCode(word[i]); }
        return s;
      }
      return "0x" + hex;
    }
    return "0x" + hex;
  }

  // The proven check date as a number YYYYMMDD (raw is the 0x-prefixed public input word; the circuit limits it to 8 digits).
  function date8Number(raw) { return parseInt(hexToDecimal(normHash(raw).substr(2)), 10); }

  // The circuit does not bind the check date to the real date, so a prover could pick a future date (for example to turn
  // a minor into "Age 18 or over"). Accept dates up to tomorrow (UTC), to allow for time zones.
  if (!Z.latestCheckDate) {
    Z.latestCheckDate = function () {
      var d = new Date(new Date().getTime() + 86400000);
      return d.getUTCFullYear() * 10000 + (d.getUTCMonth() + 1) * 100 + d.getUTCDate();
    };
  }
  // The same limit as unix seconds, for zkPassport proofs (their current date is a timestamp).
  if (!Z.latestCheckTime) Z.latestCheckTime = function () { return Math.floor(new Date().getTime() / 1000) + 86400; };

  // Is root a valid root of the named registry (certificate, circuit or sanctions) for a proof made at time t (unix
  // seconds)? The same rule as the registry contract in VALID_WITHIN_WINDOW mode: the latest root is valid; an older root
  // is valid when its validity overlaps [t - window, t]. Revoked roots are never valid. The list comes from
  // src/55-roots.js, pinned when the template was built.
  function rootValid(name, root, t) {
    var i, want = normHash(root), test = Z.TEST_ROOTS && Z.TEST_ROOTS[name];
    if (test) for (i = 0; i < test.length; i++) if (normHash(test[i]) === want) return true;
    return rootInRegistry(Z.ROOTS, name, want, t) || rootInRegistry(Z.TEST_REGISTRY, name, want, t);
  }

  function rootInRegistry(set, name, want, t) {
    var reg = set && set.registries ? set.registries[name] : null, i, e;
    if (!reg || reg.mode !== "VALID_WITHIN_WINDOW") return false;
    for (i = 0; i < reg.roots.length; i++) {
      e = reg.roots[i];
      if (normHash(e.root) !== want) continue;
      if (e.revoked) return false;
      if (i === reg.roots.length - 1 && e.validTo === 0) return true;
      return e.validFrom <= t && (e.validTo === 0 || e.validTo >= t - reg.windowSecs);
    }
    return false;
  }

  function result(status, reason, label, vkHash, fields) {
    return { ok: status === "valid", status: status, reason: reason, label: label || "", vkHash: vkHash || "", fields: fields || [], failed: [] };
  }

  // ---- zkPassport outer proofs (github.com/zkpassport/circuits, checked as zkPassport's SubVerifier and VerifierHelper do) ----
  var PROOF_TYPES = ["DISCLOSE", "AGE", "BIRTHDATE", "EXPIRY_DATE", "NATIONALITY_INCLUSION", "NATIONALITY_EXCLUSION",
    "ISSUING_COUNTRY_INCLUSION", "ISSUING_COUNTRY_EXCLUSION", "BIND", "SANCTIONS", "FACEMATCH", "ATTESTED_ID"];
  var SEALED = 0xfe;
  var RECORD_LEN = { DISCLOSE: 180, AGE: 2, BIRTHDATE: 16, EXPIRY_DATE: 16, NATIONALITY_INCLUSION: 600, NATIONALITY_EXCLUSION: 600,
    ISSUING_COUNTRY_INCLUSION: 600, ISSUING_COUNTRY_EXCLUSION: 600, BIND: 509, SANCTIONS: 33, FACEMATCH: 130, ATTESTED_ID: 130 };

  function wordAt(bytes, i) { return bytes.subarray ? bytes.subarray(32 * i, 32 * i + 32) : Array.prototype.slice.call(bytes, 32 * i, 32 * i + 32); }
  function wordHex(w) { return "0x" + bytesToHex(w, 0, 32); }
  function wordNumber(w) { var i, v = 0; for (i = 0; i < 32; i++) { if (i < 25 && w[i] !== 0) return -1; v = v * 256 + w[i]; } return v; }
  function sameWord(a, b) { var i; for (i = 0; i < 32; i++) if ((a[i] & 255) !== (b[i] & 255)) return false; return true; }
  function bytesNumber(b, start, n) { var i, v = 0; for (i = 0; i < n; i++) v = v * 256 + b[start + i]; return v; }
  function isoDate(seconds) {
    var d = new Date(seconds * 1000), m = d.getUTCMonth() + 1, day = d.getUTCDate();
    return d.getUTCFullYear() + "-" + (m < 10 ? "0" : "") + m + "-" + (day < 10 ? "0" : "") + day;
  }
  function ascii(b, start, end) { var s = "", i; for (i = start; i < end; i++) s += String.fromCharCode(b[i]); return s; }

  // The committed inputs are records: proof type (1 byte) | length (2 bytes) | data. Each record's sha256 >> 8 must equal the
  // matching parameter commitment, in order, and the records must cover the committed inputs exactly.
  function zkpRecords(committed, commitments) {
    var out = [], off = 0, k = 0, t, n, rec, i;
    while (off < committed.length) {
      if (off + 3 > committed.length) throw new Error("the committed inputs are truncated");
      if (committed[off] === SEALED) {
        // A record that the SDK sealed (encrypted) for the bank: only its type is here. Its commitment cannot be checked
        // without the plaintext; the unseal tool checks it.
        t = PROOF_TYPES[committed[off + 3]];
        if (committed[off + 1] !== 0 || committed[off + 2] !== 1 || !t) throw new Error("the committed inputs have a malformed sealed record");
        if (k >= commitments.length) throw new Error("the committed inputs have more records than the proof has commitments");
        out.push({ type: t, sealed: true, data: null });
        off += 4;
        k++;
        continue;
      }
      t = PROOF_TYPES[committed[off]];
      n = (committed[off + 1] << 8) | committed[off + 2];
      if (!t || RECORD_LEN[t] !== n) throw new Error("the committed inputs have an unknown record (type " + committed[off] + ", length " + n + ")");
      if (off + 3 + n > committed.length) throw new Error("the committed inputs are truncated");
      if (k >= commitments.length) throw new Error("the committed inputs have more records than the proof has commitments");
      rec = [];
      for (i = off; i < off + 3 + n; i++) rec.push(committed[i]);
      if (!sameWord(Z.sha256Field(rec), commitments[k])) throw new Error("the committed inputs for " + t + " do not match the proof's commitment " + (k + 1));
      out.push({ type: t, data: Array.prototype.slice.call(rec, 3) });
      off += 3 + n;
      k++;
    }
    if (k !== commitments.length) throw new Error("the proof has " + commitments.length + " commitments but the committed inputs have " + k + " records");
    return out;
  }

  function onlyRecord(records, type) {
    var found = null, i;
    for (i = 0; i < records.length; i++) {
      if (records[i].type !== type) continue;
      if (found) throw new Error("the proof has more than one " + type + " record");
      found = records[i];
    }
    return found;
  }

  function mrzField(d, start, end) {
    var i;
    for (i = start; i < end; i++) if (d[i] !== 1) return null;
    return ascii(d, 90 + start, 90 + end);
  }

  function mrzDate(yymmdd, t) {
    var yy, cy;
    if (!yymmdd || !/^\d{6}$/.test(yymmdd)) return null;
    yy = parseInt(yymmdd.substr(0, 2), 10); cy = parseInt(isoDate(t).substr(2, 2), 10);
    return (yy > cy ? "19" : "20") + yymmdd.substr(0, 2) + "-" + yymmdd.substr(2, 2) + "-" + yymmdd.substr(4, 2);
  }

  // The SDK discloses a name by masking only its letters, not the padding after them: the masked run from the start of
  // the name field.
  function mrzNameField(d, start, end) {
    var i = start;
    while (i < end && d[i] === 1) i++;
    return i > start ? ascii(d, 90 + start, 90 + i) : null;
  }

  function mrzName(s) {
    var parts = s.replace(/<+$/, "").split("<<"), surname = parts[0].replace(/</g, " "), given = (parts[1] || "").replace(/</g, " ");
    return (given ? given + " " : "") + surname;
  }

  // The country codes of a nationality inclusion record (3 bytes each, the list ends at the first zero byte).
  function countryList(rec) {
    var out = [], i;
    for (i = 0; i + 3 <= rec.data.length && rec.data[i] !== 0; i += 3) out.push(ascii(rec.data, i, i + 3));
    return out;
  }

  var MAX_CLAIMS = 9, MAX_COMMITMENTS = 11;
  var METHOD_TEXT = { 100: "Chip of a passport or ID card, signed by the issuing country", 101: "Aadhaar QR code, signed by UIDAI",
    200: "ID read by camera on an attested iPhone, with a strict face match", 201: "ID read by camera on an attested Android phone, with a strict face match" };
  var COUNTRY_TEXT = { NATIONALITY_INCLUSION: "Nationality is one of", NATIONALITY_EXCLUSION: "Nationality is none of",
    ISSUING_COUNTRY_INCLUSION: "Issuing country is one of", ISSUING_COUNTRY_EXCLUSION: "Issuing country is none of" };
  var RECORD_TEXT = { DISCLOSE: "Disclosed details", AGE: "Age limits", BIRTHDATE: "Date of birth limits", EXPIRY_DATE: "Expiry date limits",
    NATIONALITY_INCLUSION: "Nationality list", NATIONALITY_EXCLUSION: "Excluded nationalities", ISSUING_COUNTRY_INCLUSION: "Issuing country list",
    ISSUING_COUNTRY_EXCLUSION: "Excluded issuing countries", BIND: "Bound data", SANCTIONS: "Sanctions list root", FACEMATCH: "Face match attestation",
    ATTESTED_ID: "Device attestation" };

  // A statement about a value with a lower and an upper limit, where 0 means no limit. Dates say "on or after"; numbers "or over".
  function rangeText(subject, min, max, show, isDate) {
    if (min && max) return min === max ? subject + (isDate ? " on " : " ") + show(min) : subject + " between " + show(min) + " and " + show(max);
    if (min) return isDate ? subject + " on or after " + show(min) : subject + " " + show(min) + " or over";
    if (max) return isDate ? subject + " on or before " + show(max) : subject + " " + show(max) + " or under";
    return subject + " not limited";
  }

  function pad(text, width) { while (text.length < width) text += " "; return text; }

  // The circuits count a date of birth in seconds from 1900, so that it is never negative.
  function birthDay(seconds) { return isoDate(seconds - 2208988800); }

  // The values a proof is bound to: TLV entries of id (1) | length (2) | value, where 1 is an address, 2 a chain ID and 3 free data.
  function bound(d) {
    var out = {}, o = 0, id, len, v;
    while (o + 3 <= d.length && d[o] !== 0) {
      id = d[o]; len = (d[o + 1] << 8) | d[o + 2]; v = Array.prototype.slice.call(d, o + 3, o + 3 + len);
      if (id === 1) out.address = "0x" + bytesToHex(v, 0, v.length);
      else if (id === 2) out.chain = hexToDecimal(bytesToHex(v, 0, v.length));
      else if (id === 3) { try { out.data = decodeURIComponent(escape(ascii(v, 0, v.length))); } catch (e) { out.data = ascii(v, 0, v.length); } }
      else throw new Error("the proof is bound to data of a kind this verifier does not know (" + id + ")");
      o += 3 + len;
    }
    return out;
  }

  function field(name, label, type, value, raw) { return { name: name, label: label, type: type, value: value, raw: raw, required: false }; }
  function yes(name, label, ok) { var f = field(name, label, "bool", ok ? "Yes" : "No", ok ? "0x01" : "0x00"); f.required = true; return f; }

  // What a device attestation must commit to, as zkPassport's SDK checks it: the platform's attestation root key, the
  // zkPassport app, the production environment and, on Android, a valid root of the attestation revocation registry.
  // Record data: root key hash (32) | environment (1) | app ID hash (32) | integrity key hash (32) | mode (1) | revocation root (32).
  var APPLE_ROOT_KEY = "2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b";
  var GOOGLE_ROOT_KEYS = ["16700a2d9168a194fc85f237af5829b5a2be05b8ae8ac4879ada34cf54a9c211", "0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0"];
  var IOS_APP_IDS = ["1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b", "1409355f7733451c37093c8aac68611b102c0f270c9961d74ef6cfa6f888d3f0"];
  var ANDROID_APP_ID = "24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d";
  var PLAY_INTEGRITY_KEY = "12e3dc7cc8fec0205b51ff21825630865028f3be5bc64a6eec9ee5e71221319f";
  var ZERO32 = "0000000000000000000000000000000000000000000000000000000000000000";
  var METHOD = { chip: [100], aadhaar: [101], attested: [200, 201] };
  var STRICT = 2;

  function oneOf(list, v) { var i; for (i = 0; i < list.length; i++) if (list[i] === v) return true; return false; }

  // Returns why the attestation of a FACEMATCH or ATTESTED_ID record is not acceptable, or "" when it is. For a camera-read
  // ID (idOnly) the attestation is all that ties the ID to its holder, so it must be the full app with a strict face match.
  function attestationProblem(d, t, idOnly, method) {
    var rootKey = bytesToHex(d, 0, 32), appId = bytesToHex(d, 33, 65), integrity = bytesToHex(d, 65, 97), revocation = bytesToHex(d, 98, 130);
    var ios = rootKey === APPLE_ROOT_KEY, android = oneOf(GOOGLE_ROOT_KEYS, rootKey), test = Z.TEST_ROOTS && Z.TEST_ROOTS.attestation;
    if (test && oneOf(test.rootKeys, rootKey) && oneOf(test.appIds, appId)) return idOnly && d[97] !== STRICT ? "an ID read by camera needs a strict face match" : "";
    if (!ios && !android) return "its attestation is not rooted in Apple's or Google's attestation key";
    if (idOnly && ios !== (method === 200)) return "its attestation is from another platform than its verification method";
    if (d[32] !== 1) return "its attestation is not from the production environment";
    if (ios ? !(appId === IOS_APP_IDS[0] || (!idOnly && appId === IOS_APP_IDS[1])) : appId !== ANDROID_APP_ID) return "its attestation is not from the zkPassport app";
    if (idOnly && integrity !== (ios ? ZERO32 : PLAY_INTEGRITY_KEY)) return "its attestation has an integrity key this verifier does not accept";
    if (idOnly && d[97] !== STRICT) return "an ID read by camera needs a strict face match";
    if (ios ? revocation !== ZERO32 : !revocationRootValid(revocation, t)) return "its attestation revocation root is not one this verifier accepts";
    return "";
  }

  // An Android attestation commits to the root of the attestation revocation registry. Where that registry has no roots yet,
  // the root is empty.
  function revocationRootValid(root, t) {
    var sets = [Z.ROOTS, Z.TEST_REGISTRY], i, reg, any = false;
    for (i = 0; i < sets.length; i++) {
      reg = sets[i] && sets[i].registries ? sets[i].registries.attestation : null;
      if (reg && reg.roots.length) any = true;
    }
    return root === ZERO32 ? !any : rootValid("attestation", "0x" + root, t);
  }

  // Where the fields are in the 90 disclosed bytes. A passport and an Aadhaar use the two-line passport layout; an ID card
  // uses the three-line one. Without the document type, an ID card cannot be told from a passport, so nothing is decoded.
  var TD3 = { name: [5, 44], number: [44, 53], nationality: [54, 57], birth: [57, 63] };
  var TD1 = { name: [60, 90], number: [5, 14], nationality: [45, 48], birth: [30, 36] };
  function mrzLayout(d, method) {
    if (method === 101) return TD3;
    if (d[0] !== 1) return null;
    return d[90] === 80 ? TD3 : TD1;
  }

  function verifyZkPassport(b, entry, vkBytes) {
    var pis = b.publicInputs, n = pis.length / 32, r, t, commitments = [], records, rec, d, i, fields = [], now, v, age, sanctions = null, s, sealed = false, method, layout, why, claims = [], lists;
    var res = function (status, reason) { return result(status, reason, entry.label, b.vkHash, fields); };
    if (n < 10) return res("invalid", "the proof has too few public inputs for a zkPassport outer proof");
    if (!b.committedInputs) return res("malformed", "the bundle has no committed inputs (bundle version 2 is needed)");
    try { r = Z.honk.verify(vkBytes, b.proof, pis, { zk: !!entry.zk }); } catch (e) { return res("error", "verifier error: " + (e && e.message ? e.message : String(e))); }
    if (!r || r.ok !== true) return res("invalid", "proof is not valid" + (r && r.reason ? ": " + r.reason : ""));
    t = wordNumber(wordAt(pis, 2));
    if (t < 0) return res("invalid", "the proof's current date is out of range");
    now = Z.latestCheckTime();
    if (t > now) return res("invalid", "the proof's date " + isoDate(t) + " is in the future");
    if (!rootValid("certificate", wordHex(wordAt(pis, 0)), t)) return res("invalid", "the certificate registry root of the proof is not one this verifier accepts");
    if (!rootValid("circuit", wordHex(wordAt(pis, 1)), t)) return res("invalid", "the circuit registry root of the proof is not one this verifier accepts");
    for (i = 5; i < n - 4; i++) commitments.push(wordAt(pis, i));
    try { records = zkpRecords(b.committedInputs, commitments); } catch (e2) { return res("invalid", e2.message); }
    method = wordNumber(wordAt(pis, n - 1));
    if (!oneOf(METHOD[entry.family || "chip"], method)) return res("invalid", "the proof's verification method " + method + " does not belong to its circuit");
    if (entry.family === "attested") {
      // The first commitment of a camera-read ID's proof is its device attestation; the circuit cannot check that it is genuine.
      if (!records.length || records[0].type !== "ATTESTED_ID" || records[0].sealed) return res("invalid", "the proof of an ID read by camera does not start with its device attestation");
      why = attestationProblem(records[0].data, t, true, method);
      if (why) return res("invalid", "the ID was read by camera, and " + why);
    }
    try {
      fields.push(field("checkDate", "Check date", "date8", isoDate(t), wordHex(wordAt(pis, 2))));
      fields.push(field("website", "Website (scope)", "scope", wordHex(wordAt(pis, 3)), wordHex(wordAt(pis, 3))));
      fields.push(field("subscope", "Scope (subscope)", "scope", wordHex(wordAt(pis, 4)), wordHex(wordAt(pis, 4))));
      v = wordNumber(wordAt(pis, n - 4));
      fields.push(field("method", "How the ID was checked", "text", (v === 2 || v === 3 ? "Test document. " : "") + METHOD_TEXT[method], ""));

      rec = onlyRecord(records, "DISCLOSE");
      sealed = !!(rec && rec.sealed);
      d = rec && !sealed ? rec.data : null;
      layout = d && mrzLayout(d, method);
      s = layout && mrzNameField(d, layout.name[0], layout.name[1]);
      fields.push(field("holderName", "Name", "text", sealed ? "Encrypted" : s ? mrzName(s) : "Not disclosed", ""));
      s = layout && mrzField(d, layout.birth[0], layout.birth[1]);
      fields.push(field("birthDate", "Date of birth", "text", sealed ? "Encrypted" : mrzDate(s, t) || "Not disclosed", ""));
      s = layout && mrzField(d, layout.number[0], layout.number[1]);
      fields.push(field("documentNumber", "Document number", "text", sealed ? "Encrypted" : s ? s.replace(/<+$/, "") : "Not disclosed", ""));
      s = layout && mrzField(d, layout.nationality[0], layout.nationality[1]);
      // An Aadhaar proves no nationality: its record says XXX
      fields.push(field("nationality", "Nationality", "text", sealed ? "Encrypted" : s && s !== "XXX" ? s : "Not disclosed", ""));

      rec = onlyRecord(records, "BIND");
      v = rec && !rec.sealed ? bound(rec.data) : {};
      fields.push(field("boundData", "Bound data", "text", v.data || "None", ""));
      fields.push(field("boundAddress", "Bound address", "text", v.address || "None", ""));
      fields.push(field("boundChain", "Bound chain", "text", v.chain || "None", ""));

      // What the proof states beyond the holder's details, one row each, in the order of the proof's records
      lists = [];
      for (i = 0; i < records.length; i++) {
        rec = records[i];
        if (rec.sealed) continue;
        if (rec.type === "AGE") claims.push(["age", rangeText("Age is", rec.data[0], rec.data[1], String), "On the date of the check"]);
        else if (rec.type === "BIRTHDATE") claims.push(["age", rangeText("Date of birth is", bytesNumber(rec.data, 0, 8), bytesNumber(rec.data, 8, 8), birthDay, true), "As written in the document"]);
        else if (rec.type === "EXPIRY_DATE") claims.push(["document", rangeText("Document expires", bytesNumber(rec.data, 0, 8), bytesNumber(rec.data, 8, 8), isoDate, true), "The document's own expiry date"]);
        else if (COUNTRY_TEXT[rec.type]) {
          s = countryList(rec);
          if (s.length <= 6) claims.push(["globe", COUNTRY_TEXT[rec.type] + ": " + s.join(", "), "As written in the document"]);
          else { claims.push(["globe", COUNTRY_TEXT[rec.type] + " " + s.length + " countries", "The full list is on page 2"]); lists.push(COUNTRY_TEXT[rec.type] + ": " + s.join(" ")); }
        } else if (rec.type === "SANCTIONS") {
          sanctions = rec;
          if (!rootValid("sanctions", "0x" + bytesToHex(rec.data, 0, 32), t)) return res("invalid", "the sanctions list root of the proof is not one this verifier accepts");
          claims.push(["shield", "Not on a sanctions list", (rec.data[32] === 1 ? "Strict" : "Standard") + " match against the zkPassport sanctions lists"]);
        } else if (rec.type === "FACEMATCH") {
          why = attestationProblem(rec.data, t, false, method);
          if (why) return res("invalid", "the proof has a face match, and " + why);
          claims.push(["face", "Face matches the document photo", (rec.data[97] === STRICT ? "Strict" : "Standard") + " match, done on the holder's phone"]);
        }
      }
      if (claims.length > MAX_CLAIMS) return res("invalid", "the proof states more than this report can show");
      for (i = 0; i < MAX_CLAIMS; i++) {
        v = field("claim" + (i + 1), "Statement " + (i + 1), i < claims.length ? "text" : "blank", i < claims.length ? claims[i][1] : "", "");
        v.icon = i < claims.length ? claims[i][0] : "";
        fields.push(v);
        fields.push(field("claim" + (i + 1) + "Note", "Statement " + (i + 1) + " note", i < claims.length ? "text" : "blank", i < claims.length ? claims[i][2] : "", ""));
      }
      fields.push(field("countryLists", "Country lists", "text", lists.length ? lists.join("; ") : "None", ""));

      fields.push(field("certificateRoot", "Certificate registry root", "hash", wordHex(wordAt(pis, 0)), wordHex(wordAt(pis, 0))));
      fields.push(field("circuitRoot", "Circuit registry root", "hash", wordHex(wordAt(pis, 1)), wordHex(wordAt(pis, 1))));
      fields.push(field("scopeHash", "Scope (website hash)", "hash", wordHex(wordAt(pis, 3)), wordHex(wordAt(pis, 3))));
      fields.push(field("subscopeHash", "Subscope (scope hash)", "hash", wordHex(wordAt(pis, 4)), wordHex(wordAt(pis, 4))));
      s = sanctions ? "0x" + bytesToHex(sanctions.data, 0, 32) : "";
      fields.push(s ? field("sanctionsRoot", "Sanctions list root", "hash", s, s) : field("sanctionsRoot", "Sanctions list root", "text", "None", ""));
      fields.push(field("nullifier", "Unique identifier", "hash", wordHex(wordAt(pis, n - 3)), wordHex(wordAt(pis, n - 3))));
      fields.push(field("nullifierType", "Identifier type", "uint", String(wordNumber(wordAt(pis, n - 4))), wordHex(wordAt(pis, n - 4))));
      fields.push(field("verificationMethod", "Verification method", "uint", String(method), wordHex(wordAt(pis, n - 1))));
      // Every commitment of the proof, with what it commits to
      for (i = 0; i < MAX_COMMITMENTS; i++) {
        fields.push(i < records.length
          ? field("commitment" + (i + 1), "Commitment " + (i + 1), "text", pad(RECORD_TEXT[records[i].type] + (records[i].sealed ? ", encrypted" : ""), 30) + "0x" + bytesToHex(commitments[i], 0, 32), "")
          : field("commitment" + (i + 1), "Commitment " + (i + 1), "blank", "", ""));
      }
    } catch (e3) { return res("invalid", e3.message); }
    r = res("valid", "proof is valid");
    r.sealed = sealed;
    return r;
  }

  function verifyBundle(bytes) {
    var b, entry, vks, i, vkBytes, computed, names, fields, n, word, r, typed, failed, res;
    try {
      b = parseBundle(bytes);
    } catch (e) {
      return result("malformed", "malformed bundle: " + (e && e.message ? e.message : String(e)));
    }
    entry = null;
    vks = Z.VKS || [];
    for (i = 0; i < vks.length; i++) {
      if (normHash(vks[i].hash) === b.vkHash) { entry = vks[i]; break; }
    }
    if (!entry) return result("unknown-circuit", "circuit not allowed: no allowed circuit has vk hash " + b.vkHash, "", b.vkHash);
    typed = entry.publicInputs || null;
    names = [];
    if (typed) { for (i = 0; i < typed.length; i++) names.push(typed[i].name); } else names = entry.publicInputNames || [];
    n = b.publicInputs.length / 32;
    fields = [];
    for (i = 0; i < n; i++) {
      word = b.publicInputs.subarray(32 * i, 32 * i + 32);
      if (typed && i < typed.length) {
        fields.push({ name: typed[i].name, label: typed[i].label || typed[i].name, type: typed[i].type, required: !!typed[i].required,
          value: formatTyped(typed[i].type, word), raw: "0x" + bytesToHex(word, 0, 32), pin: typed[i].pin || null });
      } else {
        fields.push({ name: i < names.length ? names[i] : "input" + i, value: formatField(i < names.length ? names[i] : "", word), raw: "0x" + bytesToHex(word, 0, 32) });
      }
    }
    try {
      vkBytes = hexToBytes(entry.vk);
      computed = normHash(Z.vkHash(vkBytes));
    } catch (e2) {
      return result("error", "verifier error while hashing the verification key: " + (e2 && e2.message ? e2.message : String(e2)), entry.label, b.vkHash, fields);
    }
    if (computed !== b.vkHash) return result("error", "verifier table is corrupt: the stored key for " + entry.label + " has hash " + computed, entry.label, b.vkHash, fields);
    if (entry.kind === "zkpassport-outer") return verifyZkPassport(b, entry, vkBytes);
    if (n !== names.length) return result("invalid", "the proof has " + n + " public inputs but the circuit has " + names.length, entry.label, b.vkHash, fields);
    try {
      r = Z.honk.verify(vkBytes, b.proof, b.publicInputs);
    } catch (e3) {
      return result("error", "verifier error: " + (e3 && e3.message ? e3.message : String(e3)), entry.label, b.vkHash, fields);
    }
    if (!r || r.ok !== true) return result("invalid", "proof is not valid" + (r && r.reason ? ": " + r.reason : ""), entry.label, b.vkHash, fields);
    for (i = 0; i < fields.length; i++) {
      if (fields[i].pin && normHash(fields[i].raw) !== normHash(fields[i].pin.value)) {
        return result("invalid", "the proof uses a " + fields[i].label + " that this verifier does not accept (" + fields[i].value + "; expected " + fields[i].pin.label + ")", entry.label, b.vkHash, fields);
      }
    }
    for (i = 0; i < fields.length; i++) {
      if (fields[i].type === "date8" && fields[i].name === "checkDate" && date8Number(fields[i].raw) > Z.latestCheckDate()) {
        return result("invalid", "the check date " + fields[i].value + " is in the future", entry.label, b.vkHash, fields);
      }
    }
    failed = [];
    for (i = 0; i < fields.length; i++) if (fields[i].required && fields[i].value !== "Yes") failed.push(fields[i].label);
    res = result("valid", "proof is valid", entry.label, b.vkHash, fields);
    res.failed = failed;
    return res;
  }

  Z.parseBundle = parseBundle;
  Z.verifyBundle = verifyBundle;
  Z.mrzLayout = mrzLayout;
  Z.bundleUtil = { bytesToHex: bytesToHex, hexToBytes: hexToBytes, formatField: formatField, formatTyped: formatTyped, hexToDecimal: hexToDecimal, normHash: normHash, rootValid: rootValid };
})(ZKPV);
