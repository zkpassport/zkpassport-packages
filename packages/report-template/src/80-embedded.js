/* Document-level shell. Pressing Verify checks writes the result into the page (status banner, ticks, tints); it shows no dialog. Only the embedded build (dist/zkpassport-verifier-embedded.js) contains this file: the PDF carries
 * the verifier as document JavaScript, so nothing is installed. The result can be trusted only as far as the PDF's origin:
 * code inside a PDF is chosen by whoever made the PDF. Acrobat's certification signature is what binds this code to a signer. */
(function (Z) {
  var ATTACHMENT = "zkpassport-proof.bin";
  var CHUNK = 16384, MAX = 262144;

  function readBundle(doc) {
    var objs = null, i, name = null, stream, parts = [], h, total = 0, fromField;
    try { objs = doc.dataObjects; } catch (e0) { objs = null; }
    if (objs) for (i = 0; i < objs.length; i++) if (objs[i] && objs[i].name === ATTACHMENT) name = objs[i].name;
    if (!name) {
      fromField = Z.fieldCheck.bundleFromField(doc);
      if (fromField) return fromField;
      throw new Error("this PDF has no proof: no attachment named " + ATTACHMENT + " and no proof in the form field zkpv.bundle");
    }
    stream = doc.getDataObjectContents(name);
    for (;;) {
      h = stream.read(CHUNK);
      if (!h) break;
      parts.push(h);
      total += h.length / 2;
      if (total > MAX) throw new Error("the attachment is too large");
    }
    return Z.bundleUtil.hexToBytes(parts.join(""));
  }

  // Only Adobe Acrobat and Acrobat Reader show who certified a PDF, so only there can a result be relied on.
  function viewer() { try { return String(app.viewerType); } catch (e) { return ""; } }
  function isAcrobat() { return /^(Reader|Exchange)/.test(viewer()); }
  // Viewers known to run a timer: there, a slow step starts after the page has shown that it is working.
  function later(code) {
    if (!/^(Reader|Exchange|pdfium)/.test(viewer()) || typeof app.setTimeOut !== "function") return false;
    try { Z.pending = app.setTimeOut(code, 60); } catch (e) { Z.pending = null; }
    return !!Z.pending;
  }

  var CLAIMS = 9, NOT_CHECKED = "Press Verify checks to check this certificate in Adobe Acrobat or Acrobat Reader.";
  var USER_STATUS = "The holder's details are encrypted. Verify user asks for the name, date of birth and document number, and checks them against the proof.";
  var USER_INITIAL = [["zkpv.userNone", "Yes"], ["zkpv.userBusy", "Off"], ["zkpv.userOk", "Off"], ["zkpv.userStatus", USER_STATUS]];
  // Puts the page back to Not checked. It runs when the PDF opens, so a result is only ever on the page because this
  // verifier put it there in this session: a copy saved with results, or with results typed into its fields, opens clean.
  function reset(doc) {
    var pairs = [["zkpv.headNone", "Yes"], ["zkpv.headBusy", "Off"], ["zkpv.headOk", "Off"], ["zkpv.headWarn", "Off"], ["zkpv.headBad", "Off"], ["zkpv.status", NOT_CHECKED]], i, k;
    var states = ["zkpcok", "zkpcbad", "zkpcno"];
    if (!doc || typeof doc.getField !== "function") return;
    for (i = 1; i <= CLAIMS; i++) {
      // A row with a statement goes back to its Not checked tile; a row without one shows nothing
      pairs.push(["zkpc.claim" + i, fieldText(doc, "zkp.claim" + i).replace(/\s+/g, "") ? "Yes" : "Off"]);
      for (k = 0; k < states.length; k++) pairs.push([states[k] + ".claim" + i, "Off"]);
    }
    if (fieldText(doc, "zkpv.sealed").replace(/\s+/g, "")) for (i = 0; i < SEALED_FIELDS.length; i++) pairs.push([SEALED_FIELDS[i], "Encrypted"]);
    setQuiet(doc, pairs.concat(USER_INITIAL));
  }

  // Each statement row has one pre-drawn icon per kind of statement; the proof decides which one shows.
  var ICONS = ["age", "document", "globe", "shield", "face"];
  function icons(doc, r) {
    var pairs = [], i, k, f;
    if (!r || !r.ok) return;
    for (i = 0; i < r.fields.length; i++) {
      f = r.fields[i];
      if (!/^claim\d+$/.test(f.name)) continue;
      for (k = 0; k < ICONS.length; k++) pairs.push(["zkpi" + ICONS[k] + "." + f.name, f.icon === ICONS[k] ? "Yes" : "Off"]);
    }
    setQuiet(doc, pairs);
  }

  function run(doc) {
    stopTimer();
    reset(doc);
    setQuiet(doc, [["zkpv.headNone", "Off"], ["zkpv.headOk", "Off"], ["zkpv.headWarn", "Off"], ["zkpv.headBad", "Off"], ["zkpv.headBusy", "Yes"], ["zkpv.status", "Checking the proof..."]]);
    Z.pendingDoc = doc;
    if (!later("zkpvEmbeddedVerify.runNow();")) return runNow();
    return undefined;
  }

  function runNow() {
    var doc = Z.pendingDoc, r, bytes, marks, bad = false, i, status;
    Z.pendingDoc = null;
    if (!doc) return false;
    if (Z.openDoc) reseal(doc);
    try { bytes = readBundle(doc); } catch (e) { r = { ok: false, status: "malformed", reason: e && e.message ? e.message : String(e), label: "", fields: [] }; }
    if (bytes) {
      try { r = Z.verifyBundle(bytes); } catch (e2) { r = { ok: false, status: "error", reason: "verifier error: " + (e2 && e2.message ? e2.message : String(e2)), label: "", fields: [] }; }
    }
    icons(doc, r);
    marks = Z.fieldCheck.checkDoc(doc, r);
    for (i = 0; i < marks.length; i++) if (!marks[i].ok) bad = true;
    status = Z.fieldCheck.statusText(r, marks, "The verifier inside this PDF");
    Z.fieldCheck.writeDoc(doc, status, marks, null, r, { who: "The verifier inside this PDF", stagger: stagger, certifiable: isAcrobat() });
    return r.ok && !bad;
  }

  // Shows the results one step at a time in Acrobat and Reader. Other viewers get them at once, because some of them never
  // run a timer. Acrobat cancels a timer whose object is not kept, so we keep it in ZKPV. The timer calls the document's one
  // global, zkpvEmbeddedVerify, which carries revealNext.
  var STEP_MS = 350;
  function stopTimer() {
    if (Z.revealTimer) { try { app.clearInterval(Z.revealTimer); } catch (e) { } }
    Z.revealTimer = null;
  }
  function stagger(steps) {
    var type = "";
    stopTimer();
    type = viewer();
    if (!/^(Reader|Exchange)/.test(type) || typeof app.setInterval !== "function") return false;
    Z.revealSteps = steps;
    try { Z.revealTimer = app.setInterval("zkpvEmbeddedVerify.revealNext();", STEP_MS); } catch (e2) { Z.revealTimer = null; }
    if (!Z.revealTimer) { Z.revealSteps = null; return false; }
    return true;
  }
  Z.revealNext = function () {
    var s = Z.revealSteps && Z.revealSteps.length ? Z.revealSteps.shift() : null;
    if (s) { try { s(); } catch (e) { } }
    if (!Z.revealSteps || !Z.revealSteps.length) { Z.revealSteps = null; stopTimer(); }
  };

  // ---- Verify user (step 2): decrypt the identity (name, date of birth, document number) with the holder's details ----
  // The details show in the User verification section only until the PDF is saved, printed or closed, so a saved copy stays encrypted.
  var TITLE = "Verify user", ASK = "Does this certificate belong to this user?\n\n";
  function say(msg, icon) { try { app.alert({ cTitle: TITLE, cMsg: msg, nIcon: icon === undefined ? 3 : icon }); } catch (e) { } }
  function fieldText(doc, name) {
    var f = null;
    try { f = doc.getField(name); } catch (e) { f = null; }
    if (!f) return "";
    try { return String(typeof f.valueAsString === "string" ? f.valueAsString : f.value); } catch (e2) { return ""; }
  }
  function bytesOf(s) { var out = [], i; s = unescape(encodeURIComponent(s)); for (i = 0; i < s.length; i++) out.push(s.charCodeAt(i)); return out; }
  function textOf(bytes) { var s = "", i; for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return s; }
  function hexOf(bytes) { return Z.bundleUtil.bytesToHex(bytes); }
  function keyInput(name, dob, num, website, subscope) {
    return ["zkpv-seal-v1", String(name).toUpperCase().replace(/[^A-Z]+/g, " ").replace(/^\s+|\s+$/g, ""), String(dob).replace(/^\s+|\s+$/g, ""),
      String(num).toUpperCase().replace(/[^A-Z0-9]/g, ""), String(website).replace(/^\s+|\s+$/g, "").toLowerCase(), String(subscope).replace(/^\s+|\s+$/g, "")].join("|");
  }
  function ask(q, def) { try { return app.response({ cQuestion: q, cTitle: TITLE, cDefault: def || "" }); } catch (e) { return null; } }

  function unseal(doc) {
    var sealedHex = fieldText(doc, "zkpv.sealed").replace(/\s+/g, ""), sealed, bytes, r, b, k, commitment, lock, website, subscope, scope, sub, i;
    var name, dob, num, method;
    if (!sealedHex) { say("This certificate has no encrypted details.", 1); return false; }
    try { sealed = JSON.parse(textOf(Z.bundleUtil.hexToBytes(sealedHex))); } catch (e) { say("The encrypted details are damaged.", 0); return false; }
    try { bytes = readBundle(doc); r = Z.verifyBundle(bytes); } catch (e2) { r = null; }
    if (!r || !r.ok) { say("The proof in this certificate is not valid, so the user cannot be verified." + (r && r.reason ? "\n\n" + r.reason : ""), 0); return false; }
    b = Z.parseBundle(bytes);
    k = 5 + sealed.record;
    commitment = [];
    for (i = 0; i < 32; i++) commitment.push(b.publicInputs[32 * k + i]);
    if ("0x" + hexOf(commitment) !== String(sealed.commitment).toLowerCase()) { say("The encrypted details do not belong to the proof in this certificate.", 0); return false; }
    website = fieldText(doc, "zkp.website"); subscope = fieldText(doc, "zkp.subscope");
    for (i = 0; i < r.fields.length; i++) { if (r.fields[i].name === "website") scope = r.fields[i]; if (r.fields[i].name === "subscope") sub = r.fields[i]; }
    if (!scope || !sub || !Z.fieldCheck.compareTyped("scope", scope.value, scope.raw, website).ok || !Z.fieldCheck.compareTyped("scope", sub.value, sub.raw, subscope).ok) {
      say("The website and scope printed on the page do not match the proof.", 0); return false;
    }
    lock = null;
    for (i = 0; i < sealed.locks.length; i++) if (sealed.locks[i].type === "user-data") lock = sealed.locks[i];
    if (!lock || lock.kdf.alg !== "scrypt" || lock.kdf.N > 131072 || lock.kdf.r > 8 || lock.kdf.p > 1) { say("This certificate's encrypted details cannot be decrypted in Acrobat.", 0); return false; }
    method = b.publicInputs[b.publicInputs.length - 2] * 256 + b.publicInputs[b.publicInputs.length - 1];
    name = ask(ASK + "Step 1 of 3. The holder's full name, as written on the document:"); if (name === null || name === undefined) return false;
    dob = ask(ASK + "Step 2 of 3. The holder's date of birth, as YYYY-MM-DD:"); if (dob === null || dob === undefined) return false;
    // An Aadhaar's QR code holds only the last four digits of its number
    num = ask(ASK + (method === 101 ? "Step 3 of 3. The last 4 digits of the Aadhaar number:" : "Step 3 of 3. The document number:")); if (num === null || num === undefined) return false;
    if (method === 101) num = "XXXXX" + String(num).replace(/[^0-9]/g, "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(dob).replace(/^\s+|\s+$/g, ""))) { say("Type the date of birth as YYYY-MM-DD, for example 1988-11-12.", 1); return false; }
    if (Z.openDoc) reseal(doc);
    Z.unsealJob = { doc: doc, sealed: sealed, lock: lock, commitment: commitment, method: method, r: r, input: keyInput(name, dob, num, website, subscope) };
    setQuiet(doc, [["zkpv.userNone", "Off"], ["zkpv.userBusy", "Yes"], ["zkpv.userStatus", "Decrypting the holder's details. This takes a few seconds..."]]);
    if (!later("zkpvEmbeddedVerify.unsealNow();")) return unsealNow();
    return undefined;
  }

  // The slow part: the key is made from the typed details with scrypt, so that guessing them is slow too.
  function unsealNow() {
    var job = Z.unsealJob, doc, sealed, lock, key, cek, record, d, mask, salted, layout, i, rawName, part, off, out = [], marks;
    Z.unsealJob = null;
    if (!job) return false;
    doc = job.doc; sealed = job.sealed; lock = job.lock;
    function fail(msg, icon) { setQuiet(doc, USER_INITIAL); say(msg, icon); return false; }
    key = Z.scrypt(bytesOf(job.input), Z.sealCrypto.base64(lock.kdf.salt), lock.kdf.N, lock.kdf.r, lock.kdf.p, 32);
    try { cek = Z.aesGcmDecrypt(key, Z.sealCrypto.base64(lock.wrapped.iv), Z.sealCrypto.base64(lock.wrapped.ct), Z.sealCrypto.base64(lock.wrapped.tag), bytesOf("user-data")); }
    catch (e3) { return fail("This certificate does not belong to the user you entered, or a detail is mistyped. Check the spelling of the name, the date of birth and the document number.", 1); }
    try { record = Z.aesGcmDecrypt(cek, Z.sealCrypto.base64(sealed.payload.iv), Z.sealCrypto.base64(sealed.payload.ct), Z.sealCrypto.base64(sealed.payload.tag), job.commitment); }
    catch (e4) { return fail("The encrypted record is damaged.", 0); }
    if (hexOf(Z.sha256Field(record)) !== hexOf(job.commitment)) return fail("The decrypted record does not match the proof.", 0);
    salted = ((record[1] << 8) | record[2]) === 212;
    d = []; for (i = salted ? 35 : 3; i < record.length; i++) d.push(record[i]);
    mask = Array.prototype.slice.call(d, 0, 90);
    function mrz(a, z) { for (var j = a; j < z; j++) if (mask[j] !== 1) return ""; return textOf(Array.prototype.slice.call(d, 90 + a, 90 + z)); }
    layout = Z.mrzLayout(d, job.method);
    if (!layout) return fail("The encrypted record does not say which kind of document it is, so its details cannot be read.", 0);
    for (i = layout.name[0]; i < layout.name[1] && mask[i] === 1; i++) { }
    rawName = i > layout.name[0] ? textOf(Array.prototype.slice.call(d, 90 + layout.name[0], 90 + i)) : "";
    out.push(["zkp.holderName", "Not disclosed"], ["zkp.birthDate", "Not disclosed"], ["zkp.documentNumber", "Not disclosed"], ["zkp.nationality", "Not disclosed"]);
    if (rawName) { part = rawName.replace(/<+$/, "").split("<<"); out[0][1] = ((part[1] || "").replace(/</g, " ") + " " + part[0].replace(/</g, " ")).replace(/^\s+/, ""); }
    off = mrz(layout.birth[0], layout.birth[1]); if (off) out[1][1] = (parseInt(off.substr(0, 2), 10) > 30 ? "19" : "20") + off.substr(0, 2) + "-" + off.substr(2, 2) + "-" + off.substr(4, 2);
    off = mrz(layout.number[0], layout.number[1]); if (off) out[2][1] = off.replace(/<+$/, "");
    off = mrz(layout.nationality[0], layout.nationality[1]); if (off && off !== "XXX") out[3][1] = off;
    // Verify the whole certificate again, then show the user's details
    icons(doc, job.r);
    marks = Z.fieldCheck.checkDoc(doc, job.r);
    Z.fieldCheck.writeDoc(doc, Z.fieldCheck.statusText(job.r, marks, "The verifier inside this PDF"), marks, null, job.r, { who: "The verifier inside this PDF", certifiable: isAcrobat() });
    out.push(["zkpv.userBusy", "Off"], ["zkpv.userOk", "Yes"],
      ["zkpv.userStatus", "Decrypted at " + utcTime() + ". The details match the proof. They show here only until the PDF is saved, printed or closed, or for two minutes."]);
    show(doc, out);
    return true;
  }

  // The decrypted details are shown in the User verification section only for a while. The certified template's will-save, will-print and
  // will-close actions call reseal first, so a saved or printed copy never holds them. Acrobat is told that the document
  // has not changed, so closing it does not ask to save.
  var SEALED_FIELDS = ["zkp.holderName", "zkp.birthDate", "zkp.documentNumber", "zkp.nationality"], SHOW_MS = 120000;
  function utcTime() { var t = new Date(), p = function (n) { return (n < 10 ? "0" : "") + n; }; return p(t.getUTCHours()) + ":" + p(t.getUTCMinutes()) + " UTC"; }
  function setQuiet(doc, pairs) {
    var wasDirty = null, i, f;
    try { wasDirty = doc.dirty; } catch (e) { wasDirty = null; }
    for (i = 0; i < pairs.length; i++) {
      try { f = doc.getField(pairs[i][0]); if (f) f.value = pairs[i][1]; } catch (e2) { }
    }
    if (wasDirty === false) { try { doc.dirty = false; } catch (e3) { } }
  }
  function show(doc, pairs) {
    setQuiet(doc, pairs);
    Z.openDoc = doc;
    if (Z.resealTimer) { try { app.clearTimeOut(Z.resealTimer); } catch (e) { } }
    Z.resealTimer = null;
    try { if (typeof app.setTimeOut === "function") Z.resealTimer = app.setTimeOut("zkpvEmbeddedVerify.reseal();", SHOW_MS); } catch (e2) { Z.resealTimer = null; }
  }
  function reseal(doc) {
    var d = doc || Z.openDoc, pairs = [], i;
    if (Z.resealTimer) { try { app.clearTimeOut(Z.resealTimer); } catch (e) { } }
    Z.resealTimer = null;
    if (!d || !Z.openDoc) return;
    for (i = 0; i < SEALED_FIELDS.length; i++) pairs.push([SEALED_FIELDS[i], "Encrypted"]);
    setQuiet(d, pairs.concat(USER_INITIAL));
    Z.openDoc = null;
  }

  run.unseal = unseal;
  run.unsealNow = unsealNow;
  run.runNow = runNow;
  run.reset = reset;
  run.reseal = reseal;
  run.revealNext = Z.revealNext;
  Z.embeddedVerify = run;
})(ZKPV);
