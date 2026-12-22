/* Compares the values printed in a PDF's form fields with the proven public inputs. Pure functions, no Acrobat API. */
(function (Z) {
  var HEX = "0123456789abcdef";

  function trim(s) { return String(s).replace(/^\s+|\s+$/g, ""); }

  function stripHex(h) {
    h = h.toLowerCase();
    if (h.substr(0, 2) === "0x") h = h.substr(2);
    h = h.replace(/^0+/, "");
    return h === "" ? "0" : h;
  }

  function decimalToHex(dec) {
    var digits = [], i, out = "", rem, carry, next, val;
    for (i = 0; i < dec.length; i++) digits.push(dec.charCodeAt(i) - 48);
    while (digits.length > 0 && !(digits.length === 1 && digits[0] === 0)) {
      rem = 0; next = [];
      for (i = 0; i < digits.length; i++) {
        val = rem * 10 + digits[i];
        carry = Math.floor(val / 16);
        rem = val - carry * 16;
        if (next.length > 0 || carry > 0) next.push(carry);
      }
      out = HEX.charAt(rem) + out;
      digits = next.length ? next : [0];
    }
    return out === "" ? "0" : out;
  }

  function isFlagName(name) { return name === "over18" || name.substring(0, 2) === "is"; }

  // Typed values must be printed in their one canonical form: hashes as 0x and 64 hex digits (spaces allowed between
  // groups), whole numbers as decimal digits without leading zeros (spaces allowed between groups), dates as YYYY-MM-DD,
  // nationality codes and Yes/No exactly as proven.
  var SAME = { ok: true, why: "" };
  function compareTyped(type, display, rawHex, text) {
    var t = trim(text), d = String(display), c;
    // A row the proof has nothing for must stay empty, or a forged line could sit there unchecked
    if (type === "blank") return t === "" ? SAME : { ok: false, why: "the proof has nothing for this row" };
    if (t === "") return { ok: false, why: "the field is empty" };
    if (type === "hash") {
      c = t.replace(/\s+/g, "").toLowerCase();
      if (!/^0x[0-9a-f]{64}$/.test(c)) return { ok: false, why: "the field is not a 0x-prefixed 64-digit hex value" };
      return c === d.toLowerCase() ? SAME : { ok: false, why: "the printed value is different from the proven value" };
    }
    if (type === "uint") {
      c = t.replace(/\s+/g, "");
      if (!/^(0|[1-9][0-9]*)$/.test(c)) return { ok: false, why: "the field is not a whole number" };
      return stripHex(decimalToHex(c)) === stripHex(rawHex) ? SAME : { ok: false, why: "the printed value is different from the proven value" };
    }
    if (type === "date8") return t === d ? SAME : { ok: false, why: "the printed date is different from the proven date" };
    if (type === "scope") {
      if (/^0x0{64}$/.test(String(rawHex))) return t === "None" ? SAME : { ok: false, why: "the proof has no value here, so the field must say None" };
      c = unescape(encodeURIComponent(t));
      var bytes = [], k;
      for (k = 0; k < c.length; k++) bytes.push(c.charCodeAt(k));
      return Z.sha256Field && "0x" + Z.bundleUtil.bytesToHex(Z.sha256Field(bytes)) === String(rawHex).toLowerCase() ? SAME : { ok: false, why: "the printed value does not hash to the proven scope" };
    }
    return t === d ? SAME : { ok: false, why: "the printed value is different from the proven value" };
  }

  function compare(name, rawHex, text) {
    var t = trim(text).toLowerCase(), proven = stripHex(rawHex), printed;
    if (/^(0x)?[0-9a-f\s]+$/.test(t)) t = t.replace(/\s+/g, "");
    if (t === "") return { ok: false, why: "the field is empty" };
    if (isFlagName(name) && (proven === "0" || proven === "1")) {
      if (t === "yes" || t === "true" || t === "1") printed = "1";
      else if (t === "no" || t === "false" || t === "0") printed = "0";
      else return { ok: false, why: "the field does not say Yes or No" };
    } else if (/^0x[0-9a-f]+$/.test(t)) {
      printed = stripHex(t);
    } else if (/^[0-9]+$/.test(t)) {
      printed = stripHex(decimalToHex(t.replace(/^0+(?=\d)/, "")));
    } else {
      return { ok: false, why: "the field is not a number" };
    }
    return printed === proven ? { ok: true, why: "" } : { ok: false, why: "the printed value is different from the proven value" };
  }


  function getField(doc, name) {
    try { return doc.getField(name) || null; } catch (e) { return null; }
  }

  function checkDoc(doc, r) {
    var out = [], i, fld, cmp, text, rf;
    for (i = 0; i < r.fields.length; i++) {
      rf = r.fields[i];
      fld = getField(doc, "zkp." + rf.name);
      if (!fld) {
        // A typed circuit's report must print every proven value; a missing one could be replaced by static page text.
        if (rf.type) out.push({ name: rf.name, label: rf.label || rf.name, field: null, box: null, text: "", ok: false, why: "the page does not show this value", passed: false });
        continue;
      }
      try { text = typeof fld.valueAsString === "string" ? fld.valueAsString : String(fld.value); } catch (e) { text = ""; }
      cmp = rf.type ? compareTyped(rf.type, rf.value, rf.raw, text) : compare(rf.name, rf.raw, text);
      out.push({ name: rf.name, label: rf.label || rf.name, field: fld, box: getField(doc, "zkpc." + rf.name), text: text, ok: cmp.ok, why: cmp.why,
        passed: cmp.ok && (rf.type !== "bool" || rf.value === "Yes"), blank: rf.type === "blank" });
    }
    return out;
  }

  function bundleFromField(doc) {
    var fld = getField(doc, "zkpv.bundle"), text;
    if (!fld) return null;
    try { text = typeof fld.valueAsString === "string" ? fld.valueAsString : String(fld.value); } catch (e) { return null; }
    text = String(text).replace(/\s+/g, "");
    if (text.substr(0, 8).toLowerCase() !== "5a4b5050") return null;
    return Z.bundleUtil.hexToBytes(text);
  }

  function outcome(r, marks) {
    var bad = [], i;
    for (i = 0; i < marks.length; i++) if (!marks[i].ok) bad.push(marks[i].name);
    if (!r.ok) return { kind: "invalid", bad: bad, failed: [] };
    if (bad.length) return { kind: "mismatch", bad: bad, failed: [] };
    if (r.failed && r.failed.length) return { kind: "failed", bad: [], failed: r.failed };
    return { kind: "valid", bad: [], failed: [] };
  }

  var TEXT_GREEN = ["RGB", 0.05, 0.5, 0.25], TEXT_AMBER = ["RGB", 0.7, 0.45, 0], TEXT_RED = ["RGB", 0.75, 0.1, 0.1];

  function isTransparent(fld) {
    var c;
    try { c = fld.fillColor; } catch (e) { return false; }
    return !c || c[0] === "T";
  }

  // Colours a field. A field with a background (older layouts) gets a tinted background. A transparent field (designs with
  // rounded shapes drawn behind the fields) keeps its background and gets coloured text, because a field's own background is
  // always a sharp rectangle.
  function tint(fld, kind) {
    if (!fld) return;
    try {
      if (isTransparent(fld)) fld.textColor = [].concat(kind === "green" ? TEXT_GREEN : kind === "amber" ? TEXT_AMBER : TEXT_RED);
      else fld.fillColor = [].concat(kind === "green" ? GREEN : kind === "amber" ? AMBER : RED);
    } catch (e) { }
  }

  function fieldType(fld) { try { return String(fld.type); } catch (e) { return ""; } }

  // A check result is either a check box (ticked when passed) or a text field that shows a result word.
  function setBox(box, mark, proofOk) {
    var on = !!proofOk && mark.passed, word, kind;
    if (!box) return;
    if (fieldType(box) === "checkbox" || typeof box.checkThisBox === "function" && fieldType(box) !== "text") {
      try { box.checkThisBox(0, on); return; } catch (e) { }
      try { box.value = on ? "Yes" : "Off"; } catch (e2) { }
      return;
    }
    if (!proofOk) { word = "Not verified"; kind = "red"; }
    else if (!mark.ok) { word = "Does not match"; kind = "red"; }
    else if (mark.passed) { word = "Passed"; kind = "green"; }
    else { word = "Not proven"; kind = "amber"; }
    try { box.value = word; } catch (e3) { }
    tint(box, kind);
  }


  var GREEN = ["RGB", 0.85, 0.96, 0.85], RED = ["RGB", 1, 0.84, 0.84], AMBER = ["RGB", 1, 0.93, 0.78];

  // A state field is either a text field (the value is the text) or a check box whose "on" appearance is pre-drawn artwork
  // (any non-empty value turns it on, "" turns it off).
  function setValue(fld, v) {
    if (!fld) return;
    if (fieldType(fld) === "checkbox") { try { fld.value = v ? "Yes" : "Off"; } catch (e) { } return; }
    try { fld.value = v; } catch (e2) { }
  }

  // Values-only layouts (certified templates): each state has its own field with a fixed text colour, stacked in the same place.
  // The verifier fills the one that matches and empties the others. It never changes a field's colours or other properties,
  // because Acrobat counts such a change as more than form filling and then reports the certification as invalid.
  function showVariant(doc, neutralName, variantNames, which, text) {
    var k;
    setValue(getField(doc, neutralName), which ? "" : text);
    for (k in variantNames) if (variantNames.hasOwnProperty(k)) setValue(getField(doc, variantNames[k]), k === which ? text : "");
  }

  function resultWord(mark, proofOk) {
    if (!proofOk) return ["no", "Not verified"];
    if (!mark.ok) return ["bad", "Does not match"];
    if (mark.passed) return ["ok", "Passed"];
    return ["warn", "Not proven"];
  }

  function resultVariants(doc, name) {
    var v = { ok: "zkpcok." + name, warn: "zkpcwarn." + name, bad: "zkpcbad." + name };
    if (getField(doc, "zkpcno." + name)) v.no = "zkpcno." + name;
    return v;
  }

  // Headline layouts (certified templates with pre-drawn artwork): a stack of check boxes zkpv.head<State> shows the
  // headline, and zkpv.status holds the detail sentence. The results can appear one row at a time: opts.stagger(steps) gets
  // the remaining steps and returns true if it runs them later (on a timer); otherwise they run now.
  function writeHeadline(doc, marks, r, opts) {
    var o = outcome(r, marks), proofOk = !!(r && r.ok), steps = [], i, wasDirty = null, kind, detail;
    var HEAD = { busy: "zkpv.headBusy", ok: "zkpv.headOk", warn: "zkpv.headWarn", bad: "zkpv.headBad" };
    try { wasDirty = doc.dirty; } catch (e0) { wasDirty = null; }
    function clean() { if (wasDirty === false) { try { doc.dirty = false; } catch (e) { } } }
    function row(m) {
      return function () {
        var w = resultWord(m, proofOk), v = resultVariants(doc, m.name);
        if (w[0] === "no" && !v.no) w[0] = "bad";
        if (m.blank && m.ok) w = ["hidden", ""];
        showVariant(doc, "zkpc." + m.name, v, w[0], w[1]);
        clean();
      };
    }
    kind = o.kind === "valid" ? "ok" : o.kind === "failed" ? "warn" : "bad";
    detail = detailText(r, marks, (opts && opts.who) || "The verifier inside this PDF");
    // Only Acrobat shows who certified this PDF. Elsewhere the proof can check out, but the page and this code could be anyone's.
    if (kind === "ok" && opts && opts.certifiable === false) {
      kind = "warn";
      detail = "The proof checks out, but this viewer cannot show who made this PDF. Open it in Adobe Acrobat or Acrobat Reader to rely on the result.";
    }
    for (i = 0; i < marks.length; i++) {
      if (proofOk && marks[i].ok) setValue(marks[i].field, marks[i].text);
      if (getField(doc, "zkpcok." + marks[i].name)) steps.push(row(marks[i]));
    }
    steps.push(function () { showVariant(doc, "zkpv.headNone", HEAD, kind, "on"); setValue(getField(doc, "zkpv.status"), detail); clean(); });
    if (opts && typeof opts.stagger === "function") {
      for (i = 0; i < marks.length; i++) {
        // While the rows wait for their turn, a row with a statement shows its Not checked tile and an empty row shows nothing
        if (getField(doc, "zkpcok." + marks[i].name)) showVariant(doc, "zkpc." + marks[i].name, resultVariants(doc, marks[i].name), marks[i].blank ? "hidden" : "", "on");
      }
      showVariant(doc, "zkpv.headNone", HEAD, "busy", "on");
      setValue(getField(doc, "zkpv.status"), "Checking the proof" + (marks.length ? " and the " + marks.length + " printed values" : "") + "...");
      clean();
      if (opts.stagger(steps)) return;
    }
    for (i = 0; i < steps.length; i++) steps[i]();
  }

  function writeDoc(doc, status, marks, log, r, opts) {
    var fld, i, wasDirty = null, proofOk = !!(r && r.ok), valuesOnly = !!getField(doc, "zkpv.statusOk"), w, kind;
    if (getField(doc, "zkpv.headOk")) { writeHeadline(doc, marks, r, opts); return; }
    try { wasDirty = doc.dirty; } catch (e0) { wasDirty = null; }
    kind = status.substr(0, 6) === "VALID." ? "ok" : (status.substr(0, 11) === "VALID PROOF" ? "warn" : "bad");
    if (valuesOnly) {
      for (i = 0; i < marks.length; i++) {
        if (proofOk && marks[i].ok) setValue(marks[i].field, marks[i].text);
        w = resultWord(marks[i], proofOk);
        if (getField(doc, "zkpcok." + marks[i].name)) {
          if (w[0] === "no") w[0] = "bad";
          showVariant(doc, "zkpc." + marks[i].name, resultVariants(doc, marks[i].name), w[0], w[1]);
        }
      }
      showVariant(doc, "zkpv.status", { ok: "zkpv.statusOk", warn: "zkpv.statusWarn", bad: "zkpv.statusBad" }, kind, status);
    } else {
      for (i = 0; i < marks.length; i++) {
        // Rewrite only text that matched the proof: this makes Acrobat redraw the field from its value. Some viewers read
        // field values lossily (pdf.js parses "0x..." as 0); such a value never matches, so it is never written back.
        if (proofOk && marks[i].ok) setValue(marks[i].field, marks[i].text);
        if (proofOk) tint(marks[i].field, !marks[i].ok ? "red" : (marks[i].passed ? "green" : "amber"));
        setBox(marks[i].box, marks[i], proofOk);
      }
      fld = getField(doc, "zkpv.status");
      if (fld) {
        try { fld.value = status; } catch (e2) { if (log) log("could not write the status field: " + (e2 && e2.message ? e2.message : String(e2))); }
        tint(fld, kind === "ok" ? "green" : kind === "warn" ? "amber" : "red");
      }
    }
    if (wasDirty === false) { try { doc.dirty = false; } catch (e3) { } }
  }


  function nowText() {
    var d = new Date();
    try { return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC"); } catch (e) { return String(d); }
  }

  function statusText(r, marks, who) {
    var o = outcome(r, marks), bad = o.bad;
    if (o.kind === "failed") return "VALID PROOF, BUT THE HOLDER DID NOT PASS: " + o.failed.join(", ") + ". " + who + " checked the proof at " + nowText() + ".";
    if (r.ok && bad.length === 0) {
      return "VALID. " + who + " checked the proof at " + nowText() + "." +
        (marks.length ? " " + marks.length + " printed value(s) match the proof." : "");
    }
    if (r.ok) return "NOT VALID. The proof is valid, but these printed values do not match it: " + bad.join(", ") + ". Checked at " + nowText() + ".";
    return "NOT VALID. " + r.reason + ". Checked at " + nowText() + ".";
  }

  function capital(s) { s = String(s); return s.charAt(0).toUpperCase() + s.substr(1); }

  // The sentence under the headline (headline layouts).
  function detailText(r, marks, who) {
    var o = outcome(r, marks), at = nowText();
    var labels = [], i;
    for (i = 0; i < marks.length; i++) if (!marks[i].ok) labels.push(marks[i].label || marks[i].name);
    if (o.kind === "valid") return "Checked at " + at + "." + (marks.length ? " All " + marks.length + " printed values match the proof." : "") + (r.sealed ? " The holder's details are sealed." : "");
    if (o.kind === "failed") return "Not proven by this proof: " + o.failed.join(", ") + ". Checked at " + at + ".";
    if (o.kind === "mismatch") return "The proof is valid, but these printed values differ from it: " + labels.join(", ") + ". Checked at " + at + ".";
    return capital(r.reason) + ". Checked at " + at + ".";
  }

  function marksText(marks) {
    var lines = [], i;
    if (!marks.length) return "";
    for (i = 0; i < marks.length; i++) {
      if (!marks[i].ok) lines.push("  " + (marks[i].label || marks[i].name) + ": \"" + marks[i].text + "\" does not match (" + marks[i].why + ")");
    }
    if (!lines.length) lines.push("All " + marks.length + " values printed on the page match the proof.");
    return lines.join("\n");
  }

  Z.fieldCheck = { bundleFromField: bundleFromField, compare: compare, compareTyped: compareTyped, outcome: outcome, decimalToHex: decimalToHex, PREFIX: "zkp.", STATUS_FIELD: "zkpv.status", checkDoc: checkDoc, writeDoc: writeDoc, statusText: statusText, detailText: detailText, marksText: marksText, nowText: nowText };
})(ZKPV);
