// The certified template flow: the template is certified once; the SDK fills it on the device (scripts/build-fixtures.ts
// fills the test reports with the package's own filler); the verifier inside reads the proof bundle from the zkpv.bundle field.
// Set PYHANKO_PYTHON to a Python with pyhanko to also have an independent validator confirm that the certification is
// still valid after filling and broken by each forgery.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "child_process";
import path from "path";
import vm from "vm";
import { root } from "./load.mjs";
import { openReport } from "./pdf-run.mjs";

const T = (n) => path.join(root, "build", n);
const ROWS = Array.from({ length: 9 }, (_, i) => "claim" + (i + 1));
// Each state is a check box with pre-drawn artwork; at most one box of a stack is on. Returns the visible result per
// statement row (state and the word drawn in its artwork), or "empty" when no box is on.
const RESULT_BOXES = [["ok", "zkpcok.", "Proven"], ["bad", "zkpcbad.", "Does not match"], ["bad", "zkpcno.", "Not verified"]];
const on = (doc, name) => doc._fields[name].type === "checkbox" && doc._fields[name].value === "Yes";
const results = (doc) => ROWS.map((c) => {
  const lit = RESULT_BOXES.filter(([, prefix]) => on(doc, prefix + c));
  assert.ok(lit.length <= 1, c + ": more than one result box is on");
  return lit.length ? lit[0][0] + ":" + lit[0][2] : "empty";
});
const all = (word) => ROWS.map(() => word);
const text = (doc, name) => doc._fields[name].valueAsString;
// The headline state and the detail sentence under it.
const status = (doc) => {
  const lit = [["neutral", "None"], ["busy", "Busy"], ["ok", "Ok"], ["warn", "Warn"], ["bad", "Bad"]].filter(([, s]) => on(doc, "zkpv.head" + s));
  assert.equal(lit.length, 1, "exactly one headline box must be on");
  return lit[0][0] + ":" + doc._fields["zkpv.status"].valueAsString;
};
// The verifier must never change colours in a values-only layout: Acrobat would count that as more than form filling.
const colours = (doc) => JSON.stringify(Object.values(doc._fields).map((f) => [f.name, Array.from(f.fillColor), Array.from(f.textColor)]));

test("template: the unsigned template has one cross-reference subsection that starts at 0", async () => {
  const bytes = (await import("fs")).readFileSync(T("report-template.pdf")).toString("latin1");
  const table = bytes.slice(bytes.indexOf("\nxref\n"), bytes.indexOf("trailer"));
  const heads = table.split("\n").filter((l) => /^\d+ \d+$/.test(l));
  assert.equal(heads.length, 1, "Acrobat repairs a file with gaps and then reports the certification as broken");
  assert.match(heads[0], /^0 /);
});

test("template: the certified empty template has no proof yet", async () => {
  const { doc, press } = await openReport(T("report-template-certified.pdf"));
  press();
  assert.match(status(doc), /^bad:This PDF has no proof/);
  assert.deepEqual(results(doc), all("empty"));
});

test("template: filled with a real zkPassport outer proof, every statement of the proof is shown and proven", async () => {
  const { doc, alerts, press } = await openReport(T("filled-valid.pdf"));
  assert.match(status(doc), /^neutral:Press Verify proof/);
  assert.deepEqual(results(doc), all("empty"));
  const before = colours(doc);
  press();
  assert.equal(alerts.length, 0);
  assert.match(status(doc), /^ok:Checked at .* All 49 printed values match the proof\. The holder's details are sealed\./);
  assert.deepEqual(results(doc), all("ok:Proven"));
  assert.equal(text(doc, "zkp.claim5"), "Age is 18 or over");
  assert.equal(text(doc, "zkp.claim8"), "Not on a sanctions list");
  assert.equal(text(doc, "zkp.method"), "Chip of a passport or ID card, signed by the issuing country");
  assert.match(text(doc, "zkp.commitment1"), /^Disclosed details, sealed {5}0x00[0-9a-f]{62}$/);
  assert.match(text(doc, "zkp.commitment2"), /^Nationality list {14}0x00[0-9a-f]{62}$/);
  assert.equal(colours(doc), before);
  assert.equal(doc._fields["zkp.holderName"].value, "Sealed");
  assert.match(String(doc._fields["zkpv.sealed"].valueAsString), /^[0-9a-f]+$/);
});

test("template: a proof that only discloses and binds shows what it is bound to, and its statement rows stay empty", async () => {
  const { doc, press } = await openReport(T("filled-partial.pdf"));
  press();
  assert.match(status(doc), /^ok:Checked at /);
  assert.deepEqual(results(doc), all("empty"));
  assert.equal(text(doc, "zkp.boundData"), "email:test@test.com,customer_id:1234567890");
  assert.equal(text(doc, "zkp.boundAddress"), "0x04fb06e8bf44ec60b6a99d2f98551172b2f2ded8");
  assert.equal(text(doc, "zkp.boundChain"), "31337");

  doc._fields["zkp.claim9"].value = "Not on a sanctions list";
  press();
  assert.match(status(doc), /^bad:The proof is valid, but these printed values differ from it: Statement 9\./);
  assert.equal(results(doc)[8], "bad:Does not match");
});

test("template: a printed value that the proof does not support is caught", async () => {
  const { doc, press } = await openReport(T("filled-valid.pdf"));
  doc._fields["zkp.boundData"].value = "customer-1";
  press();
  assert.match(status(doc), /^bad:The proof is valid, but these printed values differ from it: Bound data\./);
});

test("template: results are never stored: opening the PDF puts every result back to Not checked", async () => {
  const { doc, press, ctx } = await openReport(T("filled-valid.pdf"));
  press();
  assert.match(status(doc), /^ok:/);
  doc.dirty = false;
  ctx.__doc = doc;
  vm.runInContext("zkpvEmbeddedVerify.reset(__doc)", ctx);
  assert.match(status(doc), /^neutral:Press Verify proof/);
  assert.deepEqual(results(doc), all("empty"));
  assert.equal(doc.dirty, false);
});

test("template: outside Acrobat a valid proof is not shown as Valid, because the viewer cannot show who made the PDF", async () => {
  const ctx = vm.createContext({ console, app: { viewerType: "pdfium", alert() {} } });
  const { doc, press } = await openReport(T("filled-valid.pdf"), ctx);
  press();
  assert.match(status(doc), /^warn:The proof checks out, but this viewer cannot show who made this PDF\. Open it in Adobe Acrobat/);
});

test("template: the page says it is checking before the slow work starts, then shows one row at a time", async () => {
  const timers = [], timeouts = [];
  const ctx = vm.createContext({ console, app: {
    viewerType: "Reader", alert() { throw new Error("no dialog expected"); },
    setTimeOut(expr) { timeouts.push(expr); return { expr }; },
    setInterval(expr, ms) { const t = { expr, ms, live: true }; timers.push(t); return t; },
    clearInterval(t) { t.live = false; },
  } });
  const { doc, press } = await openReport(T("filled-valid.pdf"), ctx);
  doc.dirty = false;
  press();
  assert.equal(status(doc), "busy:Checking the proof...");
  assert.equal(timers.length, 0);
  vm.runInContext(timeouts.shift(), ctx);
  assert.equal(timers.length, 1);
  assert.match(status(doc), /^busy:Checking the proof and the 49 printed values/);
  assert.deepEqual(results(doc), all("empty"));
  for (let i = 0; i < ROWS.length; i++) {
    vm.runInContext(timers[0].expr, ctx);
    results(doc).forEach((r, j) => assert.equal(r, j <= i ? "ok:Proven" : "empty"));
    assert.match(status(doc), /^busy:/);
  }
  assert.ok(timers[0].live);
  vm.runInContext(timers[0].expr, ctx);
  assert.match(status(doc), /^ok:Checked at /);
  assert.equal(timers[0].live, false);
  assert.equal(doc.dirty, false);
});

test("template: certification survives filling and catches each forgery", { skip: !process.env.PYHANKO_PYTHON }, () => {
  const python = (script, args) => { try { return { code: 0, out: execFileSync(process.env.PYHANKO_PYTHON, [path.join(root, "scripts", "python", script), ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }) }; } catch (e) { return { code: e.status, out: e.stdout }; } };
  const ok = python("check-certification.py", ["report-template-certified.pdf", "filled-valid.pdf", "filled-partial.pdf"].map(T));
  assert.equal(ok.code, 0, ok.out);
  assert.match(ok.out, /filled-valid\.pdf .*docmdp_ok=True modification_level=ModificationLevel\.FORM_FILLING/);
  assert.equal(python("tamper-template.py", [T("filled-valid.pdf"), path.join(root, "build")]).code, 0);
  for (const forged of ["forged-replace-verifier.pdf", "forged-add-script.pdf", "forged-change-page-text.pdf"]) {
    const r = python("check-certification.py", [T(forged)]);
    assert.equal(r.code, 1, forged + " was not caught: " + r.out);
    assert.match(r.out, /docmdp_ok=False/);
  }
});
