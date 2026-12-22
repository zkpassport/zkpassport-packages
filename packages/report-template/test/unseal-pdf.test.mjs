// Opening the sealed identity inside the PDF: the "Open sealed details" button asks for the holder's details, opens the
// record with the ES5 scrypt and AES-GCM, checks it against the proof and shows it in the Holder fields. Saving, printing
// or closing (document actions), a timer, or Verify proof put the fields back to "Sealed".
import test from "node:test";
import assert from "node:assert/strict";
import path from "path";
import vm from "vm";
import { root } from "./load.mjs";
import { openReport } from "./pdf-run.mjs";

const FILE = path.join(root, "build", "filled-valid.pdf");
const HOLDER = ["zkp.holderName", "zkp.birthDate", "zkp.documentNumber"];

async function openWith(answers) {
  const alerts = [], queue = answers.slice(), timers = [];
  const app = {
    alert: (o) => alerts.push(o), response: () => (queue.length ? queue.shift() : null),
    setTimeOut: (expr, ms) => { const t = { expr, ms, live: true }; timers.push(t); return t; }, clearTimeOut: (t) => { t.live = false; },
  };
  const ctx = vm.createContext({ console, app });
  const r = await openReport(FILE, ctx);
  r.doc.dirty = false;
  return { ...r, alerts, timers, ctx, holder: () => HOLDER.map((n) => r.doc._fields[n].valueAsString) };
}

test("the right details show in the Holder fields, without a dialog and without marking the PDF as changed", async () => {
  const s = await openWith(["Johnny Silverhand", "1988-11-12", "pa1234567"]);
  assert.deepEqual(s.holder(), ["Sealed", "Sealed", "Sealed"]);
  s.pressButton("zkpv.unseal");
  assert.equal(s.alerts.length, 0);
  assert.deepEqual(s.holder(), ["JOHNNY SILVERHAND", "1988-11-12", "PA1234567"]);
  assert.equal(s.doc.dirty, false);
});

for (const [key, what] of [["WS", "saving"], ["WP", "printing"], ["WC", "closing"]]) {
  test("before " + what + ", the details go back to Sealed", async () => {
    const s = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
    s.pressButton("zkpv.unseal");
    s.docAction(key);
    assert.deepEqual(s.holder(), ["Sealed", "Sealed", "Sealed"]);
    assert.equal(s.doc.dirty, false);
  });
}

test("the details hide again after two minutes, and when Verify proof is pressed", async () => {
  const s = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
  s.pressButton("zkpv.unseal");
  assert.equal(s.timers.length, 1);
  assert.equal(s.timers[0].ms, 120000);
  vm.runInContext(s.timers[0].expr, s.ctx);
  assert.deepEqual(s.holder(), ["Sealed", "Sealed", "Sealed"]);
  const t = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
  t.pressButton("zkpv.unseal");
  t.press();
  assert.deepEqual(t.holder(), ["Sealed", "Sealed", "Sealed"]);
  assert.match(String(t.doc._fields["zkpv.status"].valueAsString), /The proof checks out, but this viewer cannot show who made this PDF/);
});

test("wrong details do not open it, and Cancel stops without a message", async () => {
  const wrong = await openWith(["Johnny Silverhand", "1988-11-13", "PA1234567"]);
  wrong.pressButton("zkpv.unseal");
  assert.match(wrong.alerts[0].cMsg, /These details do not open the sealed record/);
  assert.deepEqual(wrong.holder(), ["Sealed", "Sealed", "Sealed"]);
  const cancel = await openWith(["Johnny Silverhand"]);
  cancel.pressButton("zkpv.unseal");
  assert.equal(cancel.alerts.length, 0);
});

test("a date of birth in another format is refused with a hint", async () => {
  const { alerts, pressButton } = await openWith(["Johnny Silverhand", "12/11/1988", "PA1234567"]);
  pressButton("zkpv.unseal");
  assert.match(alerts[0].cMsg, /YYYY-MM-DD/);
});
