// Verify user (step 2): the "Verify user" button asks for the holder's details, decrypts the record with the ES5 scrypt and
// AES-GCM, checks it against the proof, verifies the certificate again and shows the details in the User verification
// section. Saving, printing or closing (document actions), a timer, or Verify checks put the section back to its start.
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
  const user = () => [r.doc._fields["zkpv.userNone"].value, r.doc._fields["zkpv.userBusy"].value, r.doc._fields["zkpv.userOk"].value, String(r.doc._fields["zkpv.userStatus"].valueAsString)];
  return { ...r, alerts, timers, ctx, user, start: user(), holder: () => HOLDER.map((n) => r.doc._fields[n].valueAsString) };
}

test("Verify user: the right details verify the certificate again and show in the User verification section, without a dialog or a save prompt", async () => {
  const s = await openWith(["Johnny Silverhand", "1988-11-12", "pa1234567"]);
  assert.deepEqual(s.holder(), ["Encrypted", "Encrypted", "Encrypted"]);
  s.pressButton("zkpv.unseal");
  assert.equal(s.alerts.length, 0);
  assert.deepEqual(s.holder(), ["JOHNNY SILVERHAND", "1988-11-12", "PA1234567"]);
  assert.deepEqual(s.start.slice(0, 3), ["Yes", "Off", "Off"]);
  assert.match(s.start[3], /^The holder's details are encrypted\. Verify user asks/);
  const [none, busy, ok, status] = s.user();
  assert.deepEqual([none, busy, ok], ["Off", "Off", "Yes"]);
  assert.match(status, /^Decrypted at \d\d:\d\d UTC\. The details match the proof\./);
  assert.notEqual(s.doc._fields["zkpv.headNone"].value, "Yes");
  assert.equal(s.doc.dirty, false);
});

for (const [key, what] of [["WS", "saving"], ["WP", "printing"], ["WC", "closing"]]) {
  test("before " + what + ", the details go back to Encrypted", async () => {
    const s = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
    s.pressButton("zkpv.unseal");
    s.docAction(key);
    assert.deepEqual(s.holder(), ["Encrypted", "Encrypted", "Encrypted"]);
    assert.deepEqual(s.user(), s.start);
    assert.equal(s.doc.dirty, false);
  });
}

test("the details hide again after two minutes, and when Verify checks is pressed", async () => {
  const s = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
  s.pressButton("zkpv.unseal");
  assert.equal(s.timers.length, 1);
  assert.equal(s.timers[0].ms, 120000);
  vm.runInContext(s.timers[0].expr, s.ctx);
  assert.deepEqual(s.holder(), ["Encrypted", "Encrypted", "Encrypted"]);
  const t = await openWith(["Johnny Silverhand", "1988-11-12", "PA1234567"]);
  t.pressButton("zkpv.unseal");
  t.press();
  assert.deepEqual(t.holder(), ["Encrypted", "Encrypted", "Encrypted"]);
  assert.deepEqual(t.user(), t.start);
  assert.match(String(t.doc._fields["zkpv.status"].valueAsString), /The proof checks out, but this viewer cannot show who made this PDF/);
});

test("wrong details do not open it, and Cancel stops without a message", async () => {
  const wrong = await openWith(["Johnny Silverhand", "1988-11-13", "PA1234567"]);
  wrong.pressButton("zkpv.unseal");
  assert.match(wrong.alerts[0].cMsg, /This certificate does not belong to the user you entered/);
  assert.deepEqual(wrong.holder(), ["Encrypted", "Encrypted", "Encrypted"]);
  assert.deepEqual(wrong.user(), wrong.start);
  const cancel = await openWith(["Johnny Silverhand"]);
  cancel.pressButton("zkpv.unseal");
  assert.equal(cancel.alerts.length, 0);
});

test("a date of birth in another format is refused with a hint", async () => {
  const { alerts, pressButton } = await openWith(["Johnny Silverhand", "12/11/1988", "PA1234567"]);
  pressButton("zkpv.unseal");
  assert.match(alerts[0].cMsg, /YYYY-MM-DD/);
});
