// The verifier that the PDF carries as document-level JavaScript (dist/zkpassport-verifier-embedded.js): how it sits in the
// PDF and what it may define. Pressing Verify proof is covered in template.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import path from "path";
import vm from "vm";
import zlib from "zlib";
import { PDFArray, PDFDict, PDFDocument, PDFName, PDFRawStream } from "pdf-lib";
import { root } from "./load.mjs";
import { EMBEDDED_JS_NAMES, BUTTON_NAME } from "../scripts/make-sample-pdfs.mjs";
import { openReport } from "./pdf-run.mjs";

const FILES = [path.join(root, "build", "report-template-certified.pdf"), path.join(root, "build", "filled-valid.pdf")];

async function documentScripts(file) {
  const pdf = await PDFDocument.load(fs.readFileSync(file));
  const arr = pdf.catalog.lookup(PDFName.of("Names"), PDFDict).lookup(PDFName.of("JavaScript"), PDFDict).lookup(PDFName.of("Names"), PDFArray);
  const out = [];
  for (let i = 0; i < arr.size(); i += 2) {
    const js = arr.lookup(i + 1, PDFDict).lookup(PDFName.of("JS"));
    out.push([arr.lookup(i).decodeText(), js instanceof PDFRawStream ? zlib.inflateSync(Buffer.from(js.contents)).toString("latin1") : js.decodeText()]);
  }
  const button = pdf.getForm().getButton(BUTTON_NAME).acroField.getWidgets()[0].dict.lookup(PDFName.of("A")).lookup(PDFName.of("JS")).decodeText();
  return { scripts: out, button };
}

for (const file of FILES) {
  const name = path.relative(root, file);
  test(name + ": the PDF carries only the embedded verifier as document JavaScript", async () => {
    const { scripts } = await documentScripts(file);
    assert.deepEqual(scripts.map((s) => s[0]), EMBEDDED_JS_NAMES);
    assert.equal(scripts[0][1], fs.readFileSync(path.join(root, "dist", "zkpassport-verifier-embedded.js"), "utf8"));
  });

  test(name + ": the button calls only the embedded verifier", async () => {
    const { button } = await documentScripts(file);
    assert.match(button, /zkpvEmbeddedVerify\(this, false\)/);
    assert.doesNotMatch(button, /zkpvVerifyActiveDoc/);
  });

  test(name + ": opening the PDF does not check it and shows no dialog", async () => {
    const { doc, alerts } = await openReport(file);
    assert.equal(alerts.length, 0);
    assert.doesNotMatch(String(doc._fields["zkpv.status"].valueAsString), /VALID/);
  });
}

test("the embedded build defines only one global name", async () => {
  const ctx = vm.createContext({ app: { alert() {} } });
  const before = new Set(Object.getOwnPropertyNames(ctx));
  vm.runInContext(fs.readFileSync(path.join(root, "dist", "zkpassport-verifier-embedded.js"), "utf8"), ctx);
  assert.deepEqual(Object.getOwnPropertyNames(ctx).filter((n) => !before.has(n)), ["zkpvEmbeddedVerify"]);
});
