// Opens a report PDF the way Acrobat does: runs its document scripts (the verifier) and returns a press() for the Verify proof button.
import fs from "fs";
import path from "path";
import vm from "vm";
import zlib from "zlib";
import { PDFArray, PDFDict, PDFDocument, PDFName, PDFRawStream } from "pdf-lib";
import { docFromPdf } from "./acrobat-sim.mjs";

export async function openReport(file, ctx) {
  const pdf = await PDFDocument.load(fs.readFileSync(file));
  const arr = pdf.catalog.lookup(PDFName.of("Names"), PDFDict).lookup(PDFName.of("JavaScript"), PDFDict).lookup(PDFName.of("Names"), PDFArray);
  const scripts = [];
  for (let i = 0; i < arr.size(); i += 2) {
    const js = arr.lookup(i + 1, PDFDict).lookup(PDFName.of("JS"));
    scripts.push([arr.lookup(i).decodeText(), js instanceof PDFRawStream ? zlib.inflateSync(Buffer.from(js.contents)).toString("latin1") : js.decodeText()]);
  }
  const button = pdf.getForm().getButton("zkpv.verify").acroField.getWidgets()[0].dict.lookup(PDFName.of("A")).lookup(PDFName.of("JS")).decodeText();
  const doc = await docFromPdf(file, { docPath: "/Users/checker/Downloads/" + path.basename(file) });
  const alerts = [];
  ctx = ctx || vm.createContext({ app: { alert: (o) => alerts.push(o), viewerType: "Reader" }, console });
  ctx.__doc = doc;
  for (const [name, code] of scripts) {
    if (name === "zkpv-1-verifier") vm.runInContext(code, ctx);
    else vm.runInContext("(function () {\n" + code + "\n}).call(__doc);", ctx);
  }
  const buttonScript = (name) => pdf.getForm().getButton(name).acroField.getWidgets()[0].dict.lookup(PDFName.of("A")).lookup(PDFName.of("JS")).decodeText();
  return {
    doc, alerts, ctx,
    press: () => vm.runInContext("(function () {\n" + button + "\n}).call(__doc);", ctx),
    pressButton: (name) => vm.runInContext("(function () {\n" + buttonScript(name) + "\n}).call(__doc);", ctx),
    // Runs a document action (catalog /AA): WS will save, WP will print, WC will close.
    docAction: (key) => vm.runInContext("(function () {\n" + pdf.catalog.lookup(PDFName.of("AA"), PDFDict).lookup(PDFName.of(key), PDFDict).lookup(PDFName.of("JS")).decodeText() + "\n}).call(__doc);", ctx),
  };
}
