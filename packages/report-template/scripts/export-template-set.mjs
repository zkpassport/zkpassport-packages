// Writes what the zkPassport SDK needs to fill the certified template on the holder's device, into one folder:
//   report-template.pdf   the certified template, byte for byte
//   report-template.json  the fill manifest: where each form field's object is and how its value is drawn, so the SDK
//                         writes the fill as one incremental update without parsing the PDF
//   verifier.mjs          the verifier as an ES module (dist/zkpassport-verifier-lib.mjs), the same code and registry roots
//                         as the template carries; the SDK derives the printed values with it
// The three files are one set: publish them together whenever the template is rebuilt and re-certified.
// Usage: node scripts/export-template-set.mjs <out dir> [certified-template.pdf]
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { PDFDocument, PDFName, PDFString, PDFHexString } from "pdf-lib";
import { TEMPLATE_VERSION } from "./make-template.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv[2];
if (!out) throw new Error("usage: node scripts/export-template-set.mjs <out dir> [certified-template.pdf]");
const src = process.argv[3] || path.join(root, "build", "report-template-certified.pdf");
const bytes = fs.readFileSync(src);
const pdf = await PDFDocument.load(bytes, { updateMetadata: false });

const text = (o) => (o instanceof PDFString || o instanceof PDFHexString ? o.decodeText() : o ? o.toString() : "");
const acro = pdf.catalog.lookup(PDFName.of("AcroForm"));
const drFonts = acro.lookup(PDFName.of("DR")).lookup(PDFName.of("Font"));
const fields = [];
for (const f of pdf.getForm().getFields()) {
  const name = f.getName();
  if (!/^(zkp|zkpd)\./.test(name) && name !== "zkpv.bundle" && name !== "zkpv.sealed") continue;
  const dict = f.acroField.dict;
  if (dict.get(PDFName.of("Kids"))) throw new Error(name + ": the field and its widget are not one object");
  const entries = [];
  // A hidden field keeps its appearance: the fill only sets its value.
  const drawn = !name.startsWith("zkpv.");
  for (const [k, v] of dict.entries()) if (k.asString() !== "/V" && !(drawn && k.asString() === "/AP")) entries.push(k.toString() + " " + v.toString());
  const entry = { name, object: f.acroField.ref.objectNumber, dict: entries.join("\n") };
  if (drawn) {
    const da = text(dict.lookup(PDFName.of("DA")) || acro.lookup(PDFName.of("DA")));
    const m = /\/(\S+)\s+([\d.]+)\s+Tf/.exec(da);
    const colour = /((?:[\d.]+\s+){3}rg|[\d.]+\s+g)\b/.exec(da);
    const fontRef = drFonts.get(PDFName.of(m[1]));
    if (!fontRef) throw new Error(name + ": font " + m[1] + " is not in the form's default resources");
    const rect = dict.lookup(PDFName.of("Rect")).asArray().map((n) => n.asNumber());
    Object.assign(entry, {
      width: Math.abs(rect[2] - rect[0]), height: Math.abs(rect[3] - rect[1]),
      font: m[1], fontRef: fontRef.toString(), size: Number(m[2]) || 10, colour: colour ? colour[1] : "0 g",
    });
    const flags = dict.lookup(PDFName.of("Ff"));
    if (flags && (flags.asNumber() & 4096)) entry.multiline = true;
  }
  fields.push(entry);
}

// The row tiles and icons that the fill turns on: check boxes with pre-drawn artwork
const boxes = [];
for (const f of pdf.getForm().getFields()) {
  const name = f.getName();
  if (!/^(zkpc|zkpi[a-z]+)\.claim\d+$/.test(name)) continue;
  const entries = [];
  for (const [k, v] of f.acroField.dict.entries()) if (k.asString() !== "/V" && k.asString() !== "/AS") entries.push(k.toString() + " " + v.toString());
  boxes.push({ name, object: f.acroField.ref.objectNumber, dict: entries.join("\n") });
}

const tail = bytes.subarray(bytes.lastIndexOf("trailer")).toString("latin1");
const pick = (re, optional) => { const m = re.exec(tail); if (!m && !optional) throw new Error("the template's last trailer has no " + re); return m ? m[1] : undefined; };
const manifest = {
  version: TEMPLATE_VERSION,
  sha256: crypto.createHash("sha256").update(bytes).digest("hex"),
  length: bytes.length,
  size: Number(pick(/\/Size\s+(\d+)/)),
  root: pick(/\/Root\s+(\d+ \d+ R)/),
  info: pick(/\/Info\s+(\d+ \d+ R)/),
  id: pick(/\/ID\s*\[\s*(<[0-9a-fA-F]+>\s*<[0-9a-fA-F]+>)\s*\]/, true),
  startxref: Number(pick(/startxref\s+(\d+)/)),
  fields,
  boxes,
};
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(path.join(out, "report-template.pdf"), bytes);
fs.writeFileSync(path.join(out, "report-template.json"), JSON.stringify(manifest, null, 2) + "\n");
fs.copyFileSync(path.join(root, "dist", "zkpassport-verifier-lib.mjs"), path.join(out, "verifier.mjs"));
console.log("wrote report-template.pdf (" + bytes.length + " bytes), report-template.json (" + fields.length + " fields, " + boxes.length + " boxes) and verifier.mjs to " + out);
