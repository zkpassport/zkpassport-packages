// Opens the sealed identity in a report PDF (stands in for the bank's controlled unseal tool) and checks it against the proof.
// Usage:
//   node scripts/unseal.mjs report.pdf --name "JOHNNY SILVERHAND" --dob 1988-11-12 --number PA1234567 --website zkpassport.id --subscope bigproof
import fs from "fs";
import { PDFDocument } from "pdf-lib";
import { unsealIdentity } from "./seal.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf("--" + k); return i >= 0 ? args[i + 1] : undefined; };
const pdf = await PDFDocument.load(fs.readFileSync(args[0]), { updateMetadata: false });
const sealedHex = pdf.getForm().getTextField("zkpv.sealed").getText();
if (!sealedHex) { console.error("this PDF has no sealed identity"); process.exit(1); }
const sealed = JSON.parse(Buffer.from(sealedHex.replace(/\s+/g, ""), "hex").toString("utf8"));
try {
  const facts = { name: opt("name"), birthDate: opt("dob"), documentNumber: opt("number"), website: opt("website"), subscope: opt("subscope") };
  const t0 = Date.now();
  const bundle = Buffer.from(pdf.getForm().getTextField("zkpv.bundle").getText().replace(/\s+/g, ""), "hex");
  const publicInputs = bundle.subarray(39, 39 + bundle.readUInt16BE(37));
  const { identity } = unsealIdentity(sealed, facts, publicInputs.readUInt16BE(publicInputs.length - 2));
  console.log("UNSEALED with the holder's details in " + (Date.now() - t0) + " ms. The record matches the proof's commitment.");
  for (const [k, v] of Object.entries(identity)) console.log("  " + k + ": " + v);
} catch (e) {
  console.error("NOT UNSEALED: " + e.message);
  process.exit(2);
}
