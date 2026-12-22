// Certifies the report template: an Acrobat certification signature that allows one kind of later change, filling in form
// fields (DocMDP level 2). makeTemplate reserves the signature with addCertificationPlaceholder, so that signing only
// fills in bytes and the file keeps one cross-reference table.
// Usage: node scripts/certify.mjs in.pdf out.pdf
//   REPORT_SIGNER_P12 and REPORT_SIGNER_PASSPHRASE name the signing certificate; the default is a throwaway test signer
//   made on this machine (scripts/test-signer.mjs).
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { PDFArray, PDFDict, PDFInvalidObject, PDFName, PDFNumber, PDFString, PDFHexString } from "pdf-lib";
import signpdfModule from "@signpdf/signpdf";
import { P12Signer } from "@signpdf/signer-p12";
import { DEFAULT_BYTE_RANGE_PLACEHOLDER, SUBFILTER_ADOBE_PKCS7_DETACHED } from "@signpdf/utils";
import { ensureTestSigner, TEST_SIGNER_PASSPHRASE } from "./test-signer.mjs";

const signpdf = signpdfModule.default || signpdfModule;
export const SIGNATURE_FIELD = "zkPassportCertification";
const FIXED = new Date("2026-01-01T00:00:00Z");
const SIGNATURE_BYTES = 8192;

export function addCertificationPlaceholder(pdf, { name = "zkPassport", reason = "zkPassport report template" } = {}) {
  const { context, catalog } = pdf;
  const range = PDFArray.withContext(context);
  range.push(PDFNumber.of(0));
  for (let i = 0; i < 3; i++) range.push(PDFName.of(DEFAULT_BYTE_RANGE_PLACEHOLDER));
  const signature = context.obj({
    Type: "Sig", Filter: "Adobe.PPKLite", SubFilter: SUBFILTER_ADOBE_PKCS7_DETACHED, ByteRange: range,
    Contents: PDFHexString.of("0".repeat(SIGNATURE_BYTES * 2)), Reason: PDFString.of(reason), Name: PDFString.of(name), M: PDFString.fromDate(FIXED),
    Reference: [{ Type: "SigRef", TransformMethod: "DocMDP", TransformParams: { Type: "TransformParams", P: 2, V: PDFName.of("1.2") } }],
  });
  // Written as raw bytes, so that the placeholder keeps the exact form the signer looks for
  const raw = new Uint8Array(signature.sizeInBytes());
  signature.copyBytesInto(raw, 0);
  const signatureRef = context.register(PDFInvalidObject.of(raw));
  const page = pdf.getPages()[0];
  const appearance = context.register(context.formXObject([], { BBox: [0, 0, 0, 0], Resources: {} }));
  const widgetRef = context.register(context.obj({
    Type: "Annot", Subtype: "Widget", FT: "Sig", Rect: [0, 0, 0, 0], V: signatureRef, T: PDFString.of(SIGNATURE_FIELD), F: 132, P: page.ref, AP: { N: appearance },
  }));
  page.node.lookup(PDFName.of("Annots"), PDFArray).push(widgetRef);
  const form = catalog.lookup(PDFName.of("AcroForm"), PDFDict);
  form.lookup(PDFName.of("Fields"), PDFArray).push(widgetRef);
  form.set(PDFName.of("SigFlags"), PDFNumber.of(3));
  catalog.set(PDFName.of("Perms"), context.obj({ DocMDP: signatureRef }));
}

export async function certify(bytes, { p12, passphrase } = {}) {
  const file = p12 || process.env.REPORT_SIGNER_P12 || ensureTestSigner();
  const signer = new P12Signer(fs.readFileSync(file), { passphrase: passphrase ?? process.env.REPORT_SIGNER_PASSPHRASE ?? TEST_SIGNER_PASSPHRASE });
  return signpdf.sign(Buffer.from(bytes), signer, FIXED_SIGNING_TIME());
}

// The signing time comes from the clock unless REPORT_SIGNING_TIME sets it, which makes a build reproducible.
function FIXED_SIGNING_TIME() { return process.env.REPORT_SIGNING_TIME ? new Date(process.env.REPORT_SIGNING_TIME) : new Date(); }

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [src, dst] = process.argv.slice(2);
  if (!src || !dst) throw new Error("usage: node scripts/certify.mjs in.pdf out.pdf");
  fs.writeFileSync(dst, await certify(fs.readFileSync(src)));
  console.log("certified " + path.relative(process.cwd(), dst));
}
