// Shared PDF building blocks: the proof bundle, the Verify proof button script, and the document-level verifier script.
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { PDFArray, PDFDict, PDFName, PDFString } from "pdf-lib";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const fixture = (n) => fs.readFileSync(path.join(root, "fixtures", n));

export const ATTACHMENT_NAME = "zkpassport-proof.bin";
export const PUBLIC_INPUT_NAMES = ["innerKeyHash", "policyId", "nonce", "dataCommitment", "scope", "nullifier", "over18"];
export const CIRCUIT_LABEL = "zkPassport outer proof (test circuit)";
export const BUTTON_NAME = "zkpv.verify";

// The script of the "Verify checks" button (step 1). It runs the verifier that the PDF carries. It never shows a result itself.
export const BUTTON_SCRIPT = [
  'if (typeof zkpvEmbeddedVerify === "function") {',
  '  zkpvEmbeddedVerify(this, false);',
  '} else {',
  '  app.alert({ cTitle: "zkPassport proof check", nIcon: 1, cMsg: "The verifier could not run, so this proof is not checked.\\n\\n" +',
  '    "Make sure that JavaScript is on in Acrobat (Preferences > JavaScript > Enable Acrobat JavaScript), then open this PDF again." });',
  '}',
].join("\n");

// The script of the "Verify user" button (step 2): decrypts the holder's identity with the details the reader types (src/80-embedded.js).
export const UNSEAL_BUTTON_NAME = "zkpv.unseal";
export const UNSEAL_BUTTON_SCRIPT = [
  'if (typeof zkpvEmbeddedVerify === "function" && typeof zkpvEmbeddedVerify.unseal === "function") {',
  '  zkpvEmbeddedVerify.unseal(this);',
  '} else {',
  '  app.alert({ cTitle: "Verify user", nIcon: 1, cMsg: "The verifier could not run. Make sure that JavaScript is on in Acrobat, then open this PDF again." });',
  '}',
].join("\n");

// Document actions (catalog /AA): before the PDF is saved, printed or closed, the decrypted holder details go back to "Encrypted",
// so no saved or printed copy holds them.
export const RESEAL_SCRIPT = 'if (typeof zkpvEmbeddedVerify === "function" && typeof zkpvEmbeddedVerify.reseal === "function") zkpvEmbeddedVerify.reseal(this);';
export function addResealActions(pdf) {
  const act = () => pdf.context.obj({ Type: "Action", S: "JavaScript", JS: PDFString.of(RESEAL_SCRIPT) });
  pdf.catalog.set(PDFName.of("AA"), pdf.context.obj({ WS: act(), WP: act(), WC: act() }));
}

// Document-level scripts. Acrobat runs them when the PDF opens. The verifier script only defines zkpvEmbeddedVerify:
// nothing is checked until the person presses Verify checks.
export const EMBEDDED_JS_NAMES = ["zkpv-1-verifier"];

export function addDocumentScripts(pdf, scripts) {
  const { context, catalog } = pdf;
  let names = catalog.lookupMaybe(PDFName.of("Names"), PDFDict);
  if (!names) { names = context.obj({}); catalog.set(PDFName.of("Names"), names); }
  const tree = context.obj({ Names: [] });
  names.set(PDFName.of("JavaScript"), tree);
  const arr = tree.lookup(PDFName.of("Names"), PDFArray);
  for (const [name, code] of scripts) {
    const stream = context.register(context.flateStream(code));
    arr.push(PDFString.of(name));
    arr.push(context.register(context.obj({ Type: "Action", S: "JavaScript", JS: stream })));
  }
}

export function embeddedVerifierSource() {
  return fs.readFileSync(path.join(root, "dist", "zkpassport-verifier-embedded.js"), "utf8");
}

// Bundle v1: "ZKPP" | version 1 | vk hash (32) | u16 BE length | public inputs | u16 BE length | proof.
export function buildBundle(vkHash, publicInputs, proof, version = 1) {
  if (vkHash.length !== 32) throw new Error("vk hash must be 32 bytes");
  if (publicInputs.length > 0xffff || proof.length > 0xffff) throw new Error("bundle part too long for a u16 length");
  const out = Buffer.alloc(4 + 1 + 32 + 2 + publicInputs.length + 2 + proof.length);
  let p = 0;
  out.write("ZKPP", p, "latin1"); p += 4;
  out[p++] = version;
  Buffer.from(vkHash).copy(out, p); p += 32;
  out.writeUInt16BE(publicInputs.length, p); p += 2;
  Buffer.from(publicInputs).copy(out, p); p += publicInputs.length;
  out.writeUInt16BE(proof.length, p); p += 2;
  Buffer.from(proof).copy(out, p);
  return out;
}

export function fixtureParts() {
  return { vkHash: fixture("vk_hash.bin"), publicInputs: fixture("public_inputs.bin"), proof: fixture("proof.bin") };
}

// The byte offset in the proof that the tampered sample flips (bit 0).
export function tamperOffset(proofLength) { return Math.floor(proofLength / 2); }

export function tamperedProof(proof) {
  const p = Buffer.from(proof);
  p[tamperOffset(p.length)] ^= 0x01;
  return p;
}

export const STATUS_INITIAL = "Not checked yet. Press Verify checks to check this certificate in Adobe Acrobat or Acrobat Reader.";
