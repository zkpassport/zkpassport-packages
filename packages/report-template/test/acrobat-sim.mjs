// Acrobat Doc and Field objects built from real PDF files (fields and embedded files are read with pdf-lib), for running
// the embedded verifier in Node, and a stand-in verifier core for unit tests.
import fs from "fs";
import path from "path";
import zlib from "zlib";
import { PDFDocument, PDFName, PDFDict, PDFArray, PDFRawStream, PDFStream } from "pdf-lib";

function toHex(buf) { return Buffer.from(buf).toString("hex"); }

function decodeStream(stream) {
  const dict = stream.dict;
  let filters = dict.lookup(PDFName.of("Filter"));
  const list = !filters ? [] : filters instanceof PDFArray ? filters.asArray().map((f) => f.toString()) : [filters.toString()];
  let data = Buffer.from(stream instanceof PDFRawStream ? stream.contents : stream.getContents());
  for (const f of list) {
    if (f === "/FlateDecode") data = zlib.inflateSync(data);
    else throw new Error("acrobat-sim: unsupported stream filter " + f);
  }
  return data;
}

function decodeText(obj) {
  if (!obj) return undefined;
  if (typeof obj.decodeText === "function") return obj.decodeText();
  return obj.toString();
}

function walkNameTree(node, out) {
  const names = node.lookup(PDFName.of("Names"));
  if (names instanceof PDFArray) {
    for (let i = 0; i + 1 < names.size(); i += 2) out.push([decodeText(names.lookup(i)), names.lookup(i + 1)]);
  }
  const kids = node.lookup(PDFName.of("Kids"));
  if (kids instanceof PDFArray) for (let i = 0; i < kids.size(); i++) walkNameTree(kids.lookup(i, PDFDict), out);
}

// Reads the /EmbeddedFiles name tree. Returns [{ name, path, data, mime, description }].
export function readEmbeddedFiles(pdf) {
  const namesDict = pdf.catalog.lookupMaybe(PDFName.of("Names"), PDFDict);
  if (!namesDict) return [];
  const ef = namesDict.lookupMaybe(PDFName.of("EmbeddedFiles"), PDFDict);
  if (!ef) return [];
  const entries = [];
  walkNameTree(ef, entries);
  return entries.map(([name, spec]) => {
    const efDict = spec.lookup(PDFName.of("EF"), PDFDict);
    const stream = efDict.lookup(PDFName.of("F")) || efDict.lookup(PDFName.of("UF"));
    if (!(stream instanceof PDFStream)) throw new Error("acrobat-sim: embedded file " + name + " has no stream");
    const subtype = stream.dict.lookup(PDFName.of("Subtype"));
    return {
      name,
      path: decodeText(spec.lookup(PDFName.of("UF"))) || decodeText(spec.lookup(PDFName.of("F"))) || name,
      description: decodeText(spec.lookup(PDFName.of("Desc"))) || "",
      mime: subtype ? subtype.decodeText() : "",
      data: decodeStream(stream),
    };
  });
}

// A ReadStream: read(n) returns the next n bytes as hex, and "" at the end.
export function makeReadStream(bytes, stats) {
  let pos = 0;
  return {
    read(n) {
      if (stats) stats.reads++;
      if (typeof n !== "number" || n <= 0) throw new Error("acrobat-sim: read needs a positive byte count");
      const s = toHex(bytes.subarray(pos, pos + n));
      pos += n;
      return s;
    },
  };
}

// A Doc object for a list of attachments.
export function makeDoc({ path: docPath, files = [], numPages = 1, fields = {} }) {
  const stats = { getDataObjectContents: 0, reads: 0 };
  const fieldObjs = {};
  for (const [name, f] of Object.entries(fields)) {
    const o = { name, type: f.type || "text", readonly: !!f.readonly, fillColor: f.fillColor || ["T"], textColor: ["G", 0] };
    // Like Acrobat, Field.value turns text that looks like a number into a Number (so long digit strings lose
    // precision); Field.valueAsString keeps the exact text.
    let raw = f.value;
    Object.defineProperty(o, "value", {
      enumerable: true,
      get() { return o.type === "text" && /^\s*-?\d+(\.\d+)?\s*$/.test(String(raw)) ? Number(raw) : raw; },
      set(v) { raw = v; },
    });
    Object.defineProperty(o, "valueAsString", { enumerable: true, get() { return String(raw); } });
    if (o.type === "checkbox") o.checkThisBox = function (i, on) { raw = on ? "Yes" : "Off"; };
    fieldObjs[name] = o;
  }
  const doc = {
    dirty: false,
    _fields: fieldObjs,
    getField(name) { return fieldObjs[name] || null; },
    path: docPath,
    documentFileName: docPath.split("/").pop(),
    numPages,
    disclosed: false,
    _stats: stats,
    get dataObjects() {
      return files.map((f) => ({
        name: f.name, path: f.path || f.name, size: f.data.length, MIMEType: f.mime || "",
        description: f.description || "", creationDate: new Date(0), modDate: new Date(0),
      }));
    },
    getDataObjectContents(name) {
      stats.getDataObjectContents++;
      const f = files.find((x) => x.name === name);
      if (!f) throw new Error("TypeError: Invalid argument type. Doc.getDataObjectContents: no data object named " + name);
      return makeReadStream(Buffer.from(f.data), stats);
    },
  };
  return doc;
}

export async function docFromPdf(file, { docPath } = {}) {
  const bytes = fs.readFileSync(file);
  const pdf = await PDFDocument.load(bytes, { updateMetadata: false });
  const files = readEmbeddedFiles(pdf);
  const fields = {};
  for (const f of pdf.getForm().getFields()) {
    let fillColor = ["T"];
    try {
      const bg = f.acroField.getWidgets()[0].getAppearanceCharacteristics()?.getBackgroundColor();
      if (bg && bg.length === 3) fillColor = ["RGB", ...bg]; else if (bg && bg.length === 1) fillColor = ["G", bg[0]];
    } catch (e) { }
    if (typeof f.getText === "function") fields[f.getName()] = { value: f.getText() || "", readonly: f.isReadOnly(), fillColor };
    else if (typeof f.isChecked === "function") fields[f.getName()] = { type: "checkbox", value: f.isChecked() ? "Yes" : "Off", readonly: f.isReadOnly(), fillColor };
  }
  return makeDoc({ path: docPath || "/" + path.resolve(file).replace(/^\/+/, ""), files, numPages: pdf.getPageCount(), fields });
}

// A stand-in for the verifier core (ZKPV.honk, ZKPV.vkHash, ZKPV.VKS) for tests that must not depend on it.
// honk.verify accepts only the exact fixture vk, proof and public inputs. vkHash is keccak256(vk) mod r,
// computed with @noble/hashes. control.throwNext makes the next verify call throw.
export async function makeStubVerifier() {
  const { keccak_256 } = await import("@noble/hashes/sha3.js");
  const { fixtures } = await import("./load.mjs");
  const { CIRCUIT_LABEL, PUBLIC_INPUT_NAMES } = await import("../scripts/make-sample-pdfs.mjs");
  const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const vk = fixtures("vk.bin"), proof = fixtures("proof.bin"), pi = fixtures("public_inputs.bin");
  const eq = (a, b) => { if (a.length !== b.length) return false; for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false; return true; };
  const control = { calls: [], throwNext: false };
  const honk = {
    verify(vkB, proofB, piB) {
      control.calls.push({ vk: vkB.length, proof: proofB.length, pi: piB.length });
      if (control.throwNext) { control.throwNext = false; throw new Error("stub verifier exploded"); }
      return eq(vkB, vk) && eq(proofB, proof) && eq(piB, pi) ? { ok: true, reason: "ok" } : { ok: false, reason: "stub: bytes differ from the fixture proof" };
    },
  };
  const vkHash = (bytes) => {
    const h = BigInt("0x" + Buffer.from(keccak_256(Uint8Array.from(bytes))).toString("hex")) % R;
    return "0x" + h.toString(16).padStart(64, "0");
  };
  const VKS = [{ hash: "0x" + fixtures("vk_hash.bin").toString("hex"), label: CIRCUIT_LABEL, vk: vk.toString("hex"), publicInputNames: PUBLIC_INPUT_NAMES.slice() }];
  return { stubs: { honk, vkHash, VKS }, control };
}
