// Writes docs/design/zkpassport-report-spec.json, the page design that scripts/make-template.mjs builds the report template
// from: a white page with indigo accents and rounded cards, in the style of zkPassport's verifiable certificate. The design
// is code, so a change to a row or a wording is one edit here. Positions are given from the top of the page and converted
// to PDF coordinates. The icons are stroke paths in docs/design/icons.json.
// Usage: node scripts/make-design-spec.mjs
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import fontkit from "@pdf-lib/fontkit";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const W = 595, H = 842, M = 46, CW = W - 2 * M;
const hex = (h) => [1, 3, 5].map((i) => Math.round((parseInt(h.slice(i, i + 2), 16) / 255) * 1000) / 1000);
const tint = (c, a) => c.map((v) => Math.round((1 - (1 - v) * a) * 1000) / 1000);
const INK = hex("#1d1e21"), INK2 = tint(INK, 0.68), INK3 = tint(INK, 0.52), LINE = hex("#e8e8eb"), FOG = hex("#f6f6f8");
const IND = hex("#3346d3"), SOFT = hex("#eceefb"), SOFTLINE = hex("#d9ddfb"), WHITE = [1, 1, 1];
const OK = hex("#16794a"), OKSOFT = hex("#e3f3ea"), WARN = hex("#a25b00"), WARNSOFT = hex("#fdf1dc"), WARNLINE = hex("#f3d9a6");
const BAD = hex("#b4231f"), BADSOFT = hex("#fdebea"), NONE = hex("#667085"), NONESOFT = hex("#f0f1f4");

const fonts = {};
const font = (name) => (fonts[name] ||= fontkit.create(fs.readFileSync(path.join(root, "assets", "fonts", name + ".ttf"))));
const widthOf = (text, name, size) => (font(name).layout(text).advanceWidth / font(name).unitsPerEm) * size;

const ICONS = JSON.parse(fs.readFileSync(path.join(root, "docs", "design", "icons.json"), "utf8"));

function page(build) {
  const elements = [];
  const p = {
    rect: (x, top, width, height, { fill = null, border = null, radius = 0 } = {}) =>
      elements.push({ kind: "rect", x, y: H - top - height, width, height, cornerRadius: radius, fill, border }),
    line: (x1, x2, top, color = LINE, thickness = 0.75) =>
      elements.push({ kind: "line", start: { x: x1, y: H - top }, end: { x: x2, y: H - top }, thickness, color }),
    // One line of text; align is left, right or center about x
    text: (text, x, baseline, name, size, color, { align = "left", spacing = 0 } = {}) => {
      const w = widthOf(text, name, size) + spacing * text.length;
      const left = align === "right" ? x - w : align === "center" ? x - w / 2 : x;
      elements.push({ kind: "static text", font: name, fontSize: size, charSpacing: spacing, color, lines: [{ text, x: left, baselineY: H - baseline }] });
      return w;
    },
    label: (text, x, baseline) => p.text(text.toUpperCase(), x, baseline, "Inter-SemiBold", 6.5, INK3, { spacing: 0.5 }),
    field: (name, x, top, width, height, fontName, size, color = INK, extra = {}) =>
      elements.push({ kind: "text field", name, x, y: H - top - height, width, height, font: fontName, fontSize: size, textColor: color, multiline: false, ...extra }),
    state: (name, style, state, on, text, x, top, width, height, fontName, size, look, extra = {}) =>
      elements.push({ kind: "state art", name, style, state, on, text, x, y: H - top - height, width, height, font: fontName, fontSize: size,
        textColor: look.text, fill: look.fill ?? null, icon: look.icon, iconColor: look.text, cornerRadius: height / 2, ...extra }),
    button: (name, x, top, width, height) => elements.push({ kind: "push button", name, x, y: H - top - height, width, height }),
    // An icon of docs/design/icons.json, its top-left corner at (x, top)
    icon: (description, x, top, color) => {
      const e = ICONS[description];
      elements.push({ kind: "image-free vector", section: "Icon", description, x, y: H - top - e.height, width: e.width, height: e.height,
        drawAt: { x, y: H - top, scale: 1 }, paths: e.paths.map((q) => ({ ...q, borderColor: color || q.borderColor })) });
    },
    circle: (cx, cy, r, { fill, stroke, width } = {}) => {
      const d = "M " + -r + " 0 A " + r + " " + r + " 0 1 0 " + r + " 0 A " + r + " " + r + " 0 1 0 " + -r + " 0 Z";
      elements.push({ kind: "image-free vector", section: "Mark", description: "circle", x: cx - r, y: H - cy - r, width: 2 * r, height: 2 * r,
        drawAt: { x: cx, y: H - cy, scale: 1 }, paths: [fill ? { d, color: fill } : { d, color: null, borderColor: stroke, borderWidth: width }] });
    },
  };
  p.elements = elements;
  build(p);
  return { elements };
}

function header(p, subtitle) {
  p.circle(M + 8, 56, 7.2, { stroke: IND, width: 2.2 });
  p.circle(M + 8, 56, 2.1, { fill: IND });
  const w = p.text("ZKPassport", M + 22, 61, "Inter-Bold", 14, INK);
  p.rect(M + 22 + w + 9, 49, 0.75, 14, { fill: LINE });
  p.text(subtitle, M + 22 + w + 18, 60, "Inter-Regular", 9, INK3);
  p.line(M, W - M, 78);
}

function footer(p, left) {
  p.line(M, W - M, H - 46);
  const text = "Verify with Adobe Acrobat Reader", w = widthOf(text, "Inter-SemiBold", 8.5) + 34;
  p.rect(M, H - 38, w, 20, { fill: IND, radius: 10 });
  p.icon("Button icon", M + 10, H - 35);
  p.text(text, M + 26, H - 25, "Inter-SemiBold", 8.5, WHITE);
  p.text("Other viewers cannot confirm who made this PDF.", M + w + 10, H - 25, "Inter-Regular", 7.5, INK3);
  p.text(left + "  ·  Test template", W - M, H - 25, "Inter-Regular", 7.5, INK3, { align: "right" });
}

const HEAD = {
  None: ["none", "Not checked yet", { text: INK, icon: "clock" }],
  Busy: ["busy", "Checking the proof…", { text: IND, icon: "spinner" }],
  Ok: ["ok", "Valid", { text: OK, icon: "check" }],
  Warn: ["warn", "The proof checks out, but not confirmed here", { text: WARN, icon: "alert" }],
  Bad: ["bad", "Not valid", { text: BAD, icon: "cross" }],
};
// A statement row is a tile with its result pill. The SDK turns on the Not checked tile of each row it fills, and the
// icon that fits the statement; the verifier swaps the tile when the proof is checked. A row without a statement stays empty.
const ROW_ICONS = { age: "Icon over18", document: "Icon documentValid", globe: "Icon nationality", shield: "Icon notSanctioned", face: "Icon livenessPassed" };
const PILL = [
  ["zkpc", "none", "Not checked", { text: NONE, fill: WHITE, icon: "clock" }],
  ["zkpcok", "ok", "Proven", { text: OK, fill: OKSOFT, icon: "check" }],
  ["zkpcbad", "bad", "Does not match", { text: BAD, fill: BADSOFT, icon: "cross" }],
  ["zkpcno", "no", "Not verified", { text: BAD, fill: BADSOFT, icon: "cross" }],
];
const CLAIMS = 9, COMMITMENTS = 11, PAGES = 2;

function card(p, top, height, label) {
  p.rect(M, top, CW, height, { fill: FOG, radius: 11 });
  p.label(label, M + 14, top + 19);
}

// Labelled fields side by side: [label, field name, width, font]
function columns(p, top, cols, size = 10) {
  let x = M + 14;
  for (const [label, name, width, f = "Inter-Medium"] of cols) {
    p.label(label, x, top + 7);
    p.field(name, x - 2, top + 10, width - 6, 16, f, f === "JetBrainsMono-Regular" ? 7.5 : size);
    x += width;
  }
}

const pageOne = page((p) => {
  header(p, "Identity check report");
  p.label("Report", W - M - 118, 53);
  p.field("zkpd.reference", W - M - 120, 55, 120, 14, "JetBrainsMono-Regular", 8.5);

  [56, 43, 30, 17].forEach((r, i) => p.circle(W - M - 62, 146, r, { stroke: tint(IND, 0.08 + i * 0.05), width: 1.4 + i * 0.7 }));
  p.circle(W - M - 62, 146, 6, { fill: tint(IND, 0.25) });

  p.text("Verified by zero-knowledge proof", M, 108, "Inter-Bold", 8.5, IND);
  p.text("Identity check report", M, 143, "Inter-Bold", 30, INK, { spacing: -0.6 });
  p.text("Proven on the holder's phone. Their identity document never left it.", M, 162, "Inter-Regular", 10, INK2);
  const tw = widthOf("TEST TEMPLATE", "Inter-Bold", 6.5) + 13 * 0.7 + 20;
  p.rect(M, 173, tw, 18, { fill: WARNSOFT, border: { color: WARNLINE, width: 0.6 }, radius: 9 });
  p.text("TEST TEMPLATE", M + 10, 184.6, "Inter-Bold", 6.5, WARN, { spacing: 0.7 });

  const cols = [M, M + 150, M + 292, M + 412];
  const meta = [["Requested by", "zkpd.requesterName", "Inter-SemiBold", 140], ["Website", "zkp.website", "Inter-Medium", 134],
    ["Date of check", "zkpd.checkDateText", "Inter-Medium", 112], ["Scope", "zkp.subscope", "Inter-Medium", 91]];
  meta.forEach(([label, name, f, width], i) => {
    p.label(label, cols[i], 209);
    p.field(name, cols[i] - 2, 212, width, 16, f, 10);
  });
  p.label("Purpose", M, 238);
  p.field("zkpd.purpose", M - 2, 241, 286, 16, "Inter-Medium", 10);
  p.label("Bound to", cols[2], 238);
  p.field("zkp.boundData", cols[2] - 2, 241, CW - 292, 16, "Inter-SemiBold", 10);

  const vt = 262;
  p.rect(M, vt, CW, 80, { fill: SOFT, border: { color: SOFTLINE, width: 0.75 }, radius: 11 });
  for (const [key, [state, text, look]] of Object.entries(HEAD)) {
    p.state("zkpv.head" + key, "headline", state, key === "None", text, M + 16, vt + 14, 330, 22, "Inter-SemiBold", 13, look);
  }
  p.field("zkpv.status", M + 14, vt + 40, 336, 30, "Inter-Regular", 8.5, INK2,
    { multiline: true, valueInFile: "Press Verify proof to check this report in Adobe Acrobat or Acrobat Reader." });
  const bx = W - M - 16 - 136, bt = vt + 18;
  p.rect(bx, bt, 136, 44, { fill: IND, radius: 10 });
  const label = widthOf("Verify proof", "Inter-SemiBold", 11.5);
  p.icon("Button icon", bx + (136 - label - 18) / 2, bt + 15);
  p.text("Verify proof", bx + (136 - label - 18) / 2 + 18, bt + 26, "Inter-SemiBold", 11.5, WHITE);
  p.button("zkpv.verify", bx, bt, 136, 44);

  const ht = vt + 80 + 10;
  card(p, ht, 96, "Holder");
  const uw = 112;
  p.rect(W - M - 14 - uw, ht + 8, uw, 20, { fill: SOFT, border: { color: SOFTLINE, width: 0.6 }, radius: 10 });
  p.text("Open sealed details", W - M - 14 - uw / 2, ht + 21, "Inter-SemiBold", 8, IND, { align: "center" });
  p.button("zkpv.unseal", W - M - 14 - uw, ht + 8, uw, 20);
  columns(p, ht + 28, [["Name", "zkp.holderName", 190], ["Date of birth", "zkp.birthDate", 96], ["Document number", "zkp.documentNumber", 110], ["Nationality", "zkp.nationality", 79]]);
  columns(p, ht + 60, [["How the document was checked", "zkp.method", CW - 28]], 9);

  // Last on the page, so that a proof with few statements leaves its empty space at the bottom
  const ct = ht + 96 + 16, rowH = 33, tileH = 30, pillW = 92;
  p.label("What the proof states", M, ct + 6);
  p.label("Result", W - M - 8 - pillW, ct + 6);
  for (let i = 0; i < CLAIMS; i++) {
    const top = ct + 13 + i * rowH, n = i + 1;
    for (const [prefix, state, text, look] of PILL) {
      p.state(prefix + ".claim" + n, "tile", state, false, text, M, top, CW, tileH, "Inter-SemiBold", 8, look, { pillWidth: pillW, background: FOG });
    }
    for (const [kind, description] of Object.entries(ROW_ICONS)) {
      const icon = ICONS[description];
      p.elements.push({ kind: "state art", name: "zkpi" + kind + ".claim" + n, style: "icon", state: kind, on: false, text: "", x: M + 7, y: H - (top + 4) - 22, width: 22, height: 22,
        font: "Inter-SemiBold", fontSize: 8, iconColor: IND, iconWidth: icon.width, iconHeight: icon.height, paths: icon.paths });
    }
    p.field("zkp.claim" + n, M + 36, top + 2, CW - 36 - pillW - 16, 15, "Inter-SemiBold", 9.5);
    p.field("zkp.claim" + n + "Note", M + 36, top + 14, CW - 36 - pillW - 16, 13, "Inter-Regular", 7.5, INK2);
  }
  footer(p, "Page 1 of " + PAGES);
});

const VALUES = [["Certificate registry root", "zkp.certificateRoot"], ["Circuit registry root", "zkp.circuitRoot"],
  ["Website hash (scope)", "zkp.scopeHash"], ["Scope hash (subscope)", "zkp.subscopeHash"], ["Check date", "zkp.checkDate"],
  ["Sanctions list root", "zkp.sanctionsRoot"], ["Verification method", "zkp.verificationMethod"], ["Unique identifier", "zkp.nullifier"],
  ["Identifier type", "zkp.nullifierType"]];

const pageTwo = page((p) => {
  header(p, "Proof data");
  p.text("What this report rests on", M, 108, "Inter-Bold", 8.5, IND);
  p.text("One proof, its public values and its commitments", M, 135, "Inter-Bold", 19, INK, { spacing: -0.3 });
  p.text("Everything on page 1 is read from the values below. The proof binds them together: change one and it no longer verifies.", M, 153, "Inter-Regular", 8.5, INK2);
  let top = 174;
  const section = (title, note) => {
    p.label(title, M, top);
    if (note) p.text(note, W - M, top, "Inter-Regular", 7, INK3, { align: "right" });
    top += 7;
    p.line(M, W - M, top, INK3, 0.6);
  };
  const row = (labelText, name, h = 19) => {
    if (labelText) p.text(labelText, M, top + 12.5, "Inter-Regular", 8, INK2);
    p.field(name, M + (labelText ? 122 : 0) - 2, top + 2, CW - (labelText ? 122 : 0), 15, "JetBrainsMono-Regular", 7.5);
    top += h;
    p.line(M, W - M, top);
  };
  section("Proof");
  row("Circuit", "zkpd.circuit");
  row("Where it is stored", "zkpd.attachment");
  row("Bound account", "zkp.boundAddress");
  row("Bound chain ID", "zkp.boundChain");
  top += 15;
  section("Public values", "The inputs the proof is verified with");
  for (const [l, name] of VALUES) row(l, name);
  top += 15;
  section("Commitments", "sha256 of each committed record, shifted right 8 bits. The records are stored with the proof.");
  for (let i = 0; i < COMMITMENTS; i++) row(null, "zkp.commitment" + (i + 1), 16);
  top += 15;
  section("Country lists", "The full lists behind any list statement on page 1");
  p.field("zkp.countryLists", M - 2, top + 3, CW, 42, "JetBrainsMono-Regular", 7, INK, { multiline: true });
  p.field("zkpv.bundle", 0, H, 0, 0, "JetBrainsMono-Regular", 1, [0, 0, 0], { hidden: true });
  p.field("zkpv.sealed", 0, H, 0, 0, "JetBrainsMono-Regular", 1, [0, 0, 0], { hidden: true });
  top += 52;
  const notes = [
    ["Certified", ["Rely on a result only if Acrobat shows this PDF as certified by zkPassport."]],
    ["Never stored", ["Results go back to Not checked each time the PDF opens."]],
    ["By hand", ["Call verify(proof, public values) on zkPassport's RootVerifier on Ethereum,", "0x1D000001000EFD9a6371f4d90bB8920D5431c0D8. It must return true."]],
  ];
  p.rect(M, top, CW, 18 + 4 * 13, { fill: SOFT, border: { color: SOFTLINE, width: 0.75 }, radius: 11 });
  let y = top + 20;
  for (const [title, lines] of notes) {
    p.text(title, M + 14, y, "Inter-SemiBold", 8, INK);
    for (const line of lines) { p.text(line, M + 84, y, "Inter-Regular", 8, INK2); y += 13; }
  }
  footer(p, "Page 2 of " + PAGES);
});

const spec = {
  title: "zkPassport identity check report", generatedBy: "scripts/make-design-spec.mjs", units: "PDF points, origin bottom left",
  page: { size: [W, H] }, radii: { band: 0 }, pages: [pageOne, pageTwo],
};
const out = path.join(root, "docs", "design", "zkpassport-report-spec.json");
fs.writeFileSync(out, JSON.stringify(spec) + "\n");
console.log("wrote " + path.relative(root, out) + " (" + spec.pages.map((q) => q.elements.length).join(" + ") + " elements)");
