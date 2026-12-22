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
const W = 595, H = 842, M = 48, CW = W - 2 * M;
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
// The header band's guilloche and seal, from the Paper design
const ART = JSON.parse(fs.readFileSync(path.join(root, "docs", "design", "band-art.json"), "utf8"));
const NAVY = [0.086, 0.133, 0.416], BAND_TEXT = [0.78, 0.812, 0.957], BAND_ACCENT = [0.561, 0.635, 1];
const PANEL = [0.953, 0.961, 0.996], PANEL_LINE = [0.863, 0.886, 0.98], LABEL = [0.4, 0.439, 0.522], CREAM = [1, 0.98, 0.922], CREAM_LINE = [0.996, 0.784, 0.294];
const BAND_X = 24, BAND_W = W - 48, BAND_TOP = 24;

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
    label: (text, x, baseline) => p.text(text.toUpperCase(), x, baseline, "Inter-SemiBold", 6.5, LABEL, { spacing: 0.65 }),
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
    // Artwork paths drawn from the top-left corner (x, top)
    art: (description, x, top, width, height, paths, scale = 1, section = "Art") =>
      elements.push({ kind: "image-free vector", section, description, x, y: H - top - height, width, height, drawAt: { x, y: H - top, scale }, paths }),
    // A numbered step badge: a filled circle with its number
    badge: (n, cx, cy, d, fill, color, size) => {
      p.circle(cx, cy, d / 2, { fill });
      p.text(String(n), cx, cy + (0.727 * size) / 2, "Inter-SemiBold", size, color, { align: "center" });
    },
    lock: (x, top, color) => p.art("Lock icon", x, top, 8, 10, [
      { d: "M1.5 4.6H6.5C7.1 4.6 7.5 5 7.5 5.6V8.5C7.5 9.1 7.1 9.5 6.5 9.5H1.5C0.9 9.5 0.5 9.1 0.5 8.5V5.6C0.5 5 0.9 4.6 1.5 4.6Z", borderColor: color, borderWidth: 1, borderLineCap: "round", color: null },
      { d: "M2.2 4.6V3.1C2.2 1.5 3 0.5 4 0.5C5 0.5 5.8 1.5 5.8 3.1V4.6", borderColor: color, borderWidth: 1, borderLineCap: "round", color: null }]),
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

// The navy header band with its guilloche and rosette, the brand and the TEST TEMPLATE pill
function band(p, height, guilloche) {
  p.rect(BAND_X, BAND_TOP, BAND_W, height, { fill: NAVY, radius: 18 });
  p.art("Guilloche pattern", BAND_X, BAND_TOP, BAND_W, height, guilloche.paths, 1, "Header band");
  // The seal's rings and rosette, large and faint, bleeding off the band's right edge (clipped to the band like the guilloche)
  const size = (220 * height) / 116, sc = size / ART.seal.size, cx = BAND_X + BAND_W - (45 * height) / 116, cy = BAND_TOP + height / 2;
  const faint = (q, k) => ({ ...q, borderOpacity: Math.round(q.borderOpacity * k * 1000) / 1000 });
  p.elements.push({ kind: "image-free vector", section: "Header band", description: "Guilloche rosette", x: BAND_X, y: H - BAND_TOP - height, width: BAND_W, height,
    drawAt: { x: cx - (ART.seal.size / 2) * sc, y: H - (cy - (ART.seal.size / 2) * sc), scale: Math.round(sc * 1000) / 1000 },
    paths: [0, 2, 4, 5, 6].map((i) => faint(ART.seal.paths[i], i === 0 || i === 2 ? 0.35 : 0.42)) });
  p.circle(M + 7, BAND_TOP + 33.5, 6.4, { stroke: BAND_ACCENT, width: 2 });
  p.circle(M + 7, BAND_TOP + 33.5, 1.9, { fill: BAND_ACCENT });
  const w = p.text("ZKPassport", M + 20, BAND_TOP + 39, "Inter-Bold", 17, WHITE, { spacing: -0.4 });
  const tw = widthOf("TEST TEMPLATE", "Inter-Bold", 6.5) + 13 * 0.78 + 22, tx = M + 20 + w + 14;
  p.rect(tx, BAND_TOP + 24, tw, 18, { fill: CREAM, border: { color: CREAM_LINE, width: 0.75 }, radius: 9 });
  p.text("TEST TEMPLATE", tx + tw / 2, BAND_TOP + 35.6, "Inter-Bold", 6.5, WARN, { align: "center", spacing: 0.78 });
}

// A section label and the rounded panel under it; returns the panel's top
function panel(p, labelText, top, height) {
  p.label(labelText, M, top);
  p.rect(M, top + 6, CW, height, { fill: PANEL, border: { color: PANEL_LINE, width: 0.75 }, radius: 14 });
  return top + 6;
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
  const BH = 112;
  band(p, BH, ART.guilloche);
  p.text("Identity certificate", M, BAND_TOP + 74, "Inter-SemiBold", 28, WHITE, { spacing: -0.84 });
  p.text("Proven on the holder's phone. Their identity document never left it.", M, BAND_TOP + 94, "Inter-Regular", 10, BAND_TEXT);

  // Certificate details: three rows of labelled values
  const cols = [M, M + 150, M + 292, M + 412], rowTop = BAND_TOP + BH + 29;
  const meta = [
    [["Requested by", "zkpd.requesterName", "Inter-SemiBold", 140], ["Website", "zkp.website", "Inter-Medium", 134], ["Date of check", "zkpd.checkDateText", "Inter-Medium", 112], ["Scope", "zkp.subscope", "Inter-Medium", 89]],
    [["Purpose", "zkpd.purpose", "Inter-Medium", 286, 0], ["Bound to", "zkp.boundData", "Inter-SemiBold", 112, 2], ["Certificate reference", "zkpd.reference", "JetBrainsMono-Regular", 89, 3]],
    [["How the document was checked", "zkp.method", "Inter-Medium", CW, 0]],
  ];
  meta.forEach((row, r) => row.forEach(([label, name, f, width, col], i) => {
    const x = cols[col === undefined ? i : col], top = rowTop + r * 32;
    p.label(label, x, top);
    p.field(name, x - 2, top + 3, width, 16, f, f === "JetBrainsMono-Regular" ? 8.5 : 10);
  }));

  // Step 1: Verify checks
  const vt = panel(p, "Verification result", rowTop + 2 * 32 + 39, 70);
  for (const [key, [state, text, look]] of Object.entries(HEAD)) {
    p.state("zkpv.head" + key, "headline", state, key === "None", text, M + 14, vt + 12, 330, 22, "Inter-SemiBold", 13, look);
  }
  p.field("zkpv.status", M + 14, vt + 36, 336, 28, "Inter-Regular", 8.5, INK2,
    { multiline: true, valueInFile: "Press Verify checks to check this certificate in Adobe Acrobat or Acrobat Reader." });
  const bw = 128, bh = 44, bx = W - M - 12 - bw, bt = vt + (70 - bh) / 2;
  p.rect(bx, bt, bw, bh, { fill: IND, radius: 10 });
  const vw = widthOf("Verify checks", "Inter-SemiBold", 11.5), vx = bx + (bw - (14 + 7 + vw)) / 2;
  p.badge(1, vx + 7, bt + bh / 2, 14, WHITE, IND, 8.5);
  p.text("Verify checks", vx + 21, bt + bh / 2 + (0.727 * 11.5) / 2, "Inter-SemiBold", 11.5, WHITE);
  p.button("zkpv.verify", bx, bt, bw, bh);
  const rely = vt + 70 + 16;
  p.icon("Button icon", M, rely - 9.5, INK2);
  p.text("Rely on this result only if Acrobat shows that a signer you trust certified this document.", M + 17, rely, "Inter-Regular", 8, INK2);

  // Step 2: Verify user. The holder's details are encrypted; the button decrypts them with the details the reader types.
  const ut = panel(p, "User verification", rely + 20, 104);
  const USER = {
    None: ["none", "Does this certificate belong to this user?", { text: INK, icon: "lock" }, { iconColor: NONE }],
    Busy: ["busy", "Checking the user's details…", { text: IND, icon: "spinner" }, {}],
    Ok: ["ok", "This certificate belongs to this user", { text: OK, icon: "check" }, {}],
  };
  for (const [key, [state, text, look, extra]] of Object.entries(USER)) {
    p.state("zkpv.user" + key, "headline", state, key === "None", text, M + 14, ut + 12, 330, 22, "Inter-SemiBold", 13, look, extra);
  }
  p.field("zkpv.userStatus", M + 14, ut + 36, 336, 22, "Inter-Regular", 8.5, INK2,
    { multiline: true, valueInFile: "The holder's details are encrypted. Verify user asks for the name, date of birth and document number, and checks them against the proof." });
  const ubh = 40, ubt = ut + 12 + (46 - ubh) / 2;
  p.rect(bx, ubt, bw, ubh, { fill: WHITE, border: { color: IND, width: 1 }, radius: 10 });
  const uw = widthOf("Verify user", "Inter-SemiBold", 11.5), ux = bx + (bw - (14 + 6 + 8 + 5 + uw)) / 2;
  p.badge(2, ux + 7, ubt + ubh / 2, 14, IND, WHITE, 8.5);
  p.lock(ux + 20, ubt + ubh / 2 - 5, IND);
  p.text("Verify user", ux + 33, ubt + ubh / 2 + (0.727 * 11.5) / 2, "Inter-SemiBold", 11.5, IND);
  p.button("zkpv.unseal", bx, ubt, bw, ubh);
  p.line(M + 14, W - M - 14, ut + 64, PANEL_LINE);
  columns(p, ut + 69, [["Name", "zkp.holderName", 172], ["Date of birth", "zkp.birthDate", 104], ["Document number", "zkp.documentNumber", 118], ["Nationality", "zkp.nationality", 77]]);

  // Last on the page, so that a proof with few statements leaves its empty space at the bottom
  const ct = ut + 104 + 16, rowH = 30, tileH = 28, pillW = 92;
  p.label("What the proof states", M, ct);
  p.label("Result", W - M - 8 - pillW, ct);
  for (let i = 0; i < CLAIMS; i++) {
    const top = ct + 6 + i * rowH, n = i + 1;
    for (const [prefix, state, text, look] of PILL) {
      p.state(prefix + ".claim" + n, "tile", state, false, text, M, top, CW, tileH, "Inter-SemiBold", 8, look, { pillWidth: pillW, background: FOG });
    }
    for (const [kind, description] of Object.entries(ROW_ICONS)) {
      const icon = ICONS[description];
      p.elements.push({ kind: "state art", name: "zkpi" + kind + ".claim" + n, style: "icon", state: kind, on: false, text: "", x: M + 7, y: H - (top + 3) - 22, width: 22, height: 22,
        font: "Inter-SemiBold", fontSize: 8, iconColor: IND, iconWidth: icon.width, iconHeight: icon.height, paths: icon.paths });
    }
    p.field("zkp.claim" + n, M + 36, top + 1.5, CW - 36 - pillW - 16, 15, "Inter-SemiBold", 9.5);
    p.field("zkp.claim" + n + "Note", M + 36, top + 13.5, CW - 36 - pillW - 16, 13, "Inter-Regular", 7.5, INK2);
  }
  if (ct + 6 + CLAIMS * rowH > H - 50) throw new Error("the statement rows run into the footer");
  footer(p, "Page 1 of " + PAGES);
});

const VALUES = [["Certificate registry root", "zkp.certificateRoot"], ["Circuit registry root", "zkp.circuitRoot"],
  ["Website hash (scope)", "zkp.scopeHash"], ["Scope hash (subscope)", "zkp.subscopeHash"], ["Check date", "zkp.checkDate"],
  ["Sanctions list root", "zkp.sanctionsRoot"], ["Verification method", "zkp.verificationMethod"], ["Unique identifier", "zkp.nullifier"],
  ["Identifier type", "zkp.nullifierType"]];

const pageTwo = page((p) => {
  band(p, 92, ART.guillocheShort);
  p.text("Proof data", M, BAND_TOP + 66, "Inter-SemiBold", 22, WHITE, { spacing: -0.5 });
  p.text("Everything on page 1 is read from the values below. The proof binds them together: change one and it no longer verifies.", M, BAND_TOP + 92 + 24, "Inter-Regular", 8.5, INK2);
  let top = BAND_TOP + 92 + 46;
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
  title: "zkPassport identity certificate", generatedBy: "scripts/make-design-spec.mjs", units: "PDF points, origin bottom left",
  page: { size: [W, H] }, radii: { band: 18 }, pages: [pageOne, pageTwo],
};
const out = path.join(root, "docs", "design", "zkpassport-report-spec.json");
fs.writeFileSync(out, JSON.stringify(spec) + "\n");
console.log("wrote " + path.relative(root, out) + " (" + spec.pages.map((q) => q.elements.length).join(" + ") + " elements)");
