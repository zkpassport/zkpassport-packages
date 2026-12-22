// Builds the report TEMPLATE from the page design (docs/design/zkpassport-report-spec.json, written by make-design-spec.mjs):
// two A4 pages of static artwork, empty form fields, the embedded verifier and the Verify proof button, with no holder data,
// and a reserved certification signature. scripts/certify.mjs signs it once. The SDK then fills the fields on the holder's
// device as an incremental update (createReport in fill/). Filling form fields is the one change the
// certification allows, so the signature stays valid and zkPassport never receives holder data.
// Static text uses Inter (embedded, subset). Form fields use the standard fonts, because the fill writes simple appearance
// streams and Acrobat rebuilds a field's appearance from its /DA font when the verifier sets a value.
// Usage: node scripts/make-template.mjs [out.pdf] [--editable]
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import fontkit from "@pdf-lib/fontkit";
import {
  LineCapStyle, PDFDocument, PDFHexString, PDFName, StandardFonts, appendBezierCurve, beginText, clip, closePath, drawEllipse,
  drawSvgPath, endPath, endText, lineTo, moveText, moveTo, popGraphicsState, pushGraphicsState, rgb, setCharacterSpacing,
  setFillingColor, setFontAndSize, showText,
} from "pdf-lib";
import { addDefaultResources, makeTransparentButton, mergeWidgets } from "./pdf-widgets.mjs";
import { addCertificationPlaceholder } from "./certify.mjs";
import { BUTTON_NAME, BUTTON_SCRIPT, UNSEAL_BUTTON_NAME, UNSEAL_BUTTON_SCRIPT, EMBEDDED_JS_NAMES, addDocumentScripts, addResealActions, embeddedVerifierSource } from "./make-sample-pdfs.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
export const TEMPLATE_VERSION = "report-template-5";
export const SPEC_FILE = path.join(root, "docs", "design", "zkpassport-report-spec.json");
const FONT_DIR = path.join(root, "assets", "fonts");

// Standard font for each design font, for form fields only.
const FIELD_FONT = {
  "Inter-Regular": StandardFonts.Helvetica, "Inter-Medium": StandardFonts.Helvetica, "Inter-SemiBold": StandardFonts.HelveticaBold,
  "Inter-Bold": StandardFonts.HelveticaBold, "JetBrainsMono-Regular": StandardFonts.Courier,
};

export function loadSpec(file = SPEC_FILE) { return JSON.parse(fs.readFileSync(file, "utf8")); }

// The names of all text fields in the design, in page order.
export function specFieldNames(spec = loadSpec()) {
  return spec.pages.flatMap((p) => p.elements.filter((e) => e.kind === "text field").map((e) => e.name));
}

const K = 0.5523;
function roundedRectPath(w, h, r) {
  const c = r * K;
  return "M " + r + " 0 L " + (w - r) + " 0 C " + (w - r + c) + " 0 " + w + " " + (r - c) + " " + w + " " + r +
    " L " + w + " " + (h - r) + " C " + w + " " + (h - r + c) + " " + (w - r + c) + " " + h + " " + (w - r) + " " + h +
    " L " + r + " " + h + " C " + (r - c) + " " + h + " 0 " + (h - r + c) + " 0 " + (h - r) +
    " L 0 " + r + " C 0 " + (r - c) + " " + (r - c) + " 0 " + r + " 0 Z";
}

// Clip operators for a rounded rectangle in page coordinates (bottom-left corner at x, y).
function roundedClip(x, y, w, h, r) {
  const c = r * K;
  return [
    moveTo(x + r, y), lineTo(x + w - r, y), appendBezierCurve(x + w - r + c, y, x + w, y + r - c, x + w, y + r),
    lineTo(x + w, y + h - r), appendBezierCurve(x + w, y + h - r + c, x + w - r + c, y + h, x + w - r, y + h),
    lineTo(x + r, y + h), appendBezierCurve(x + r - c, y + h, x, y + h - r + c, x, y + h - r),
    lineTo(x, y + r), appendBezierCurve(x, y + r - c, x + r - c, y, x + r, y), closePath(), clip(), endPath(),
  ];
}

const colour = (a) => rgb(a[0], a[1], a[2]);

// Icon strokes, in SVG units around the icon centre (y down).
const ICON = {
  check: "M -2.9 0.1 L -0.9 2.1 L 3 -2",
  cross: "M -2.2 -2.2 L 2.2 2.2 M 2.2 -2.2 L -2.2 2.2",
  alert: "M 0 -2.9 L 0 0.6",
  clock: "M 0 -2.7 L 0 0 L 1.9 1.3",
  lockBody: "M -2.3 -0.4 L 2.3 -0.4 L 2.3 2.9 L -2.3 2.9 Z",
  lockShackle: "M -1.4 -0.4 L -1.4 -1.5 C -1.4 -3.3 1.4 -3.3 1.4 -1.5 L 1.4 -0.4",
};

// The on appearance of a state check box: an optional rounded pill, a round icon and one line of Inter text. The artwork is
// fixed in the certified file, so Acrobat never redraws it with another font; the verifier only turns the box on or off.
function stateArtOperators(e, font, fontKey) {
  const ops = [], h = e.height, pill = e.style === "pill";
  const r = pill ? 6 : 8, cx = pill ? 11 + 4 : r + 0.5, cy = h / 2, s = pill ? 1 : 1.3;
  if (pill && e.fill) ops.push(...drawSvgPath(roundedRectPath(e.width, h, e.cornerRadius), { x: 0, y: h, color: colour(e.fill) }));
  const ic = colour(e.iconColor);
  if (e.icon === "spinner") {
    const faint = rgb(...e.iconColor.map((c, i) => 0.25 * c + 0.75 * [0.953, 0.961, 0.996][i]));
    ops.push(...drawEllipse({ x: cx, y: cy, xScale: r - 1, yScale: r - 1, borderColor: faint, borderWidth: 1.6 }));
    ops.push(...drawSvgPath("M 0 " + -(r - 1) + " A " + (r - 1) + " " + (r - 1) + " 0 0 1 " + (r - 1) + " 0", { x: cx, y: cy, borderColor: ic, borderWidth: 1.6, borderLineCap: LineCapStyle.Round }));
  } else if (e.icon === "lock") {
    ops.push(...drawEllipse({ x: cx, y: cy, xScale: r - 0.6, yScale: r - 0.6, borderColor: ic, borderWidth: 1.1 }));
    ops.push(...drawSvgPath(ICON.lockBody, { x: cx, y: cy, borderColor: ic, borderWidth: 1 }));
    ops.push(...drawSvgPath(ICON.lockShackle, { x: cx, y: cy, borderColor: ic, borderWidth: 1, borderLineCap: LineCapStyle.Round }));
  } else if (e.icon === "clock") {
    ops.push(...drawEllipse({ x: cx, y: cy, xScale: r - 0.6, yScale: r - 0.6, borderColor: ic, borderWidth: 1.1 }));
    ops.push(...drawSvgPath(ICON.clock, { x: cx, y: cy, scale: s, borderColor: ic, borderWidth: 1.1, borderLineCap: LineCapStyle.Round }));
  } else {
    const white = rgb(1, 1, 1);
    ops.push(...drawEllipse({ x: cx, y: cy, xScale: r, yScale: r, color: ic, borderWidth: 0 }));
    ops.push(...drawSvgPath(ICON[e.icon], { x: cx, y: cy, scale: s, borderColor: white, borderWidth: pill ? 1.4 : 1.8, borderLineCap: LineCapStyle.Round }));
    if (e.icon === "alert") ops.push(...drawEllipse({ x: cx, y: cy - 2.5 * s, xScale: 0.85 * s, yScale: 0.85 * s, color: white, borderWidth: 0 }));
  }
  const capHeight = 0.727 * e.fontSize;
  ops.push(setFillingColor(colour(e.textColor)), beginText(), setFontAndSize(fontKey, e.fontSize),
    moveText(cx + r + (pill ? 5 : 7), cy - capHeight / 2), showText(font.encodeText(e.text)), endText());
  return ops;
}

// The on appearance of a statement row's tile: a rounded background over the whole row, and the result pill at its right
// edge. A row with no statement has no tile on, so it leaves the page empty.
function tileArtOperators(e, font, fontKey) {
  const ops = [], h = e.height, cy = h / 2, ic = colour(e.iconColor), white = rgb(1, 1, 1), ph = 20, pr = 5.5;
  ops.push(...drawSvgPath(roundedRectPath(e.width, h, 9), { x: 0, y: h, color: colour(e.background) }));
  const px = e.width - e.pillWidth - 8;
  ops.push(...drawSvgPath(roundedRectPath(e.pillWidth, ph, ph / 2), { x: px, y: cy + ph / 2, color: colour(e.fill) }));
  if (e.icon === "clock") {
    ops.push(...drawEllipse({ x: px + 14, y: cy, xScale: pr, yScale: pr, borderColor: ic, borderWidth: 1 }));
    ops.push(...drawSvgPath(ICON.clock, { x: px + 14, y: cy, scale: 0.9, borderColor: ic, borderWidth: 1, borderLineCap: LineCapStyle.Round }));
  } else {
    ops.push(...drawEllipse({ x: px + 14, y: cy, xScale: pr, yScale: pr, color: ic, borderWidth: 0 }));
    ops.push(...drawSvgPath(ICON[e.icon], { x: px + 14, y: cy, scale: 0.9, borderColor: white, borderWidth: 1.3, borderLineCap: LineCapStyle.Round }));
  }
  ops.push(setFillingColor(colour(e.textColor)), beginText(), setFontAndSize(fontKey, e.fontSize),
    moveText(px + 25, cy - (0.727 * e.fontSize) / 2), showText(font.encodeText(e.text)), endText());
  return ops;
}

// The on appearance of a statement row's icon: a white rounded tile with the icon's strokes.
function iconArtOperators(e) {
  const ops = [...drawSvgPath(roundedRectPath(e.width, e.height, 7), { x: 0, y: e.height, color: rgb(1, 1, 1) })];
  for (const p of e.paths) {
    ops.push(...drawSvgPath(p.d, { x: (e.width - e.iconWidth) / 2, y: e.height - (e.height - e.iconHeight) / 2,
      borderColor: colour(e.iconColor), borderWidth: p.borderWidth, borderLineCap: LineCapStyle.Round }));
  }
  return ops;
}

// Boxes that look the same share one appearance stream.
const artCache = new Map();
function addStateBox(pdf, form, page, e, font) {
  const box = form.createCheckBox(e.name);
  box.addToPage(page, { x: e.x, y: e.y, width: e.width, height: e.height, borderWidth: 0, borderColor: undefined, backgroundColor: undefined });
  const widget = box.acroField.getWidgets()[0];
  const bbox = [0, 0, e.width, e.height];
  const key = JSON.stringify({ ...e, name: null, x: null, y: null, on: null });
  if (!artCache.has(key)) {
    const art = e.style === "tile" ? tileArtOperators(e, font, "F0") : e.style === "icon" ? iconArtOperators(e) : stateArtOperators(e, font, "F0");
    artCache.set(key, {
      on: pdf.context.register(pdf.context.formXObject(art, { BBox: bbox, Resources: { Font: { F0: font.ref } } })),
      off: pdf.context.register(pdf.context.formXObject([], { BBox: bbox })),
    });
  }
  const { on, off } = artCache.get(key);
  widget.dict.set(PDFName.of("AP"), pdf.context.obj({ N: { Yes: on, Off: off } }));
  widget.dict.delete(PDFName.of("MK"));
  box.acroField.dict.delete(PDFName.of("DA"));
  if (e.on) box.check(); else box.uncheck();
  box.enableReadOnly();
}

export async function makeTemplate(out = path.join(root, "build", "report-template.pdf"), { editable = false, spec = loadSpec() } = {}) {
  const pdf = await PDFDocument.create();
  artCache.clear();
  pdf.registerFontkit(fontkit);
  pdf.setTitle("zkPassport identity check report");
  pdf.setProducer("zkPassport " + TEMPLATE_VERSION);
  const FIXED = new Date("2026-01-01T00:00:00Z");
  pdf.setCreationDate(FIXED); pdf.setModificationDate(FIXED);
  const form = pdf.getForm();

  const staticFonts = new Map();
  const staticFont = async (name) => {
    if (!staticFonts.has(name)) staticFonts.set(name, await pdf.embedFont(fs.readFileSync(path.join(FONT_DIR, name + ".ttf")), { subset: true }));
    return staticFonts.get(name);
  };
  const fieldFonts = new Map();
  const fieldFont = async (name) => {
    const std = FIELD_FONT[name];
    if (!std) throw new Error("no standard font for the field font " + name);
    if (!fieldFonts.has(std)) fieldFonts.set(std, await pdf.embedFont(std));
    return fieldFonts.get(std);
  };

  let button = null, bundleField = null;
  const extraButtons = [];
  const [W, H] = spec.page.size;
  for (const pageSpec of spec.pages) {
    const page = pdf.addPage([W, H]);
    for (const e of pageSpec.elements) {
      if (e.kind === "rect") {
        const opts = { x: e.x, y: e.y + e.height };
        if (e.fill) opts.color = colour(e.fill);
        if (e.border) { opts.borderColor = colour(e.border.color); opts.borderWidth = e.border.width; }
        if (e.cornerRadius) page.drawSvgPath(roundedRectPath(e.width, e.height, e.cornerRadius), opts);
        else page.drawRectangle({ x: e.x, y: e.y, width: e.width, height: e.height, color: opts.color, borderColor: opts.borderColor, borderWidth: opts.borderWidth || 0 });
      } else if (e.kind === "image-free vector") {
        const band = /^Header band$/.test(e.section) && /Guilloche/.test(e.description);
        if (band) page.pushOperators(pushGraphicsState(), ...roundedClip(e.x, e.y, e.width, e.height, spec.radii.band));
        const s = e.drawAt.scale || 1;
        for (const p of e.paths) {
          const opts = { x: e.drawAt.x, y: e.drawAt.y, scale: s };
          if (p.color) { opts.color = colour(p.color); if (p.opacity !== undefined) opts.opacity = p.opacity; }
          if (p.borderColor) {
            opts.borderColor = colour(p.borderColor); opts.borderWidth = p.borderWidth;
            if (p.borderOpacity !== undefined) opts.borderOpacity = p.borderOpacity;
            if (p.borderLineCap === "round") opts.borderLineCap = LineCapStyle.Round;
          }
          page.drawSvgPath(p.d, opts);
        }
        if (band) page.pushOperators(popGraphicsState());
      } else if (e.kind === "static text") {
        const font = await staticFont(e.font);
        if (e.charSpacing) page.pushOperators(setCharacterSpacing(e.charSpacing));
        for (const line of e.lines) {
          for (const run of line.runs || [{ text: line.text, x: line.x }]) {
            page.drawText(run.text, { x: run.x, y: line.baselineY, size: e.fontSize, font, color: colour(run.color || e.color) });
          }
        }
        if (e.charSpacing) page.pushOperators(setCharacterSpacing(0));
      } else if (e.kind === "line") {
        page.drawLine({ start: e.start, end: e.end, thickness: e.thickness, color: colour(e.color) });
      } else if (e.kind === "text field") {
        const font = await fieldFont(e.font);
        const f = form.createTextField(e.name);
        if (e.multiline) f.enableMultiline();
        f.addToPage(page, { x: e.x, y: e.y, width: e.width, height: e.height, font, borderWidth: 0, borderColor: undefined, backgroundColor: undefined, textColor: colour(e.textColor) });
        f.setFontSize(e.fontSize);
        const initial = e.valueInFile;
        if (initial && !e.name.startsWith("zkp.")) f.setText(initial);
        if (!editable || e.name.startsWith("zkpv.") || e.name.startsWith("zkpc")) f.enableReadOnly();
        f.disableSpellChecking();
        f.disableScrolling();
        f.updateAppearances(font);
        if (e.hidden) {
          f.acroField.getWidgets()[0].dict.set(PDFName.of("F"), pdf.context.obj(2 | 32));
          if (e.name === "zkpv.bundle") bundleField = f;
        }
      } else if (e.kind === "state art") {
        addStateBox(pdf, form, page, e, await staticFont(e.font));
      } else if (e.kind === "push button") {
        const script = { [BUTTON_NAME]: BUTTON_SCRIPT, [UNSEAL_BUTTON_NAME]: UNSEAL_BUTTON_SCRIPT }[e.name];
        if (!script) throw new Error("unexpected push button " + e.name);
        const b = form.createButton(e.name);
        b.addToPage("", page, { x: e.x, y: e.y, width: e.width, height: e.height, borderWidth: 0 });
        b.acroField.getWidgets()[0].dict.set(PDFName.of("A"), pdf.context.obj({ Type: "Action", S: "JavaScript", JS: PDFHexString.fromText(script) }));
        if (e.name === BUTTON_NAME) button = b; else extraButtons.push(b);
      } else {
        throw new Error("unknown element kind " + e.kind);
      }
    }
  }
  if (!button) throw new Error("the design has no " + BUTTON_NAME);
  if (!bundleField) throw new Error("the design has no hidden zkpv.bundle field");

  // One dictionary per field and widget, so that a later fill only touches that field's own object and stays inside what the
  // certification allows (form filling).
  makeTransparentButton(pdf, button);
  for (const b of extraButtons) makeTransparentButton(pdf, b);
  mergeWidgets(pdf);
  addDefaultResources(pdf);
  addDocumentScripts(pdf, [[EMBEDDED_JS_NAMES[0], embeddedVerifierSource()]]);
  addResealActions(pdf);
  addCertificationPlaceholder(pdf);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, await pdf.save({ useObjectStreams: false, updateFieldAppearances: false }));
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2).filter((a) => a !== "--editable");
  const out = await makeTemplate(args[0] ? path.resolve(args[0]) : undefined, { editable: process.argv.includes("--editable") });
  console.log("wrote " + path.relative(process.cwd(), out) + " (" + fs.statSync(out).size + " bytes)");
}
