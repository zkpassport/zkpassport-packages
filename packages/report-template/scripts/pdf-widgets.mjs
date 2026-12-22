import { PDFName, PDFNull, PDFRef, PDFStream, PDFString } from "pdf-lib";
// Merges each terminal field with its single widget into one dictionary (field = widget), as ISO 32000 allows. The old widget
// object stays as a null object: a deleted object number leaves a gap in the cross-reference table, and a file that was never
// updated must have one subsection that starts at 0. Acrobat repairs such a file when it opens it, and then reports that
// the changes invalidate the certification.
export function mergeWidgets(pdf) {
  for (const f of pdf.getForm().getFields()) {
    const af = f.acroField; const kids = af.dict.lookup(PDFName.of("Kids"));
    if (!kids || kids.size() !== 1) continue;
    const wref = kids.get(0); const w = pdf.context.lookup(wref);
    if (w.get(PDFName.of("T"))) continue;
    for (const [k, v] of w.entries()) if (k.asString() !== "/Parent") af.dict.set(k, v);
    af.dict.delete(PDFName.of("Kids"));
    for (const page of pdf.getPages()) {
      const annots = page.node.Annots(); if (!annots) continue;
      for (let i = 0; i < annots.size(); i++) { const a = annots.get(i); if (a instanceof PDFRef && a.objectNumber === wref.objectNumber) annots.set(i, af.ref); }
    }
    pdf.context.assign(wref, PDFNull);
  }
}

// Adds the fonts that the fields' /DA strings name to the AcroForm /DR dictionary, and an AcroForm /DA. Without them a viewer
// can rebuild field appearances when the document opens, which changes a certified document.
export function addDefaultResources(pdf) {
  const acro = pdf.catalog.lookup(PDFName.of("AcroForm"));
  if (!acro) return;
  const fonts = new Map();
  for (const f of pdf.getForm().getFields()) {
    const dict = f.acroField.dict;
    const da = dict.lookup(PDFName.of("DA"));
    const m = da && /\/(\S+)\s+[\d.]+\s+Tf/.exec(da.decodeText ? da.decodeText() : da.asString());
    if (!m) continue;
    for (const w of f.acroField.getWidgets()) {
      const ap = w.dict.lookup(PDFName.of("AP"));
      const n = ap && ap.lookup(PDFName.of("N"));
      const res = n instanceof PDFStream ? n.dict.lookup(PDFName.of("Resources")) : null;
      const fdict = res && res.lookup(PDFName.of("Font"));
      const ref = fdict && fdict.get(PDFName.of(m[1]));
      if (ref && !fonts.has(m[1])) fonts.set(m[1], ref);
    }
  }
  const fontDict = pdf.context.obj({});
  for (const [name, ref] of fonts) fontDict.set(PDFName.of(name), ref);
  acro.set(PDFName.of("DR"), pdf.context.obj({ Font: fontDict }));
  if (fonts.size) acro.set(PDFName.of("DA"), PDFString.of("/" + [...fonts.keys()][0] + " 0 Tf 0 g"));
  acro.set(PDFName.of("NeedAppearances"), pdf.context.obj(false));
}

// Gives a push button an empty, transparent appearance, so that static artwork drawn under it stays visible.
export function makeTransparentButton(pdf, button) {
  for (const w of button.acroField.getWidgets()) {
    const rect = w.getRectangle();
    const stream = pdf.context.formXObject([], { BBox: [0, 0, rect.width, rect.height] });
    const ref = pdf.context.register(stream);
    w.dict.set(PDFName.of("AP"), pdf.context.obj({ N: ref }));
    w.dict.delete(PDFName.of("MK"));
    w.dict.set(PDFName.of("H"), PDFName.of("N"));
  }
}
