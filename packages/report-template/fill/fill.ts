/** One form field of a certified report template, as the template's fill manifest describes it. */
export type ReportTemplateField = {
  name: string
  object: number
  /** The field's dictionary entries, without its value and appearance. */
  dict: string
  width?: number
  height?: number
  font?: string
  fontRef?: string
  size?: number
  colour?: string
  multiline?: boolean
}

/** Where a certified report template's fields are, so a fill never has to parse the PDF. */
export type ReportTemplateManifest = {
  version: string
  sha256: string
  length: number
  size: number
  root: string
  info: string
  id?: string
  startxref: number
  fields: ReportTemplateField[]
  /** Check boxes with pre-drawn artwork, such as a statement row's tile and icon. */
  boxes: { name: string; object: number; dict: string }[]
}

const WIN_ANSI: Record<number, number> = {
  0x20ac: 128, 0x201a: 130, 0x192: 131, 0x201e: 132, 0x2026: 133, 0x2020: 134, 0x2021: 135,
  0x2c6: 136, 0x2030: 137, 0x160: 138, 0x2039: 139, 0x152: 140, 0x17d: 142, 0x2018: 145,
  0x2019: 146, 0x201c: 147, 0x201d: 148, 0x2022: 149, 0x2013: 150, 0x2014: 151, 0x2dc: 152,
  0x2122: 153, 0x161: 154, 0x203a: 155, 0x153: 156, 0x17e: 158, 0x178: 159,
} // prettier-ignore

const escapeLiteral = (s: string) => s.replace(/[\\()]/g, (c) => `\\${c}`)

/** A PDF text string: a literal for ASCII, UTF-16BE hex for anything else. */
function textString(value: string): string {
  if (/^[\x20-\x7e]*$/.test(value)) return `(${escapeLiteral(value)})`
  let hex = "FEFF"
  for (let i = 0; i < value.length; i++) hex += value.charCodeAt(i).toString(16).padStart(4, "0")
  return `<${hex}>`
}

/** The text as the standard fonts' WinAnsi bytes, as a literal for a content stream. */
function winAnsiLiteral(value: string): string {
  let out = ""
  for (const char of value) {
    const cp = char.codePointAt(0)!
    const code = WIN_ANSI[cp] ?? ((cp >= 32 && cp < 127) || (cp >= 160 && cp < 256) ? cp : 63)
    out += String.fromCharCode(code)
  }
  return `(${escapeLiteral(out)})`
}

/** Lines of at most `columns` characters, broken at spaces; multiline fields use a fixed-width font. */
function wrap(text: string, columns: number): string[] {
  const lines = [""]
  for (const word of text.split(" ")) {
    const last = lines[lines.length - 1]
    if (last && last.length + 1 + word.length > columns) lines.push(word)
    else lines[lines.length - 1] = last ? `${last} ${word}` : word
  }
  return lines
}

function latin1(text: string): Uint8Array {
  const bytes = new Uint8Array(text.length)
  for (let i = 0; i < text.length; i++) bytes[i] = text.charCodeAt(i)
  return bytes
}

/**
 * Fills a certified report template as one incremental update that only sets form field values
 * and their appearances, which is the one change the template's certification allows.
 * @param boxes Names of the template's pre-drawn check boxes to turn on.
 */
export function fillTemplate(
  template: Uint8Array,
  manifest: ReportTemplateManifest,
  values: Record<string, string>,
  boxes: string[] = [],
): Uint8Array {
  if (template.length !== manifest.length) {
    throw new Error("The report template does not match its fill manifest")
  }
  const known = new Set(manifest.fields.map((f) => f.name))
  const unknown = Object.keys(values).filter((name) => !known.has(name))
  if (unknown.length) throw new Error(`The report template has no field ${unknown.join(", ")}`)

  const objects: { number: number; body: string }[] = []
  let next = manifest.size
  for (const field of manifest.fields) {
    const value = values[field.name]
    if (value === undefined) continue
    let appearance = ""
    if (field.font) {
      const size = field.size!
      const lines = field.multiline
        ? wrap(value, Math.floor((field.width! - 4) / (0.6 * size)))
        : [value]
      const baseline = field.multiline
        ? field.height! - size - 2
        : (field.height! - size) / 2 + 0.22 * size
      const text = lines.map((line) => `${winAnsiLiteral(line)} Tj`).join(" T* ")
      const content = `/Tx BMC q BT /${field.font} ${size.toFixed(2)} Tf ${(size * 1.2).toFixed(2)} TL ${field.colour} 2 ${baseline.toFixed(2)} Td ${text} ET Q EMC`
      objects.push({
        number: next,
        body: `<< /Type /XObject /Subtype /Form /BBox [ 0 0 ${field.width} ${field.height} ] /Resources << /Font << /${field.font} ${field.fontRef} >> >> /Length ${content.length} >>\nstream\n${content}\nendstream`,
      })
      appearance = `\n/AP << /N ${next} 0 R >>`
      next++
    }
    objects.push({
      number: field.object,
      body: `<<\n${field.dict}\n/V ${textString(value)}${appearance}\n>>`,
    })
  }
  for (const name of boxes) {
    const box = manifest.boxes.find((candidate) => candidate.name === name)
    if (!box) throw new Error(`The report template has no box ${name}`)
    objects.push({ number: box.object, body: `<<\n${box.dict}\n/V /Yes\n/AS /Yes\n>>` })
  }
  objects.sort((a, b) => a.number - b.number)

  let update = "\n"
  const offsets = new Map<number, number>()
  for (const object of objects) {
    offsets.set(object.number, template.length + update.length)
    update += `${object.number} 0 obj\n${object.body}\nendobj\n`
  }
  const xref = template.length + update.length
  update += "xref\n"
  for (let i = 0; i < objects.length;) {
    let j = i
    while (j + 1 < objects.length && objects[j + 1].number === objects[j].number + 1) j++
    update += `${objects[i].number} ${j - i + 1}\n`
    for (let k = i; k <= j; k++) {
      update += `${String(offsets.get(objects[k].number)).padStart(10, "0")} 00000 n \n`
    }
    i = j + 1
  }
  update += `trailer\n<<\n/Size ${next}\n/Root ${manifest.root}\n/Info ${manifest.info}\n${manifest.id ? `/ID [ ${manifest.id} ]\n` : ""}/Prev ${manifest.startxref}\n>>\nstartxref\n${xref}\n%%EOF\n`

  const out = new Uint8Array(template.length + update.length)
  out.set(template)
  out.set(latin1(update), template.length)
  return out
}
