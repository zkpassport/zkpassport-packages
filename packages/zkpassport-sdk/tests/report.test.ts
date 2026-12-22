import { describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { createReport, type ReportTemplate } from "../src/report"

const dir = `${import.meta.dir}/../../verify-popup/public/report`
const fixture = JSON.parse(readFileSync(`${import.meta.dir}/fixtures/outer-evm-proof.json`, "utf8"))

async function loadTemplate(): Promise<ReportTemplate> {
  const { ZKPV } = await import(`${dir}/verifier.mjs`)
  return {
    pdf: new Uint8Array(readFileSync(`${dir}/report-template.pdf`)),
    manifest: JSON.parse(readFileSync(`${dir}/report-template.json`, "utf8")),
    verifier: ZKPV,
  }
}

const text = (pdf: Uint8Array) => new TextDecoder("latin1").decode(pdf)

describe("createReport", () => {
  test("appends the proven values to the certified template without changing it", async () => {
    const template = await loadTemplate()
    const report = await createReport({
      template,
      proof: fixture.proof,
      domain: fixture.domain,
      requester: "Acme Bank",
      sealIdentity: false,
    })
    expect(report.pdf.subarray(0, template.pdf.length)).toEqual(template.pdf)
    const added = text(report.pdf.subarray(template.pdf.length))
    expect(added).toContain("/V (JOHN SMITH)")
    expect(added).toContain("/V (1995-11-12)")
    expect(added).toContain("/V (Acme Bank)")
    expect(added).toContain("/V (user_8f21c3)")
    expect(report.statements).toEqual(["Age is 18 or over"])
    expect(report.sealed).toBe(false)
  })

  test("a sealed report holds the holder's identity only in encrypted form", async () => {
    const report = await createReport({
      template: await loadTemplate(),
      proof: fixture.proof,
      domain: fixture.domain,
      requester: "Acme Bank",
    })
    const added = text(report.pdf)
    expect(report.sealed).toBe(true)
    expect(added).not.toContain("JOHN SMITH")
    expect(added).not.toContain("ZP1111111")
    expect(added).toContain("/V (Sealed)")
  })

  test("rejects a proof whose registry roots the template does not know", async () => {
    const template = await loadTemplate()
    const verifier = {
      verifyBundle: () => ({ ok: false, reason: "root not accepted", fields: [] }),
    }
    expect(
      createReport({
        template: { ...template, verifier },
        proof: fixture.proof,
        domain: fixture.domain,
        requester: "Acme Bank",
      }),
    ).rejects.toThrow("does not accept this proof")
  })
})
