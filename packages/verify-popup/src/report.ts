import type { ProofResult } from "@zkpassport/sdk"
import type {
  PopupReportConfig,
  PopupReportOutcome,
  PopupRequestConfig,
} from "@zkpassport/sdk/popup"

// The certified template, its fill manifest and its verifier: one set, replaced together
const TEMPLATE_URL = `${window.location.origin}/report`

function base64(bytes: Uint8Array): string {
  let binary = ""
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(binary)
}

/** Fills the report template with the verified proof, here in the holder's browser. */
export async function fillReport({
  report,
  proofs,
  domain,
  request,
  appName,
}: {
  report: PopupReportConfig
  proofs: ProofResult[]
  domain: string
  request: PopupRequestConfig
  appName: string
}): Promise<PopupReportOutcome> {
  const proof = proofs.find((candidate) => candidate.name?.startsWith("outer_evm"))
  if (!proof) throw new Error("The report needs a proof made in compressed-evm mode.")
  const { createReport, loadReportTemplate } = await import("@zkpassport/sdk/report")
  const filled = await createReport({
    template: await loadReportTemplate(TEMPLATE_URL),
    proof,
    domain,
    scope: request.scope,
    requester: report.requester ?? appName,
    purpose: request.purpose,
    sealIdentity: report.sealIdentity,
  })
  return {
    pdf: base64(filled.pdf),
    fileName: filled.fileName,
    sealed: filled.sealed,
    statements: filled.statements,
  }
}
