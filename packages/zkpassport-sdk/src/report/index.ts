import type { ProofResult } from "@zkpassport/utils"
import { SolidityVerifier } from "../solidity-verifier"
import { fillTemplate, type ReportTemplateManifest } from "./fill"
import { sealIdentity, type SealedIdentity } from "./seal"

export type { ReportTemplateField, ReportTemplateManifest } from "./fill"
export type { SealedIdentity } from "./seal"

type VerifiedBundle = {
  ok: boolean
  reason: string
  fields: { name: string; value: string; icon?: string }[]
}

/** The verifier a report template carries, as a module: it derives every value a report prints. */
export type ReportVerifier = {
  verifyBundle: (bundle: ArrayLike<number>) => VerifiedBundle
}

/**
 * A certified report template with its fill manifest and its verifier. The three are published as
 * one set and replaced together whenever the template is certified again.
 */
export type ReportTemplate = {
  pdf: Uint8Array
  manifest: ReportTemplateManifest
  verifier: ReportVerifier
}

/** An outer EVM proof as an on-chain verifier takes it, all values as hex. */
export type ReportProofData = {
  /** The circuit's name and version, as the report prints them. */
  circuit: string
  vkeyHash: string
  publicInputs: string[]
  proof: string
  committedInputs: string
}

type ReportDetails = {
  template: ReportTemplate
  /** The domain the proof was made for. */
  domain: string
  /** The scope the proof was made for, if the request had one. */
  scope?: string
  /** Who asked for the check, as the report names them. */
  requester: string
  purpose?: string
  /**
   * Encrypts the disclosed name, date of birth and document number so that only someone who knows
   * them can read them from the report. On by default; needs all three to be disclosed.
   */
  sealIdentity?: boolean
}

export type CreateReportOptions = ReportDetails & {
  /** The `outer_evm_count_N` proof of a request made in `compressed-evm` mode. */
  proof: ProofResult
}

export type Report = {
  pdf: Uint8Array
  fileName: string
  /** Whether the holder's identity is sealed in the report. */
  sealed: boolean
  /** What the report says the proof states, beyond the holder's details. */
  statements: string[]
}

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"] // prettier-ignore
const NO_SCOPE = "None"

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/, "")
  const bytes = new Uint8Array(clean.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  return bytes
}

const toHex = (bytes: Uint8Array) =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")

/** vk hash | public inputs | proof | committed inputs, as the report's verifier reads them. */
function encodeBundle(
  vkeyHash: Uint8Array,
  publicInputs: Uint8Array,
  proof: Uint8Array,
  committed: Uint8Array,
): Uint8Array {
  const parts = [publicInputs, proof, committed]
  if (parts.some((part) => part.length > 0xffff)) {
    throw new Error("The proof is too large for a report")
  }
  const out = new Uint8Array(37 + parts.reduce((n, part) => n + 2 + part.length, 0))
  out.set([0x5a, 0x4b, 0x50, 0x50, 2])
  out.set(vkeyHash, 5)
  let offset = 37
  for (const part of parts) {
    out.set([part.length >> 8, part.length & 255], offset)
    out.set(part, offset + 2)
    offset += 2 + part.length
  }
  return out
}

function longDate(iso: string): string {
  const [year, month, day] = iso.split("-")
  return `${Number(day)} ${MONTHS[Number(month) - 1]} ${year}`
}

/** Fetches a report template set from the folder it is published in. */
export async function loadReportTemplate(baseUrl: string): Promise<ReportTemplate> {
  const base = baseUrl.replace(/\/$/, "")
  const read = async (file: string) => {
    const response = await fetch(`${base}/${file}`)
    if (!response.ok) throw new Error(`Failed to load the report template (${file})`)
    return response
  }
  const [pdf, manifest, module] = await Promise.all([
    read("report-template.pdf").then(async (r) => new Uint8Array(await r.arrayBuffer())),
    read("report-template.json").then((r) => r.json() as Promise<ReportTemplateManifest>),
    import(/* @vite-ignore */ /* webpackIgnore: true */ `${base}/verifier.mjs`),
  ])
  return { pdf, manifest, verifier: module.ZKPV as ReportVerifier }
}

/**
 * Fills a certified report template with a proof and the values it proves. The report verifies
 * itself in Adobe Acrobat, offline, and the fill keeps the template's certification valid.
 * @throws When the template's verifier does not accept the proof, for example because the proof
 * uses registry roots newer than the template.
 */
export async function createReport(options: CreateReportOptions): Promise<Report> {
  const { proof, domain, scope } = options
  const parameters = SolidityVerifier.getParameters({ proof, domain, scope })
  return createReportFromProofData({
    ...options,
    data: {
      ...parameters.proofVerificationData,
      circuit: `${proof.name} ${proof.version}`,
      committedInputs: parameters.committedInputs,
    },
  })
}

/** {@link createReport} for a proof already in the form an on-chain verifier takes. */
export async function createReportFromProofData(
  options: ReportDetails & { data: ReportProofData },
): Promise<Report> {
  const { template, data, domain, scope } = options
  const vkeyHash = hexToBytes(data.vkeyHash)
  const publicInputs = hexToBytes(
    data.publicInputs.map((input) => input.slice(2).padStart(64, "0")).join(""),
  )
  const proofBytes = hexToBytes(data.proof)
  let committed = hexToBytes(data.committedInputs)

  const verify = (inputs: Uint8Array) => {
    const result = template.verifier.verifyBundle(
      Array.from(encodeBundle(vkeyHash, publicInputs, proofBytes, inputs)),
    )
    if (!result.ok) {
      throw new Error(`The report template does not accept this proof: ${result.reason}`)
    }
    return { ...result, values: Object.fromEntries(result.fields.map((f) => [f.name, f.value])) }
  }

  let verified = verify(committed)
  const subscope = scope || NO_SCOPE
  let sealed: SealedIdentity | undefined
  const { holderName, birthDate, documentNumber } = verified.values
  const identityDisclosed = [holderName, birthDate, documentNumber].every(
    (value) => value && value !== "Not disclosed",
  )
  if (options.sealIdentity !== false && identityDisclosed) {
    const commitments: Uint8Array[] = []
    for (let i = 5 * 32; i < publicInputs.length - 4 * 32; i += 32) {
      commitments.push(publicInputs.subarray(i, i + 32))
    }
    const result = await sealIdentity(committed, commitments, {
      name: holderName,
      birthDate,
      documentNumber,
      website: domain,
      subscope,
    })
    if (result) {
      committed = result.committed
      sealed = result.sealed
      verified = verify(committed)
    }
  }

  const bundle = encodeBundle(vkeyHash, publicInputs, proofBytes, committed)
  const values: Record<string, string> = {}
  for (const [name, value] of Object.entries(verified.values)) values[`zkp.${name}`] = value
  Object.assign(values, {
    "zkp.website": domain,
    "zkp.subscope": subscope,
    "zkpd.reference": verified.values.nullifier.slice(2, 18).toUpperCase(),
    "zkpd.checkDateText": longDate(verified.values.checkDate),
    "zkpd.requesterName": options.requester,
    "zkpd.purpose": options.purpose ?? "",
    "zkpd.circuit": data.circuit,
    "zkpd.attachment": `Hidden form field zkpv.bundle (${bundle.length.toLocaleString("en")} bytes)`,
    "zkpv.bundle": toHex(bundle),
    "zkpv.sealed": sealed ? toHex(new TextEncoder().encode(JSON.stringify(sealed))) : "",
  })

  // Each statement row shows its tile and the icon that fits the statement
  const boxes = verified.fields
    .filter((field) => field.icon)
    .flatMap((field) => [`zkpc.${field.name}`, `zkpi${field.icon}.${field.name}`])

  return {
    pdf: fillTemplate(template.pdf, template.manifest, values, boxes),
    fileName: `zkpassport-report-${values["zkpd.reference"]}.pdf`,
    sealed: !!sealed,
    statements: verified.fields.filter((field) => field.icon).map((field) => field.value),
  }
}
