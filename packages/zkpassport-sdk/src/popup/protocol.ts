import type {
  AllowedVerificationMethod,
  ProofMode,
  ProofResult,
  Query,
  QueryResult,
  SupportedChain,
} from "@zkpassport/utils"
import type { RequestedNullifierType } from "../types"

export const DEFAULT_POPUP_URL = "https://verify.zkpassport.id"

/**
 * Credential minting request. When present, the popup ignores the free-form
 * query and instead resolves the on-chain policy from the registry, binds the
 * recipient and the chain into the proof, and once the proof is verified has
 * the user connect a wallet to submit ZKPassportCredentials.issue(). Any
 * account may pay for the mint; the credential always lands on `recipient`.
 */
export type PopupCredentialConfig = {
  /** Chain the registry lives on; also bound into the proof. */
  chain: SupportedChain
  /** On-chain policy id, as a 0x-prefixed 32-byte hex string. */
  policyId: `0x${string}`
  /** Wallet the credential is issued to, chosen by the relying party and bound into the proof. */
  recipient: `0x${string}`
}

/**
 * Report request. When present, the popup has the proof made in `compressed-evm` mode and, once it
 * is verified, fills ZKPassport's certified report template with it: a PDF that verifies itself in
 * Adobe Acrobat, offline. The PDF is made in the holder's browser.
 */
export type PopupReportConfig = {
  /** Who asked for the check, as the report names them. Defaults to the request's name. */
  requester?: string
  /**
   * Encrypts the disclosed name, date of birth and document number so that only someone who knows
   * them can read them from the report. On by default.
   */
  sealIdentity?: boolean
}

export type PopupReportOutcome = {
  /** The report PDF, base64-encoded. */
  pdf: string
  fileName: string
  /** Whether the holder's identity is sealed in the report. */
  sealed: boolean
  /** What the report says the proof states, beyond the holder's details. */
  statements: string[]
}

export type PopupRequestConfig = {
  name?: string
  logo?: string
  purpose?: string
  scope?: string
  mode?: ProofMode
  devMode?: boolean
  validity?: number
  uniqueIdentifierType?: RequestedNullifierType
  oprfKeyId?: string
  policyId?: string
  domain?: string
  bridgeUrl?: string
  cloudProverUrl?: string
  allowedVerificationMethods?: AllowedVerificationMethod[]
}

export type PopupCredentialOutcome = {
  policyId: `0x${string}`
  account: `0x${string}`
  chainId: number
  contract: `0x${string}`
  txHash?: `0x${string}`
}

export type PopupErrorCode =
  "unsupported-id" | "id-not-accepted" | "device-unsupported" | "requirements-not-met"

/**
 * Every message names its verification, because a browser that discards the popup's tab rebuilds it
 * as a different window and the handle no longer recognises it.
 */
type Addressed<T> = T & { zkpassport: true; session?: string }

export type PopupConfigureMessage = Addressed<{
  type: "configure"
  request: PopupRequestConfig
  query: Query
  /** Mint mode; a sibling of `query` because each defines what to prove for its mode. */
  credential?: PopupCredentialConfig
  report?: PopupReportConfig
}>

export type PopupReadyMessage = Addressed<{ type: "ready" }>

export type PopupEventMessage =
  | Addressed<{ type: "request-received" }>
  | Addressed<{ type: "generating" }>
  | Addressed<{ type: "proof-generated"; index?: number; total?: number; name?: string }>
  | Addressed<{
      type: "success"
      proofs: ProofResult[]
      result: QueryResult
      credential?: PopupCredentialOutcome
      report?: PopupReportOutcome
    }>
  | Addressed<{ type: "rejected" }>
  | Addressed<{ type: "error"; message: string; code?: PopupErrorCode }>

export type PopupMessage = PopupConfigureMessage | PopupReadyMessage | PopupEventMessage

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function isPopupMessage(data: any): data is PopupMessage {
  return !!data && data.zkpassport === true && typeof data.type === "string"
}
