import {
  NullifierType,
  type AllowedVerificationMethod,
  type ProofMode,
  type ProofResult,
  type Query as WireQuery,
  type QueryResult,
} from "@zkpassport/utils"
import { toWireQuery, type PublicQuery } from "./public-query"
import type { RequestedNullifierType, VerificationConfig, VerifierMode } from "./types"

export type ProofEnvelope = {
  system: "zkpassport-noir-bb-v1"
  circuitVersion: string
  mode: ProofMode
  proofs: ProofResult[]
  /** Temporary: the legacy-layout result, needed until the result is derived from the proofs. */
  queryResult?: QueryResult
}

/** What the service accepts, as opposed to what the query asks about the credential. */
export type ServiceConfig = {
  domain?: string
  scope?: string
  uniqueIdentifierType?: "salted" | "non-salted" | "none"
  validity?: number
  devMode?: boolean
  /** The credentials your service accepts; signed credentials only unless set */
  allowedVerificationMethods?: AllowedVerificationMethod[]
}

export const UNIQUE_IDENTIFIER_TYPES = {
  "salted": NullifierType.SALTED,
  "non-salted": NullifierType.NON_SALTED,
  "none": NullifierType.NONE,
} as const

export type VerifyRequest = {
  proof: ProofEnvelope
  service?: ServiceConfig
  overrides?: VerificationConfig
} & ({ query: PublicQuery; policyId?: never } | { policyId: string; query?: never })

export type LegacyVerifyArguments = {
  proofs: Array<ProofResult>
  originalQuery: WireQuery
  queryResult: QueryResult
  validity?: number
  scope?: string
  devMode?: boolean
  writingDirectory?: string
  oprfKeyId?: string
  uniqueIdentifierType?: RequestedNullifierType
  verifierMode?: VerifierMode
  config?: VerificationConfig
  allowedVerificationMethods?: AllowedVerificationMethod[]
}

export function toLegacyVerifyArguments(
  { proof, query, service = {}, overrides }: VerifyRequest,
  policy?: { id: string; query: WireQuery },
): LegacyVerifyArguments {
  if (!proof.queryResult) {
    throw new Error("The proof envelope has no `queryResult`, which verify() still needs.")
  }
  const { bind: _, ...originalQuery }: WireQuery = policy ? policy.query : toWireQuery(query ?? {})
  // Bound data is not an input: the checks hold the client's value to the proofs' committed one
  if (proof.queryResult.bind) (originalQuery as WireQuery).bind = proof.queryResult.bind
  const identifier = service.uniqueIdentifierType
  return {
    proofs: proof.proofs,
    originalQuery,
    queryResult: proof.queryResult,
    validity: service.validity,
    scope: service.scope ?? policy?.id,
    devMode: service.devMode,
    uniqueIdentifierType: identifier && UNIQUE_IDENTIFIER_TYPES[identifier],
    config: overrides,
    allowedVerificationMethods: service.allowedVerificationMethods,
  }
}
