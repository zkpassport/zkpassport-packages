import {
  NullifierType,
  getChainFromId,
  type AllowedVerificationMethod,
  type FacematchMode,
  type ProofMode,
  type ProofResult,
  type Query as WireQuery,
  type QueryResult,
} from "@zkpassport/utils"
import { fromWireBind, toWireQuery, type PublicBoundData, type PublicQuery } from "./public-query"
import type {
  RequestedNullifierType,
  VerificationConfig,
  VerificationResult,
  VerifierMode,
} from "./types"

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

/** What is proven and verified: a query, or the id of a dashboard policy that supplies one. */
export type VerificationPolicy = {
  version?: number
  service?: ServiceConfig
  purpose?: string
} & ({ query: PublicQuery; id?: never } | { id: string; query?: never })

export function toPolicy(policy: VerificationPolicy | string): VerificationPolicy {
  return typeof policy === "string" ? { id: policy } : policy
}

export function inferProofMode(bind?: PublicBoundData): ProofMode {
  if (bind?.chainId === undefined) return "fast"
  return getChainFromId(bind.chainId).startsWith("aztec") ? "compressed" : "compressed-evm"
}

type DateResult = { min?: string; max?: string; value?: string }
type CountryResult = { included?: string[]; excluded?: string[]; value?: string }

export type PublicQueryResult = {
  age?: { min?: number; max?: number }
  birthdate?: DateResult
  expiry_date?: DateResult
  nationality?: CountryResult
  issuing_country?: CountryResult
  document_type?: { value: string }
  firstname?: { value: string }
  lastname?: { value: string }
  fullname?: { value: string }
  gender?: { value: string }
  document_number?: { value: string }
  sanctions?: true
  facematch?: { mode: FacematchMode }
}

export type VerifyResponse = VerificationResult & {
  result?: PublicQueryResult
  bind?: PublicBoundData
}

export type RequestResponse = {
  proof: ProofEnvelope
  result: PublicQueryResult
  bind?: PublicBoundData
}

export type CreateRequestOptions = {
  bind?: PublicBoundData
  mode?: ProofMode
  overrides?: { bridgeUrl?: string; cloudProverUrl?: string }
}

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
  proof: ProofEnvelope,
  { query, id, service = {} }: VerificationPolicy,
  overrides?: VerificationConfig,
  policyQuery?: WireQuery,
): LegacyVerifyArguments {
  if (!proof.queryResult) {
    throw new Error("The proof envelope has no `queryResult`, which verify() still needs.")
  }
  const { bind: _, ...originalQuery }: WireQuery = policyQuery ?? toWireQuery(query ?? {})
  // Bound data is not an input: the checks hold the client's value to the proofs' committed one
  if (proof.queryResult.bind) (originalQuery as WireQuery).bind = proof.queryResult.bind
  const identifier = service.uniqueIdentifierType
  return {
    proofs: proof.proofs,
    originalQuery,
    queryResult: proof.queryResult,
    validity: service.validity,
    scope: service.scope ?? id,
    devMode: service.devMode,
    uniqueIdentifierType: identifier && UNIQUE_IDENTIFIER_TYPES[identifier],
    config: overrides,
    allowedVerificationMethods: service.allowedVerificationMethods,
  }
}

function dropUndefined<T extends object>(value: T): T {
  for (const key of Object.keys(value) as Array<keyof T>) {
    if (value[key] === undefined) delete value[key]
  }
  return value
}

function toDateString(date: Date | string | number | undefined, offsetDays = 0) {
  if (date === undefined) return undefined
  return new Date(new Date(date).getTime() + offsetDays * 86_400_000).toISOString().slice(0, 10)
}

// A check that did not pass is never compared with the proofs, so only passed ones are echoed
function proven<T>(check: { expected: T; result: boolean } | undefined): T | undefined {
  return check?.result === true ? check.expected : undefined
}

function ageResult(age: NonNullable<QueryResult["age"]>) {
  const [gt, lt, range, eq] = [proven(age.gt), proven(age.lt), proven(age.range), proven(age.eq)]
  return dropUndefined({
    min: proven(age.gte) ?? (gt !== undefined ? gt + 1 : undefined) ?? range?.[0] ?? eq,
    max: proven(age.lte) ?? (lt !== undefined ? lt - 1 : undefined) ?? range?.[1] ?? eq,
  })
}

function dateResult(date: NonNullable<QueryResult["birthdate" | "expiry_date"]>): DateResult {
  const range = proven(date.range)
  return dropUndefined({
    min: toDateString(proven(date.gte) ?? range?.[0]) ?? toDateString(proven(date.gt), 1),
    max: toDateString(proven(date.lte) ?? range?.[1]) ?? toDateString(proven(date.lt), -1),
    value: toDateString(date.disclose?.result ?? proven(date.eq)),
  })
}

function countryResult(
  country: NonNullable<QueryResult["nationality" | "issuing_country"]>,
): CountryResult {
  return dropUndefined({
    included: proven(country.in),
    excluded: proven(country.out),
    value: country.disclose?.result ?? proven(country.eq),
  })
}

const DISCLOSE_ONLY = [
  "document_type",
  "firstname",
  "lastname",
  "fullname",
  "gender",
  "document_number",
] as const

export function toPublicResult(queryResult: QueryResult): PublicQueryResult {
  const result: PublicQueryResult = dropUndefined({
    age: queryResult.age && ageResult(queryResult.age),
    birthdate: queryResult.birthdate && dateResult(queryResult.birthdate),
    expiry_date: queryResult.expiry_date && dateResult(queryResult.expiry_date),
    nationality: queryResult.nationality && countryResult(queryResult.nationality),
    issuing_country: queryResult.issuing_country && countryResult(queryResult.issuing_country),
  })
  for (const key of Object.keys(result) as Array<keyof PublicQueryResult>) {
    if (Object.keys(result[key] as object).length === 0) delete result[key]
  }
  for (const key of DISCLOSE_ONLY) {
    const value = queryResult[key]?.disclose?.result ?? proven(queryResult[key]?.eq)
    if (value !== undefined) result[key] = { value }
  }
  if (queryResult.sanctions?.passed) result.sanctions = true
  if (queryResult.facematch?.passed) result.facematch = { mode: queryResult.facematch.mode }
  return result
}

export function toRequestResponse(
  { proofs, result }: { proofs: ProofResult[]; result: QueryResult },
  mode: ProofMode,
): RequestResponse {
  const { bind, ...queryResult } = result
  return {
    proof: {
      system: "zkpassport-noir-bb-v1",
      circuitVersion: proofs[0]?.version ?? "",
      mode,
      proofs,
      queryResult: result,
    },
    result: toPublicResult(queryResult),
    ...(bind && { bind: fromWireBind(bind) }),
  }
}
