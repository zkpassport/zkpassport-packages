import {
  NullifierType,
  type AllowedVerificationMethod,
  type FacematchMode,
  type ProofMode,
  type ProofResult,
  type Query as WireQuery,
  type QueryResult,
} from "@zkpassport/utils"
import { ZKPassportVerifyError } from "./errors"
import { toWireQuery, type PublicBoundData, type PublicQuery } from "./public-query"
import type { RequestedNullifierType, VerificationConfig, VerifierMode } from "./types"

const PROOF_SYSTEM = "zkpassport-noir-bb-v1"

export type ProofEnvelope = {
  system: typeof PROOF_SYSTEM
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

type DateResult = { min?: string; max?: string; value?: string }
type CountryResult = { included?: string[]; excluded?: string[]; value?: string }

/** Keyed like the query: checks echo the proven parameters, disclosures carry `value`. */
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

export type VerifyResponse = {
  uniqueIdentifier?: string
  result: PublicQueryResult
  bind?: PublicBoundData
}

export type LegacyVerifyArguments = {
  proofs: ProofResult[]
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

function dropUndefined<T extends object>(value: T): T {
  for (const key of Object.keys(value) as Array<keyof T>) {
    if (value[key] === undefined) delete value[key]
  }
  return value
}

export function toLegacyVerifyArguments(
  request: Pick<VerifyRequest, "proof" | "query" | "service" | "overrides">,
  policy?: { id: string; query: WireQuery },
): LegacyVerifyArguments {
  const { proof, service = {} } = request
  if (proof.system !== PROOF_SYSTEM) {
    throw new ZKPassportVerifyError("invalid-request", `Unknown proof system "${proof.system}".`)
  }
  if (!proof.queryResult) {
    throw new ZKPassportVerifyError(
      "invalid-request",
      "The proof envelope has no `queryResult`, which this SDK version still needs to verify.",
    )
  }
  const { bind: _, ...originalQuery }: WireQuery = policy
    ? policy.query
    : toWireQuery(request.query ?? {})
  // Bound data is not an input: the checks hold the client's value to the proofs' committed one
  if (proof.queryResult.bind) (originalQuery as WireQuery).bind = proof.queryResult.bind

  const identifier = service.uniqueIdentifierType
  return dropUndefined<LegacyVerifyArguments>({
    proofs: proof.proofs,
    originalQuery,
    queryResult: proof.queryResult,
    validity: service.validity,
    scope: service.scope ?? policy?.id,
    devMode: service.devMode,
    uniqueIdentifierType: identifier && UNIQUE_IDENTIFIER_TYPES[identifier],
    config: request.overrides,
    allowedVerificationMethods: service.allowedVerificationMethods,
  })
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

/** Convert a verified legacy-layout result to the public one, without its bound data. */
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
