import {
  NullifierType,
  type AllowedVerificationMethod,
  type DisclosableIDCredential,
  type FacematchMode,
  type ProofMode,
  type ProofResult,
  type Query as WireQuery,
  type QueryResult,
} from "@zkpassport/utils"
import { ZKPassportVerifyError } from "./errors"
import { fromWireBind, toWireQuery, type PublicBoundData, type PublicQuery } from "./public-query"
import type { RequestedNullifierType, VerificationConfig, VerifierMode } from "./types"

export const PROOF_SYSTEM = "zkpassport-noir-bb-v1"

/**
 * What a client hands over once a request is proven. Opaque to an integration: pass it to
 * `verify()` as received.
 */
export type ProofEnvelope = {
  system: typeof PROOF_SYSTEM
  circuitVersion: string
  mode: ProofMode
  proofs: ProofResult[]
  /**
   * Temporary: the result in the legacy layout, which verification still reads from the client.
   * Goes away once the result is derived from the proofs alone, so do not read it.
   */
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

/** The arguments of `verify()` in the request's own shape: the same query or policy, and service. */
export type VerifyRequest = {
  proof: ProofEnvelope
  service?: ServiceConfig
  /** Verification settings such as the RPC URL, see {@link VerificationConfig}. */
  overrides?: VerificationConfig
} & ({ query: PublicQuery; policyId?: never } | { policyId: string; query?: never })

type DateString = string

/**
 * What the proofs established, keyed like the query. A check echoes the parameters that were
 * proven and a disclosure carries its `value`; dates are `YYYY-MM-DD`.
 */
export type PublicQueryResult = {
  age?: { min?: number; max?: number }
  birthdate?: { min?: DateString; max?: DateString; value?: DateString }
  expiry_date?: { min?: DateString; max?: DateString; value?: DateString }
  nationality?: { included?: string[]; excluded?: string[]; value?: string }
  issuing_country?: { included?: string[]; excluded?: string[]; value?: string }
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
  /** Absent when the service asked for no unique identifier. */
  uniqueIdentifier?: string
  result: PublicQueryResult
  /**
   * The data the proof is bound to. It is whatever the client committed, so compare it with the
   * account or nonce you expected before relying on the result.
   */
  bind?: PublicBoundData
}

/** The arguments of `verify()` in its original form. */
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

function dropUndefined<T extends object>(value: T): T {
  for (const key of Object.keys(value) as Array<keyof T>) {
    if (value[key] === undefined) delete value[key]
  }
  return value
}

/**
 * Map a {@link VerifyRequest} to the arguments of the original `verify()`. A dashboard policy,
 * already resolved, replaces the query and is the default scope.
 */
export function toLegacyVerifyArguments(
  request: Pick<VerifyRequest, "proof" | "query" | "service" | "overrides">,
  policy?: { id: string; query: WireQuery },
): LegacyVerifyArguments {
  const { proof, service = {} } = request
  if (!proof || typeof proof !== "object") {
    throw new ZKPassportVerifyError("invalid-request", "verify() requires a `proof` envelope.")
  }
  if (proof.system !== PROOF_SYSTEM) {
    throw new ZKPassportVerifyError(
      "invalid-request",
      `Unknown proof system "${String(proof.system)}". This SDK verifies "${PROOF_SYSTEM}".`,
    )
  }
  if (!Array.isArray(proof.proofs)) {
    throw new ZKPassportVerifyError("invalid-request", "The proof envelope has no `proofs` array.")
  }
  if (!proof.queryResult || typeof proof.queryResult !== "object") {
    throw new ZKPassportVerifyError(
      "invalid-request",
      "The proof envelope has no `queryResult`. This SDK version still needs it to verify, so " +
        "pass the envelope exactly as the client produced it.",
    )
  }
  if (!request.query && !policy) {
    throw new ZKPassportVerifyError("invalid-request", "A query or a policyId is required.")
  }
  if (request.query && policy) {
    throw new ZKPassportVerifyError(
      "invalid-request",
      "A policyId carries its own query; remove the query option or drop the policyId.",
    )
  }
  const identifier = service.uniqueIdentifierType
  if (identifier !== undefined && !(identifier in UNIQUE_IDENTIFIER_TYPES)) {
    throw new ZKPassportVerifyError(
      "invalid-request",
      `Unknown uniqueIdentifierType "${String(identifier)}". Use "salted", "non-salted" or "none".`,
    )
  }

  const { bind: _, ...conditions } = policy ? policy.query : toWireQuery(request.query ?? {})
  const originalQuery: WireQuery = conditions
  // The bound data is not an input: it is taken from what the client reports and the checks then
  // hold it to the proofs' committed value, so the caller compares the returned `bind` instead
  if (proof.queryResult.bind) originalQuery.bind = proof.queryResult.bind

  return dropUndefined<LegacyVerifyArguments>({
    proofs: proof.proofs,
    originalQuery,
    queryResult: proof.queryResult,
    validity: service.validity,
    scope: service.scope ?? policy?.id,
    devMode: service.devMode,
    uniqueIdentifierType: identifier ? UNIQUE_IDENTIFIER_TYPES[identifier] : undefined,
    config: request.overrides,
    allowedVerificationMethods: service.allowedVerificationMethods,
  })
}

const DAY_MS = 24 * 60 * 60 * 1000

function toDateString(date: Date | string | number, offsetDays = 0): DateString {
  return new Date(new Date(date).getTime() + offsetDays * DAY_MS).toISOString().slice(0, 10)
}

type Check<T> = { expected: T; result: boolean } | undefined

// A check that did not pass is never compared with the proofs, so only passed ones are echoed
function proven<T>(check: Check<T>): T | undefined {
  return check?.result === true ? check.expected : undefined
}

function agePublicResult(age: NonNullable<QueryResult["age"]>): PublicQueryResult["age"] {
  const eq = proven(age.eq)
  const gt = proven(age.gt)
  const lt = proven(age.lt)
  const range = proven(age.range)
  return dropUndefined({
    min: proven(age.gte) ?? (gt !== undefined ? gt + 1 : undefined) ?? range?.[0] ?? eq,
    max: proven(age.lte) ?? (lt !== undefined ? lt - 1 : undefined) ?? range?.[1] ?? eq,
  })
}

function datePublicResult(
  date: NonNullable<QueryResult["birthdate" | "expiry_date"]>,
): PublicQueryResult["birthdate"] {
  const gte = proven(date.gte)
  const gt = proven(date.gt)
  const lte = proven(date.lte)
  const lt = proven(date.lt)
  const range = proven(date.range)
  const value = date.disclose?.result ?? proven(date.eq)
  const min = gte ?? range?.[0]
  const max = lte ?? range?.[1]
  return dropUndefined({
    min: min !== undefined ? toDateString(min) : gt !== undefined ? toDateString(gt, 1) : undefined,
    max:
      max !== undefined ? toDateString(max) : lt !== undefined ? toDateString(lt, -1) : undefined,
    value: value !== undefined ? toDateString(value) : undefined,
  })
}

function countryPublicResult(
  country: NonNullable<QueryResult["nationality" | "issuing_country"]>,
): PublicQueryResult["nationality"] {
  return dropUndefined({
    included: proven(country.in) as string[] | undefined,
    excluded: proven(country.out) as string[] | undefined,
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
] as const satisfies readonly DisclosableIDCredential[]

/**
 * Convert a verified result from the legacy layout to the public one. Bound data is left out: it
 * is returned beside the result, see {@link fromWireBind}.
 */
export function toPublicResult(queryResult: QueryResult): PublicQueryResult {
  const result: PublicQueryResult = {}
  const set = <K extends keyof PublicQueryResult>(key: K, value: PublicQueryResult[K]) => {
    if (value && (value === true || Object.keys(value).length > 0)) result[key] = value
  }

  if (queryResult.age) set("age", agePublicResult(queryResult.age))
  if (queryResult.birthdate) set("birthdate", datePublicResult(queryResult.birthdate))
  if (queryResult.expiry_date) set("expiry_date", datePublicResult(queryResult.expiry_date))
  if (queryResult.nationality) set("nationality", countryPublicResult(queryResult.nationality))
  if (queryResult.issuing_country) {
    set("issuing_country", countryPublicResult(queryResult.issuing_country))
  }
  for (const key of DISCLOSE_ONLY) {
    const value = queryResult[key]?.disclose?.result ?? proven(queryResult[key]?.eq)
    if (value !== undefined) result[key] = { value }
  }
  if (queryResult.sanctions?.passed === true) result.sanctions = true
  if (queryResult.facematch?.passed === true) {
    result.facematch = { mode: queryResult.facematch.mode }
  }
  return result
}

/** The bound data of a verified result in its public names, or nothing when none was bound. */
export function toPublicBind(queryResult: QueryResult): PublicBoundData | undefined {
  if (!queryResult.bind) return undefined
  const bind = fromWireBind(queryResult.bind)
  return Object.keys(bind).length > 0 ? bind : undefined
}
