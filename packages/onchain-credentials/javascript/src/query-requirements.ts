import { countryCodeAlpha3ToAlpha2, type IDCredentialConfig, type Query } from "@zkpassport/utils"
import type { CredentialPolicyRequirements } from "./index"

/** A check of an SDK query that a credential policy cannot carry, e.g. `issuing_country` `in`. */
type UnsupportedQueryCheck = {
  field: string
  method: string
}

const CARRIED_FIELDS: ReadonlySet<string> = new Set<keyof Query>([
  "age",
  "nationality",
  "sanctions",
  "facematch",
  "address",
])

/**
 * Translate an SDK query into credential policy requirements, or list the checks that no
 * credential policy can carry. Accepted verification methods are not part of a query, so the
 * requirements leave them unset.
 */
export function credentialRequirementsFromQuery(
  query: Query,
): { requirements: CredentialPolicyRequirements } | { unsupported: UnsupportedQueryCheck[] } {
  const unsupported: UnsupportedQueryCheck[] = []
  const requirements: CredentialPolicyRequirements = {
    minAge: 0,
    includedNationalities: [],
    excludedNationalities: [],
  }

  for (const [method, value] of definedEntries(query.age)) {
    if (method === "gte" && isUint8(value)) {
      requirements.minAge = value
    } else {
      unsupported.push({ field: "age", method })
    }
  }

  const nationality = nationalityLists(query.nationality)
  requirements.includedNationalities = nationality.included
  requirements.excludedNationalities = nationality.excluded
  unsupported.push(...nationality.unsupported)

  if (query.sanctions) {
    requirements.sanctionsMode = query.sanctions.strict ? "strict" : "normal"
  }

  if (query.facematch) {
    if (query.facematch.mode === "strict" || query.facematch.mode === "regular") {
      requirements.facematchMode = query.facematch.mode
    } else {
      unsupported.push({ field: "facematch", method: "mode" })
    }
  }

  // issue() publishes the proof's inputs, so a policy never asks for the address itself
  if (query.address?.disclose) {
    unsupported.push({ field: "address", method: "disclose" })
  } else if (query.address) {
    requirements.address = {}
  }

  for (const [field, config] of Object.entries(query)) {
    if (CARRIED_FIELDS.has(field) || config === undefined) {
      continue
    }
    const methods = typeof config === "object" && config !== null ? Object.keys(config) : [""]
    unsupported.push(...methods.map((method) => ({ field, method })))
  }

  return unsupported.length > 0 ? { unsupported } : { requirements }
}

/**
 * Translate credential policy requirements into the SDK query that checks the same things, the
 * inverse of `credentialRequirementsFromQuery`. Accepted verification methods are not part of a
 * query, so they are left out.
 */
export function credentialQueryFromRequirements(requirements: CredentialPolicyRequirements): Query {
  const query: Query = {}

  if (requirements.minAge > 0) {
    query.age = { gte: requirements.minAge }
  }

  const nationality: IDCredentialConfig = {}
  if (requirements.includedNationalities.length > 0) {
    nationality.in = [...requirements.includedNationalities]
  }
  if (requirements.excludedNationalities.length > 0) {
    nationality.out = [...requirements.excludedNationalities]
  }
  if (Object.keys(nationality).length > 0) {
    query.nationality = nationality
  }

  if (requirements.sanctionsMode) {
    query.sanctions = {
      countries: "all",
      lists: "all",
      strict: requirements.sanctionsMode === "strict",
    }
  }

  if (requirements.facematchMode) {
    query.facematch = { mode: requirements.facematchMode }
  }

  if (requirements.address) {
    query.address = {}
  }

  return query
}

/**
 * The sorted nationality lists a credential policy checks for a query's nationality config, and the
 * nationality checks it cannot carry.
 */
function nationalityLists(config: IDCredentialConfig | undefined): {
  included: string[]
  excluded: string[]
  unsupported: UnsupportedQueryCheck[]
} {
  const included = new Set<string>()
  const excluded = new Set<string>()
  const unsupported: UnsupportedQueryCheck[] = []
  for (const [method, value] of definedEntries(config)) {
    const countries = method === "eq" ? [value] : value
    const target =
      method === "out" ? excluded : method === "in" || method === "eq" ? included : null
    // A query holds a nationality to both `eq` and `in`, but one included list would accept either.
    const eqBesideIn = method === "eq" && config?.in !== undefined
    // An empty `in` admits nobody, but an empty included list turns the nationality check off.
    const emptyIn = method === "in" && Array.isArray(countries) && countries.length === 0
    if (
      !target ||
      eqBesideIn ||
      emptyIn ||
      !Array.isArray(countries) ||
      !countries.every(isAlpha3Code)
    ) {
      unsupported.push({ field: "nationality", method })
      continue
    }
    countries.forEach((country) => target.add(country))
  }
  return { included: [...included].sort(), excluded: [...excluded].sort(), unsupported }
}

function definedEntries(config: IDCredentialConfig | undefined): [string, unknown][] {
  return Object.entries(config ?? {}).filter(([, value]) => value !== undefined)
}

function isUint8(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 255
}

function isAlpha3Code(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[A-Z]{3}$/.test(value) &&
    countryCodeAlpha3ToAlpha2(value) !== undefined
  )
}
