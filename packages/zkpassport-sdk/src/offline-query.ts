import { Alpha3Code, getAlpha3Code, registerLocale } from "i18n-iso-countries"
import i18en from "i18n-iso-countries/langs/en.json"
import type {
  BoundData,
  CountryName,
  DisclosableIDCredential,
  FacematchMode,
  IDCredential,
  IDCredentialValue,
  NumericalIDCredential,
  Query,
  SanctionsCountries,
  SanctionsLists,
  SupportedChain,
} from "@zkpassport/utils"
import type { OfflineQueryBuilderResult, QueryBuilder } from "./types"

// Country-name normalization needs the English locale registered (idempotent)
registerLocale(i18en)

export function normalizeCountry(country: CountryName | Alpha3Code) {
  if (country === "Zero Knowledge Republic") {
    return "ZKR"
  }
  let normalizedCountry: Alpha3Code | "ZKR" | undefined = undefined
  const alpha3 = getAlpha3Code(country as CountryName, "en") as Alpha3Code | "ZKR" | undefined
  normalizedCountry = alpha3 || (country as Alpha3Code) || "ZKR"
  return normalizedCountry as Alpha3Code | "ZKR"
}

/** The fields a country list can apply to: the ID's, or a self-declared address's country */
export type CountryListKey = "nationality" | "issuing_country" | "address_country"

export function countryListCompare(
  fnName: "in" | "out",
  key: CountryListKey,
  countries: (CountryName | Alpha3Code)[],
  requestId: string,
  requestIdToConfig: Record<string, Query>,
) {
  const value = countries.map((country) => normalizeCountry(country)) as Alpha3Code[]
  if (key === "address_country") {
    requestIdToConfig[requestId].address_country = {
      ...requestIdToConfig[requestId].address_country,
      [fnName]: value,
    }
  } else {
    generalCompare(fnName, key, value, requestId, requestIdToConfig)
  }
}

export function discloseCompare(
  key: DisclosableIDCredential | "address",
  requestId: string,
  requestIdToConfig: Record<string, Query>,
) {
  if (key === "address") {
    requestIdToConfig[requestId].address = {
      ...requestIdToConfig[requestId].address,
      disclose: true,
    }
  } else {
    requestIdToConfig[requestId][key] = { ...requestIdToConfig[requestId][key], disclose: true }
  }
}

export function numericalCompare(
  fnName: "gte" | "gt" | "lte" | "lt",
  key: NumericalIDCredential,
  value: number | Date,
  requestId: string,
  requestIdToConfig: Record<string, Query>,
) {
  requestIdToConfig[requestId][key] = {
    ...requestIdToConfig[requestId][key],
    [fnName]: value,
  }
}

export function rangeCompare(
  key: NumericalIDCredential,
  value: [number | Date, number | Date],
  requestId: string,
  requestIdToConfig: Record<string, Query>,
) {
  requestIdToConfig[requestId][key] = {
    ...requestIdToConfig[requestId][key],
    range: value,
  }
}

export function generalCompare(
  fnName: "in" | "out" | "eq",
  key: IDCredential,
  value: any, // eslint-disable-line
  requestId: string,
  requestIdToConfig: Record<string, Query>,
) {
  requestIdToConfig[requestId][key] = {
    ...requestIdToConfig[requestId][key],
    [fnName]: value,
  }
}

// Same Query output as request()'s builder, with no bridge/network/class deps
export function createOfflineQuery(): QueryBuilder<"offline"> {
  const config: Record<string, Query> = { query: {} }
  const topic = "query"
  let hasConditions = false

  const assertNotPolicyLocked = (method: string) => {
    if (config[topic].policy) {
      throw new Error(
        `Cannot call .${method}() on a policy-driven query. The query for policy '${config[topic].policy}' is immutable.`,
      )
    }
    hasConditions = true
  }

  const builder: QueryBuilder<"offline"> = {
    eq: <T extends IDCredential>(key: T, value: IDCredentialValue<T>) => {
      assertNotPolicyLocked("eq")
      if (key === "issuing_country" || key === "nationality") {
        value = normalizeCountry(value as CountryName) as IDCredentialValue<T>
      }
      generalCompare("eq", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    gte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
      assertNotPolicyLocked("gte")
      numericalCompare("gte", key, value, topic, config)
      if (key === "age" && ((value as number) < 1 || (value as number) >= 100)) {
        throw new Error("Age must be between 1 and 99 (inclusive)")
      }
      return builder as unknown as QueryBuilder
    },
    gt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
      assertNotPolicyLocked("gt")
      numericalCompare("gt", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    lte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
      assertNotPolicyLocked("lte")
      numericalCompare("lte", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    lt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
      assertNotPolicyLocked("lt")
      numericalCompare("lt", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    range: <T extends NumericalIDCredential>(
      key: T,
      start: IDCredentialValue<T>,
      end: IDCredentialValue<T>,
    ) => {
      assertNotPolicyLocked("range")
      rangeCompare(key, [start, end], topic, config)
      return builder as unknown as QueryBuilder
    },
    in: (key: CountryListKey, value: (CountryName | Alpha3Code)[]) => {
      assertNotPolicyLocked("in")
      countryListCompare("in", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    out: (key: CountryListKey, value: (CountryName | Alpha3Code)[]) => {
      assertNotPolicyLocked("out")
      countryListCompare("out", key, value, topic, config)
      return builder as unknown as QueryBuilder
    },
    disclose: (key: DisclosableIDCredential | "address") => {
      assertNotPolicyLocked("disclose")
      discloseCompare(key, topic, config)
      return builder as unknown as QueryBuilder
    },
    bind: <T extends keyof BoundData>(
      key: T,
      value: T extends "chain"
        ? SupportedChain
        : T extends "user_address"
          ? `0x${string}`
          : string | undefined,
    ) => {
      // Runtime payload: composes with policies (it only adds committed data)
      config[topic].bind = {
        ...config[topic].bind,
        [key]: value,
      }
      return builder as unknown as QueryBuilder
    },
    sanctions: (
      countries: SanctionsCountries = "all",
      lists: SanctionsLists = "all",
      options: { strict?: boolean } = { strict: true },
    ) => {
      assertNotPolicyLocked("sanctions")
      config[topic].sanctions = {
        ...config[topic].sanctions,
        countries,
        lists,
        strict: options.strict ?? true,
      }
      return builder as unknown as QueryBuilder
    },
    facematch: (mode: FacematchMode = "strict") => {
      assertNotPolicyLocked("facematch")
      config[topic].facematch = { mode }
      return builder as unknown as QueryBuilder
    },
    address: () => {
      assertNotPolicyLocked("address")
      config[topic].address = { ...config[topic].address }
      return builder as unknown as QueryBuilder
    },
    raw: (query: Query) => {
      assertNotPolicyLocked("raw")
      config[topic] = query
      return builder
    },
    policy: (id: string) => {
      if (typeof id !== "string" || id.length === 0) {
        throw new Error(".policy() requires a non-empty string id.")
      }
      if (config[topic].policy) {
        throw new Error(
          `Cannot call .policy() more than once on a request (already set to '${config[topic].policy}').`,
        )
      }
      if (hasConditions) {
        throw new Error(
          "Cannot combine .policy() with builder methods like .gte()/.disclose()/etc.",
        )
      }
      config[topic].policy = id
      return builder
    },
    done: (() => {
      return { query: config[topic] } satisfies OfflineQueryBuilderResult
    }) as QueryBuilder<"offline">["done"],
  }
  return builder
}
