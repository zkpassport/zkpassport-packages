import { describe, expect, test } from "bun:test"
import {
  countryCodeAlpha2ToAlpha3,
  countryCodeAlpha3ToAlpha2,
  isIssuerCode,
  isNationalityCode,
} from "./country"

describe("country table", () => {
  test("separates nationalities from issuers", () => {
    for (const code of ["IND", "TWN", "RKS", "PSE", "VAT"]) {
      expect(isNationalityCode(code)).toBe(true)
      expect(isIssuerCode(code)).toBe(true)
    }
    for (const code of ["HKG", "MAC", "PRI", "UNO"]) {
      expect(isNationalityCode(code)).toBe(false)
      expect(isIssuerCode(code)).toBe(true)
    }
    for (const code of ["GBN", "GBD", "XXA", "XXX"]) {
      expect(isNationalityCode(code)).toBe(true)
      expect(isIssuerCode(code)).toBe(false)
    }
    for (const code of ["ESH", "XCT", "ABK", "XOM", "ZKR"]) {
      expect(isNationalityCode(code)).toBe(false)
      expect(isIssuerCode(code)).toBe(false)
    }
  })

  test("keeps the ISO conversions the registry relies on", () => {
    expect(countryCodeAlpha2ToAlpha3("KS")).toBe("XKX")
    expect(countryCodeAlpha3ToAlpha2("XKX")).toBe("KS")
    expect(countryCodeAlpha3ToAlpha2("RKS")).toBe("XK")
    expect(countryCodeAlpha3ToAlpha2("GBN")).toBeUndefined()
  })
})
