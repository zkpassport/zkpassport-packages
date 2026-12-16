import { describe, expect, test } from "bun:test"
import {
  countryCodeAlpha2ToAlpha3,
  countryCodeAlpha3ToAlpha2,
  countryCodeAlpha3ToName,
  countryCodeFromName,
  isIssuerCode,
  isNationalityCode,
} from "./country"

describe("country table", () => {
  test("names countries by their short name, under every code they carry", () => {
    expect(countryCodeAlpha3ToName("KOR")).toBe("South Korea")
    expect(countryCodeAlpha3ToName("syr")).toBe("Syria")
    expect(countryCodeAlpha3ToName("RKS")).toBe("Kosovo")
    expect(countryCodeAlpha3ToName("XKX")).toBe("Kosovo")
    expect(countryCodeAlpha3ToName("D<<")).toBe("Germany")
    expect(countryCodeAlpha3ToName("GBN")).toBe("British National (Overseas)")
    expect(countryCodeAlpha3ToName("ABK")).toBeUndefined()
  })

  test("resolves names and aliases to codes", () => {
    expect(countryCodeFromName("South Korea")).toBe("KOR")
    expect(countryCodeFromName("Korea, Republic of")).toBe("KOR")
    expect(countryCodeFromName("turkey")).toBe("TUR")
    expect(countryCodeFromName("Taiwan, Province of China")).toBe("TWN")
    expect(countryCodeFromName("Kosovo")).toBe("RKS")
    expect(countryCodeFromName("Atlantis")).toBeUndefined()
  })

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
