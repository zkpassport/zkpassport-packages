import { describe, expect, test } from "bun:test"
import { normalizeCountry } from "../src/offline-query"

describe("normalizeCountry", () => {
  test("resolves names to the code a document carries", () => {
    expect(normalizeCountry("Kosovo")).toBe("RKS")
    expect(normalizeCountry("Syria")).toBe("SYR")
    expect(normalizeCountry("South Korea")).toBe("KOR")
    expect(normalizeCountry("Korea, Republic of")).toBe("KOR")
    expect(normalizeCountry("Germany")).toBe("DEU")
    expect(normalizeCountry("Zero Knowledge Republic")).toBe("ZKR")
    expect(normalizeCountry("FRA")).toBe("FRA")
  })
})
