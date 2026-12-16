import { describe, expect, test } from "bun:test"
import { encodeAddress } from "."
import { MAX_CANONICAL_ADDRESS_BYTES, canonicalAddressBytes } from "./layout"

describe("encodeAddress", () => {
  test("keeps a printed address's lines in order", () => {
    expect(encodeAddress({ source: "printed", address: "51147 KÖLN\nHEIDESTRASSE 17" })).toEqual({
      version: 1,
      text: "51147 KÖLN\nHEIDESTRASSE 17",
    })
  })

  test("gives decomposed and composed accents the same text", () => {
    const decomposed = encodeAddress({ source: "printed", address: "51147 KÖLN" })
    const composed = encodeAddress({ source: "printed", address: "51147 KÖLN" })
    expect(decomposed.text).toBe(composed.text)
    expect(canonicalAddressBytes(decomposed)).toEqual(canonicalAddressBytes(composed))
  })

  test("collapses whitespace, trims lines and drops empty ones", () => {
    const address = "  23  STREET\tADDRESS \r\n\n  \rYOUR CITY WA   99999-0000 "
    expect(encodeAddress({ source: "printed", address }).text).toBe(
      "23 STREET ADDRESS\nYOUR CITY WA 99999-0000",
    )
  })

  test("keeps the lines a user typed, split at any line break inside one", () => {
    const typed = encodeAddress({
      source: "typed",
      lines: ["  Heidestraße  17 ", "51147 Köln\nGermany", ""],
    })
    expect(typed.text).toBe("Heidestraße 17\n51147 Köln\nGermany")
  })

  test("refuses a typed address with no text", () => {
    expect(() => encodeAddress({ source: "typed", lines: ["  ", ""] })).toThrow(
      "Address has no text",
    )
  })

  test("prints a licence barcode's city, state and postal code on one line, after any second street line", () => {
    const licence = encodeAddress({
      source: "aamva",
      dag: "655 WEST OLIVE AVE",
      dah: "APT 4",
      dai: "FRESNO",
      daj: "CA",
      dak: "937280000  ",
    })
    expect(licence.text).toBe("655 WEST OLIVE AVE\nAPT 4\nFRESNO CA 93728")
  })

  test("prints a licence's postal code as the card does", () => {
    const withPostalCode = (dak: string) =>
      encodeAddress({ source: "aamva", dag: "1 MAIN ST", dai: "TOWN", daj: "XX", dak }).text
    expect(withPostalCode("958221234  ")).toBe("1 MAIN ST\nTOWN XX 95822-1234")
    expect(withPostalCode("95822")).toBe("1 MAIN ST\nTOWN XX 95822")
    expect(withPostalCode("M5V3L9     ")).toBe("1 MAIN ST\nTOWN XX M5V 3L9")
  })

  test("refuses evidence from an unknown source", () => {
    const stored = JSON.parse('{"source":"dg11","lines":["HEIDESTRASSE 17"]}')
    expect(() => encodeAddress(stored)).toThrow("Unknown address source: dg11")
  })

  test("refuses control characters and text that isn't well-formed Unicode", () => {
    expect(() => encodeAddress({ source: "printed", address: "\u0000" })).toThrow(
      "Address has a control character",
    )
    expect(() => encodeAddress({ source: "printed", address: "HEIDESTRASSE 17\u001c" })).toThrow(
      "Address has a control character",
    )
    expect(() => encodeAddress({ source: "printed", address: "HEIDESTRASSE 17\ud800" })).toThrow(
      "Address isn't well-formed Unicode",
    )
  })

  test("refuses C1 controls and invisible formatting characters, and keeps joiners", () => {
    expect(() => encodeAddress({ source: "printed", address: "MAIN ST\u0085APT 4" })).toThrow(
      "Address has a control character",
    )
    expect(() => encodeAddress({ source: "printed", address: "MAIN ST\u202eLIVE" })).toThrow(
      "Address has an invisible formatting character",
    )
    expect(() => encodeAddress({ source: "printed", address: "\u200b" })).toThrow(
      "Address has an invisible formatting character",
    )
    expect(() => encodeAddress({ source: "printed", address: "\u200d" })).toThrow(
      "Address has no text",
    )
    expect(
      encodeAddress({ source: "printed", address: "\u0645\u06cc\u200c\u0631\u0648\u0645" }).text,
    ).toBe("\u0645\u06cc\u200c\u0631\u0648\u0645")
  })

  test("refuses an address with no text", () => {
    expect(() => encodeAddress({ source: "printed", address: " \n\t\n" })).toThrow(
      "Address has no text",
    )
  })

  test("accepts an address that fills the circuit's buffer and refuses one byte more", () => {
    const fits = "A".repeat(MAX_CANONICAL_ADDRESS_BYTES - 1)
    expect(encodeAddress({ source: "printed", address: fits }).text).toBe(fits)
    expect(() => encodeAddress({ source: "printed", address: `${fits}A` })).toThrow(
      "257 bytes, over the 256-byte limit",
    )
    expect(() =>
      encodeAddress({ source: "printed", address: "Ö".repeat(MAX_CANONICAL_ADDRESS_BYTES / 2) }),
    ).toThrow("over the 256-byte limit")
  })
})

describe("canonicalAddressBytes", () => {
  test("is the version byte followed by the UTF-8 text", () => {
    const bytes = canonicalAddressBytes(encodeAddress({ source: "printed", address: "KÖLN\nDE" }))
    expect(Array.from(bytes)).toEqual([1, 0x4b, 0xc3, 0x96, 0x4c, 0x4e, 0x0a, 0x44, 0x45])
  })
})
