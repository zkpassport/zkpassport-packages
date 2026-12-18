import { describe, expect, test } from "bun:test"
import { type AadhaarData, buildAadhaarSignedData, parseAadhaarData } from "../circuits/aadhaar"
import { decodeCanonicalAddress, encodeAddress } from "."
import { MAX_CANONICAL_ADDRESS_BYTES, canonicalAddressBytes } from "./layout"

function tlv(tag: number, value: Uint8Array): Uint8Array {
  const tagBytes = tag > 0xff ? [tag >> 8, tag & 0xff] : [tag]
  const lengthBytes =
    value.length < 0x80
      ? [value.length]
      : value.length < 0x100
        ? [0x81, value.length]
        : [0x82, value.length >> 8, value.length & 0xff]
  return Uint8Array.from([...tagBytes, ...lengthBytes, ...value])
}

// A DG11 template with the given elements, each a tag and its text or the element's bytes
function dg11Of(...elements: ([number, string] | Uint8Array)[]): Uint8Array {
  const body = elements.flatMap((element) =>
    Array.from(
      element instanceof Uint8Array
        ? element
        : tlv(element[0], new TextEncoder().encode(element[1])),
    ),
  )
  return tlv(0x6b, Uint8Array.from(body))
}

function dg11Text(addressElement: string): string {
  return encodeAddress({ source: "dg11", dg11: dg11Of([0x5f42, addressElement]) }).text
}

function signedData(address: AadhaarData["address"]): Uint8Array {
  return buildAadhaarSignedData(
    {
      aadhaarLastDigits: "1234",
      signedAt: "20190308114407437",
      name: "Ramesh Kumar",
      dateOfBirth: "01-01-1990",
      gender: "M",
      address,
    },
    new Uint8Array(16),
  )
}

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
    const stored = JSON.parse('{"source":"utility_bill","lines":["HEIDESTRASSE 17"]}')
    expect(() => encodeAddress(stored)).toThrow("Unknown address source: utility_bill")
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

describe("encodeAddress from a chip's DG11", () => {
  test("splits the address element at ICAO's line separator", () => {
    const dg11 = dg11Of([0x5f0e, "MUSTERMANN<<ERIKA"], [0x5f42, "HEIDESTRASSE 17<51147 KOELN"])
    expect(encodeAddress({ source: "dg11", dg11 }).text).toBe("HEIDESTRASSE 17\n51147 KOELN")
  })

  test("drops empty lines wherever they are", () => {
    expect(dg11Text("HEIDESTRASSE 17<51147 KOELN<")).toBe("HEIDESTRASSE 17\n51147 KOELN")
    expect(dg11Text("HEIDESTRASSE 17<<51147 KOELN")).toBe("HEIDESTRASSE 17\n51147 KOELN")
  })

  test("keeps the text as signed: UTF-8, its spaces and its letter case", () => {
    expect(dg11Text("HEIDESTRASSE  17 <51147 KÖLN")).toBe("HEIDESTRASSE  17 \n51147 KÖLN")
  })

  test("keeps a leading byte order mark as signed, both ways", () => {
    expect(dg11Text("\uFEFFHEIDESTRASSE 17<51147 KOELN")).toBe("\uFEFFHEIDESTRASSE 17\n51147 KOELN")
    expect(decodeCanonicalAddress(Uint8Array.from([1, 0xef, 0xbb, 0xbf, 0x41])).text).toBe(
      "\uFEFFA",
    )
  })

  test("finds the address whatever the elements before it and their order", () => {
    const dateOfBirth = Uint8Array.from([0x5f, 0x2b, 0x04, 0x19, 0x64, 0x08, 0x12])
    const dg11 = dg11Of(dateOfBirth, [0x5f42, "HEIDESTRASSE 17<51147 KOELN"])
    expect(encodeAddress({ source: "dg11", dg11 }).text).toBe("HEIDESTRASSE 17\n51147 KOELN")
  })

  test("reads lengths in the long form", () => {
    const street = "A".repeat(150)
    expect(dg11Text(`${street}<51147 KOELN`)).toBe(`${street}\n51147 KOELN`)
  })

  test("refuses an address element the circuit can't hold, even when its text would fit", () => {
    const longest = "A".repeat(MAX_CANONICAL_ADDRESS_BYTES - 2)
    expect(dg11Text(`${longest}<`)).toBe(longest)
    expect(() => dg11Text(`<${longest}<`)).toThrow("DG11 address is too long")
  })

  test("refuses a DG11 with no address, a truncated one and bytes that aren't UTF-8", () => {
    expect(() =>
      encodeAddress({ source: "dg11", dg11: dg11Of([0x5f0e, "MUSTERMANN<<ERIKA"]) }),
    ).toThrow("DG11 has no address")
    const truncated = dg11Of([0x5f42, "HEIDESTRASSE 17"]).subarray(0, 10)
    expect(() => encodeAddress({ source: "dg11", dg11: truncated })).toThrow("DG11 is truncated")
    const latin1 = dg11Of(Uint8Array.from([0x5f, 0x42, 0x02, 0x4b, 0xd6]))
    expect(() => encodeAddress({ source: "dg11", dg11: latin1 })).toThrow()
  })

  test("refuses data that isn't a DG11", () => {
    expect(() => encodeAddress({ source: "dg11", dg11: tlv(0x61, new Uint8Array(3)) })).toThrow(
      "Not a DG11",
    )
  })
})

describe("encodeAddress from an Aadhaar Secure QR", () => {
  const address: AadhaarData["address"] = {
    careOf: "S/O Ramesh Kumar",
    district: "Bengaluru Urban",
    landmark: "",
    house: "No. 12",
    location: "Indiranagar",
    pinCode: "560038",
    postOffice: "Indiranagar",
    state: "Karnataka",
    street: "100 Feet Road",
    subDistrict: "",
    vtc: "Bengaluru",
  }

  test("joins the address fields in the QR's order and skips empty ones", () => {
    expect(encodeAddress({ source: "aadhaar", signedData: signedData(address) }).text).toBe(
      [
        "S/O Ramesh Kumar",
        "Bengaluru Urban",
        "No. 12",
        "Indiranagar",
        "560038",
        "Indiranagar",
        "Karnataka",
        "100 Feet Road",
        "Bengaluru",
      ].join("\n"),
    )
  })

  test("reads the same fields as the Aadhaar QR parser in versions 1 and 2", () => {
    const version2 = signedData(address)
    const version1 = version2.subarray(3).slice()
    for (const data of [version2, version1]) {
      const parsed = parseAadhaarData(data).address
      const fields = Object.values(parsed).filter((field) => field !== "")
      expect(encodeAddress({ source: "aadhaar", signedData: data }).text).toBe(fields.join("\n"))
    }
  })

  test("keeps a field's UTF-8 as signed", () => {
    const text = encodeAddress({
      source: "aadhaar",
      signedData: signedData({ ...address, street: "Mahatma Gāndhi  Road" }),
    }).text
    expect(text.split("\n")).toContain("Mahatma Gāndhi  Road")
  })

  test("refuses data with too few fields", () => {
    const tooShort = new TextEncoder().encode("V2\u00ff0\u00ff")
    expect(() => encodeAddress({ source: "aadhaar", signedData: tooShort })).toThrow(
      "Aadhaar QR data is too short for an address",
    )
  })
})

describe("canonicalAddressBytes", () => {
  test("is the version byte followed by the UTF-8 text", () => {
    const bytes = canonicalAddressBytes(encodeAddress({ source: "printed", address: "KÖLN\nDE" }))
    expect(Array.from(bytes)).toEqual([1, 0x4b, 0xc3, 0x96, 0x4c, 0x4e, 0x0a, 0x44, 0x45])
  })
})
