import { describe, expect, test } from "bun:test"
import { sha256 } from "@noble/hashes/sha2.js"
import { encodeAddress } from "../proof-of-address"
import { VerificationMethod } from "../types/verification-method"
import { packBeBytesIntoField } from "../utils"
import {
  ADDRESS_COMMITTED_INPUTS_LENGTH,
  AddressHolderLink,
  type AddressParameters,
  AddressRecord,
  decodeAddressCommittedInputs,
  formatAddressCommittedInputs,
  getAddressEvmParameterCommitment,
  getAddressParameterCommitment,
  getAddressRequestInput,
  parseAddressCommittedInputs,
  ProofType,
  ProofTypeLength,
} from "."

const coreOnly: AddressParameters = {
  verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
  holderLink: AddressHolderLink.SAME_DOCUMENT,
  anchors: {
    kind: "attested",
    rootKeyLeaf: 11n,
    environment: 1n,
    appIdHash: 22n,
    integrityAnchor: 0n,
    revocationRoot: 0n,
  },
}

const everything: AddressParameters = {
  ...coreOnly,
  verificationMethod: VerificationMethod.SELF_DECLARED_IOS,
  disclosed: encodeAddress({ source: "regula", address: "51147 KÖLN\nHEIDESTRASSE 17" }),
  countryInclusion: ["FRA", "DEU"],
  countryExclusion: ["PRK", "IRN", "CUB"],
  location: { latitude: 50.93, longitude: 6.96, accuracyMeters: 3000, timestamp: 1796206947 },
}

describe("address committed inputs", () => {
  test("hold the core sub-record, then zeros to the fixed size", () => {
    const bytes = formatAddressCommittedInputs(coreOnly)
    expect(bytes.length).toBe(ADDRESS_COMMITTED_INPUTS_LENGTH)
    expect(Array.from(bytes.subarray(0, 6))).toEqual([
      AddressRecord.ADDRESS_CORE,
      0,
      132,
      0,
      200,
      1,
    ])
    expect(bytes.subarray(3 + 132).every((b) => b === 0)).toBe(true)
  })

  test("take 1,624 bytes with every sub-record, the exclusion list sorted", () => {
    const records = parseAddressCommittedInputs(formatAddressCommittedInputs(everything))
    expect([...records.keys()]).toEqual([
      AddressRecord.ADDRESS_CORE,
      AddressRecord.ADDRESS_DISCLOSE,
      AddressRecord.ADDRESS_COUNTRY_INCLUSION,
      AddressRecord.ADDRESS_COUNTRY_EXCLUSION,
      AddressRecord.ADDRESS_LOCATION,
    ])
    const used = [...records.values()].reduce((sum, value) => sum + 3 + value.length, 0)
    expect(used).toBe(1624)
    const decode = (tag: AddressRecord) =>
      new TextDecoder().decode(records.get(tag)!.subarray(0, 9))
    expect(decode(AddressRecord.ADDRESS_COUNTRY_INCLUSION)).toBe("FRADEU\0\0\0")
    expect(decode(AddressRecord.ADDRESS_COUNTRY_EXCLUSION)).toBe("CUBIRNPRK")
  })

  test("are the same bytes for a request whether or not later sub-records exist", () => {
    const withoutExclusion = { ...everything, countryExclusion: undefined }
    const full = formatAddressCommittedInputs(everything)
    const partial = formatAddressCommittedInputs(withoutExclusion)
    expect(partial.subarray(0, 997)).toEqual(full.subarray(0, 997))
    expect(partial.subarray(997, 1021)).toEqual(full.subarray(1600, 1624))
  })

  test("carry a reading exactly when the address is self-declared", () => {
    expect(() => formatAddressCommittedInputs({ ...everything, location: undefined })).toThrow(
      "A self-declared address carries a location reading",
    )
    expect(() =>
      formatAddressCommittedInputs({ ...coreOnly, location: everything.location }),
    ).toThrow("A self-declared address carries a location reading")
  })

  test("refuse an unknown or repeated tag, a wrong length, trailing bytes and a missing core", () => {
    const valid = formatAddressCommittedInputs(coreOnly)
    const after = 3 + 132
    const withByte = (offset: number, value: number) => {
      const bytes = valid.slice()
      bytes[offset] = value
      return bytes
    }

    const unknown = withByte(after, 6)
    unknown.set([0, 1, 9], after + 1)
    expect(() => parseAddressCommittedInputs(unknown)).toThrow("Unknown or repeated")

    const repeated = valid.slice()
    repeated.set(valid.subarray(0, after), after)
    expect(() => parseAddressCommittedInputs(repeated)).toThrow("Unknown or repeated")

    expect(() => parseAddressCommittedInputs(withByte(2, 133))).toThrow("has length 133")
    expect(() => parseAddressCommittedInputs(withByte(2047, 1))).toThrow("after the last")

    const noCore = new Uint8Array(ADDRESS_COMMITTED_INPUTS_LENGTH)
    expect(() => parseAddressCommittedInputs(noCore)).toThrow("no core")
    expect(() => parseAddressCommittedInputs(valid.subarray(0, 2047))).toThrow("not 2048")
  })

  test("refuse an empty or oversized country list and a malformed code", () => {
    expect(() => formatAddressCommittedInputs({ ...coreOnly, countryInclusion: [] })).toThrow(
      "1 to 200 countries",
    )
    expect(() =>
      formatAddressCommittedInputs({
        ...coreOnly,
        countryExclusion: Array(201).fill("FRA"),
      }),
    ).toThrow("1 to 200 countries")
    expect(() =>
      formatAddressCommittedInputs({
        ...coreOnly,
        countryInclusion: ["fr" as "FRA"],
      }),
    ).toThrow("Not an alpha-3 country code")
  })

  test("put the Aadhaar registry root first and leave a chip's anchors empty", () => {
    const aadhaar = formatAddressCommittedInputs({
      ...coreOnly,
      verificationMethod: VerificationMethod.UIDAI_AADHAAR,
      anchors: { kind: "aadhaar", certificateRegistryRoot: 0xabn },
    })
    expect(aadhaar[3 + 3 + 31]).toBe(0xab)
    expect(aadhaar.subarray(3 + 3 + 32, 3 + 132).every((b) => b === 0)).toBe(true)

    const chip = formatAddressCommittedInputs({
      ...coreOnly,
      verificationMethod: VerificationMethod.ICAO_CHIP,
      anchors: { kind: "chip" },
    })
    expect(chip.subarray(3 + 3, 3 + 132).every((b) => b === 0)).toBe(true)
  })
})

describe("decoding address committed inputs", () => {
  test("gives back the parameters they were formatted from, the exclusion list sorted", () => {
    expect(decodeAddressCommittedInputs(formatAddressCommittedInputs(everything))).toEqual({
      ...everything,
      countryExclusion: ["CUB", "IRN", "PRK"],
    })
    expect(decodeAddressCommittedInputs(formatAddressCommittedInputs(coreOnly))).toEqual(coreOnly)
  })

  test("reads the anchors as the method's family has them", () => {
    const aadhaar: AddressParameters = {
      ...coreOnly,
      verificationMethod: VerificationMethod.UIDAI_AADHAAR,
      anchors: { kind: "aadhaar", certificateRegistryRoot: 0xabn },
    }
    const chip: AddressParameters = {
      ...coreOnly,
      verificationMethod: VerificationMethod.ICAO_CHIP,
      anchors: { kind: "chip" },
    }
    expect(decodeAddressCommittedInputs(formatAddressCommittedInputs(aadhaar))).toEqual(aadhaar)
    expect(decodeAddressCommittedInputs(formatAddressCommittedInputs(chip))).toEqual(chip)
  })

  test("refuses an unknown method or holder link", () => {
    const bytes = formatAddressCommittedInputs(coreOnly)
    const unknownMethod = bytes.slice()
    unknownMethod[4] = 99
    expect(() => decodeAddressCommittedInputs(unknownMethod)).toThrow("Unknown verification method")
    const unknownLink = bytes.slice()
    unknownLink[5] = 3
    expect(() => decodeAddressCommittedInputs(unknownLink)).toThrow("Unknown address holder link")
  })
})

describe("address request input", () => {
  test("carries the country lists as the committed inputs do, the exclusion list sorted", () => {
    const input = getAddressRequestInput({
      address: { disclose: true },
      address_country: { in: ["FRA", "DEU"], out: ["PRK", "IRN", "CUB"] },
    })
    const records = parseAddressCommittedInputs(formatAddressCommittedInputs(everything))

    expect(input.disclose).toBe(true)
    expect(input.include_countries).toBe(true)
    expect(input.exclude_countries).toBe(true)
    expect(input.country_inclusion).toEqual(
      Array.from(records.get(AddressRecord.ADDRESS_COUNTRY_INCLUSION)!),
    )
    expect(input.country_exclusion).toEqual(
      Array.from(records.get(AddressRecord.ADDRESS_COUNTRY_EXCLUSION)!),
    )
  })

  test("leaves the flags off and the lists zero when the request asks for neither", () => {
    const input = getAddressRequestInput({ address: {} })

    expect(input).toEqual({
      disclose: false,
      include_countries: false,
      country_inclusion: new Array(600).fill(0),
      exclude_countries: false,
      country_exclusion: new Array(600).fill(0),
    })
  })
})

describe("address parameter commitment", () => {
  test("its length entry is the buffer, in bytes and in 31-byte fields", () => {
    expect(ProofTypeLength[ProofType.ADDRESS]).toEqual({
      evm: ADDRESS_COMMITTED_INPUTS_LENGTH,
      standard: Math.ceil(ADDRESS_COMMITTED_INPUTS_LENGTH / 31),
    })
  })

  test("the EVM form is SHA-256 over type, length and the committed inputs", async () => {
    const expected = packBeBytesIntoField(
      sha256(new Uint8Array([12, 0x08, 0x00, ...formatAddressCommittedInputs(everything)])),
      31,
    )
    expect(await getAddressEvmParameterCommitment(everything)).toBe(expected)
  })

  test("changes with any parameter", async () => {
    const commitments = await Promise.all(
      [coreOnly, everything, { ...everything, holderLink: AddressHolderLink.FACE_MATCH }].map(
        getAddressParameterCommitment,
      ),
    )
    expect(new Set(commitments).size).toBe(3)
  })
})
