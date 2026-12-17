import { describe, expect, test } from "bun:test"
import {
  ADDRESS_CLIENT_DATA_MAX_LEN,
  type AddressStatement,
  decodeAddressClientData,
  encodeAddress,
  encodeAddressClientData,
  getAddressLocationBytes,
  getAddressLocationFromBytes,
} from "."
import { getAddressStatementBytes } from "./layout"
import { VerificationTier } from "../types/verification-method"

const address = encodeAddress({ source: "printed", address: "51147 KÖLN\nHEIDESTRASSE 17" })
const identityDg1 = new Uint8Array(93).fill(0x3c)
const document: AddressStatement = { tier: VerificationTier.DEVICE_ATTESTED, address, identityDg1 }
const reading = { latitude: 50.93, longitude: 6.96, accuracyMeters: 3000, timestamp: 1796206947 }
const selfDeclared = {
  tier: VerificationTier.SELF_DECLARED as const,
  address,
  identityDg1,
  location: reading,
}
const sha256Digest = { algorithm: "sha256" as const, digest: new Uint8Array(32).fill(7) }

describe("address statement", () => {
  test("lays out length, padded address, padded DG1 and reading", () => {
    const bytes = getAddressStatementBytes(document)
    expect(bytes.length).toBe(374)
    expect(Array.from(bytes.subarray(0, 4))).toEqual([0, 28, 1, 0x35])
    expect(bytes.subarray(30, 258).every((b) => b === 0)).toBe(true)
    expect(bytes.subarray(258, 351).every((b) => b === 0x3c)).toBe(true)
    expect(Array.from(bytes.subarray(351, 353))).toEqual([0, 0])
    expect(bytes.subarray(353).every((b) => b === 0)).toBe(true)
  })

  test("carries the reading only for a self-declared address", () => {
    const bytes = getAddressStatementBytes(selfDeclared)
    expect(bytes[353]).toBe(1)
    expect(bytes.subarray(353)).toEqual(getAddressLocationBytes(reading))
  })

  test("encodes a location reading in 1e-5 degrees, signed, with accuracy and time", () => {
    const bytes = getAddressLocationBytes({
      latitude: -33.86882,
      longitude: 151.20929,
      accuracyMeters: 3000,
      timestamp: 1796206947,
    })
    const view = new DataView(bytes.buffer)
    expect(bytes[0]).toBe(1)
    expect(view.getInt32(1)).toBe(-3386882)
    expect(view.getInt32(5)).toBe(15120929)
    expect(view.getUint32(9)).toBe(3000)
    expect(view.getBigUint64(13)).toBe(1796206947n)
    expect(() =>
      getAddressLocationBytes({ latitude: 91, longitude: 0, accuracyMeters: 1, timestamp: 0 }),
    ).toThrow("Coordinate out of range")
  })

  test("refuses to decode a coordinate out of range", () => {
    const bytes = getAddressLocationBytes({
      latitude: 90,
      longitude: 180,
      accuracyMeters: 1,
      timestamp: 0,
    })
    expect(getAddressLocationFromBytes(bytes).latitude).toBe(90)

    new DataView(bytes.buffer).setInt32(1, 9_000_001)
    expect(() => getAddressLocationFromBytes(bytes)).toThrow("Coordinate out of range")
    new DataView(bytes.buffer).setInt32(1, 0)
    new DataView(bytes.buffer).setInt32(5, -18_000_001)
    expect(() => getAddressLocationFromBytes(bytes)).toThrow("Coordinate out of range")
  })
})

describe("address client data", () => {
  test("is a ZKPassportAppAttest of the address type with the [2] alternative", () => {
    const clientData = encodeAddressClientData({
      appVersion: "1.6.5",
      statement: document,
      identityDg2Hash: sha256Digest,
    })
    // SEQUENCE, version 1, appVersion "1.6.5", attestationType 3, then [2]
    expect(clientData[0]).toBe(0x30)
    expect(Array.from(clientData.subarray(2, 5))).toEqual([0x02, 0x01, 0x01])
    expect(Array.from(clientData.subarray(5, 12))).toEqual([0x0c, 5, 0x31, 0x2e, 0x36, 0x2e, 0x35])
    expect(Array.from(clientData.subarray(12, 15))).toEqual([0x0a, 0x01, 0x03])
    expect(clientData[15]).toBe(0xa2)
  })

  test("carries the statement's tier as its VerificationTier value", () => {
    // After [2] and the AddressAttestation SEQUENCE, each with a short-form length: ENUMERATED tier
    const tierOf = (statement: AddressStatement) => {
      const clientData = encodeAddressClientData({
        appVersion: "1.6.5",
        statement,
        identityDg2Hash: sha256Digest,
      })
      return Array.from(clientData.subarray(19, 22))
    }
    expect(tierOf(document)).toEqual([0x0a, 0x01, VerificationTier.DEVICE_ATTESTED])
    expect(tierOf(selfDeclared)).toEqual([0x0a, 0x01, VerificationTier.SELF_DECLARED])
  })

  test("differs with the tier, the identity portrait and a second document", () => {
    const base = { appVersion: "1.6.5", statement: document, identityDg2Hash: sha256Digest }
    const encoded = encodeAddressClientData(base)
    expect(encodeAddressClientData({ ...base, statement: selfDeclared })).not.toEqual(encoded)
    expect(
      encodeAddressClientData({
        ...base,
        identityDg2Hash: { algorithm: "sha256", digest: new Uint8Array(32).fill(8) },
      }),
    ).not.toEqual(encoded)
    expect(
      encodeAddressClientData({ ...base, secondDocument: { portraitHash: sha256Digest } }),
    ).not.toEqual(encoded)
  })

  test("decodes to its tier and second document, also zero-padded as a circuit takes it", () => {
    const sha512Digest = { algorithm: "sha512" as const, digest: new Uint8Array(64).fill(9) }
    const withSecondDocument = encodeAddressClientData({
      appVersion: "1.6.5",
      statement: document,
      identityDg2Hash: sha256Digest,
      secondDocument: { portraitHash: sha512Digest },
    })
    const padded = new Uint8Array(ADDRESS_CLIENT_DATA_MAX_LEN)
    padded.set(withSecondDocument)
    expect(decodeAddressClientData(padded)).toEqual({
      tier: VerificationTier.DEVICE_ATTESTED,
      secondDocument: { portraitHash: sha512Digest },
    })

    const sameDocument = encodeAddressClientData({
      appVersion: "1.6.5",
      statement: document,
      identityDg2Hash: sha256Digest,
    })
    expect(decodeAddressClientData(sameDocument)).toEqual({
      tier: VerificationTier.DEVICE_ATTESTED,
    })
  })

  test("refuses a second document for a self-declared address", () => {
    expect(() =>
      encodeAddressClientData({
        appVersion: "1.6.5",
        statement: selfDeclared,
        identityDg2Hash: sha256Digest,
        secondDocument: { portraitHash: sha256Digest },
      }),
    ).toThrow("Only a document address comes from a second document")
  })

  test("its limit is the longest encoding: a 64-byte app version and two SHA-512 digests", () => {
    const sha512Digest = { algorithm: "sha512" as const, digest: new Uint8Array(64).fill(9) }
    const longest = encodeAddressClientData({
      appVersion: "9".repeat(64),
      statement: document,
      identityDg2Hash: sha512Digest,
      secondDocument: { portraitHash: sha512Digest },
    })
    expect(longest.length).toBe(ADDRESS_CLIENT_DATA_MAX_LEN)
  })
})
