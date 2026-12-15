import { describe, expect, test } from "bun:test"
import { sha256 } from "@noble/hashes/sha2.js"
import { encodeAddress } from "../proof-of-address"
import { VerificationMethod } from "../types/verification-method"
import { packBeBytesIntoField } from "../utils"
import {
  ADDRESS_COMMITTED_INPUTS_LENGTH,
  AddressHolderLink,
  type AddressParameters,
  decodeAddressCommittedInputs,
  encodeAddressCommittedInputs,
  getAddressEvmParameterCommitment,
  getAddressParameterCommitment,
  ProofType,
  ProofTypeLength,
} from "."

const coreOnly: AddressParameters = {
  verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
  holderLink: AddressHolderLink.SAME_DOCUMENT,
  anchors: {
    kind: "attested",
    attestationRootKeyLeaf: 11n,
    environment: 1n,
    appIdHash: 22n,
    androidPlayIntegrityAnchor: 0n,
    androidAttestationRevocationRoot: 0n,
  },
}

const everything: AddressParameters = {
  ...coreOnly,
  verificationMethod: VerificationMethod.SELF_DECLARED_IOS,
  disclosed: encodeAddress({ source: "regula", address: "51147 KÖLN\nHEIDESTRASSE 17" }),
  location: { latitude: 50.93, longitude: 6.96, accuracyMeters: 3000, timestamp: 1796206947 },
}

describe("address committed inputs", () => {
  test("hold the core sub-record, then zeros to the fixed size", () => {
    const bytes = encodeAddressCommittedInputs(coreOnly)
    expect(bytes.length).toBe(ADDRESS_COMMITTED_INPUTS_LENGTH)
    expect(Array.from(bytes.subarray(0, 6))).toEqual([1, 0, 132, 0, 200, 1])
    expect(bytes.subarray(3 + 132).every((b) => b === 0)).toBe(true)
  })

  test("take 418 bytes with every sub-record", () => {
    const bytes = encodeAddressCommittedInputs(everything)
    expect(Array.from(bytes.subarray(0, 3))).toEqual([1, 0, 132])
    expect(Array.from(bytes.subarray(135, 138))).toEqual([2, 1, 0])
    expect(Array.from(bytes.subarray(394, 397))).toEqual([3, 0, 21])
    expect(bytes.subarray(418).every((b) => b === 0)).toBe(true)
  })

  test("put each present sub-record right after the one before it", () => {
    const full = encodeAddressCommittedInputs(everything)
    const undisclosed = encodeAddressCommittedInputs({ ...everything, disclosed: undefined })
    expect(undisclosed.subarray(0, 135)).toEqual(full.subarray(0, 135))
    expect(undisclosed.subarray(135, 159)).toEqual(full.subarray(394, 418))
    expect(undisclosed.subarray(159).every((b) => b === 0)).toBe(true)
  })

  test("carry a reading exactly when the address is self-declared", () => {
    expect(() => encodeAddressCommittedInputs({ ...everything, location: undefined })).toThrow(
      "A self-declared address carries a location reading",
    )
    expect(() =>
      encodeAddressCommittedInputs({ ...coreOnly, location: everything.location }),
    ).toThrow("A self-declared address carries a location reading")
  })

  test("put the Aadhaar registry root first and leave a chip's anchors empty", () => {
    const aadhaar = encodeAddressCommittedInputs({
      ...coreOnly,
      verificationMethod: VerificationMethod.UIDAI_AADHAAR,
      anchors: { kind: "aadhaar", certificateRegistryRoot: 0xabn },
    })
    expect(aadhaar[3 + 3 + 31]).toBe(0xab)
    expect(aadhaar.subarray(3 + 3 + 32, 3 + 132).every((b) => b === 0)).toBe(true)

    const chip = encodeAddressCommittedInputs({
      ...coreOnly,
      verificationMethod: VerificationMethod.ICAO_CHIP,
      anchors: { kind: "chip" },
    })
    expect(chip.subarray(3 + 3, 3 + 132).every((b) => b === 0)).toBe(true)
  })
})

describe("decoding address committed inputs", () => {
  test("gives back the parameters they were formatted from", () => {
    expect(decodeAddressCommittedInputs(encodeAddressCommittedInputs(everything))).toEqual(
      everything,
    )
    expect(decodeAddressCommittedInputs(encodeAddressCommittedInputs(coreOnly))).toEqual(coreOnly)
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
    expect(decodeAddressCommittedInputs(encodeAddressCommittedInputs(aadhaar))).toEqual(aadhaar)
    expect(decodeAddressCommittedInputs(encodeAddressCommittedInputs(chip))).toEqual(chip)
  })

  test("refuses an unknown or repeated tag, a wrong length, trailing bytes and a missing core", () => {
    const valid = encodeAddressCommittedInputs(coreOnly)
    const after = 3 + 132
    const withByte = (offset: number, value: number) => {
      const bytes = valid.slice()
      bytes[offset] = value
      return bytes
    }

    const unknown = withByte(after, 4)
    unknown.set([0, 1, 9], after + 1)
    expect(() => decodeAddressCommittedInputs(unknown)).toThrow("Unknown or repeated")

    const repeated = valid.slice()
    repeated.set(valid.subarray(0, after), after)
    expect(() => decodeAddressCommittedInputs(repeated)).toThrow("Unknown or repeated")

    expect(() => decodeAddressCommittedInputs(withByte(2, 133))).toThrow("has length 133")
    expect(() => decodeAddressCommittedInputs(withByte(508, 1))).toThrow("after the last")

    const noCore = new Uint8Array(ADDRESS_COMMITTED_INPUTS_LENGTH)
    expect(() => decodeAddressCommittedInputs(noCore)).toThrow("no core")
    expect(() => decodeAddressCommittedInputs(valid.subarray(0, 508))).toThrow("not 509")
  })

  test("refuses an unknown method or holder link", () => {
    const bytes = encodeAddressCommittedInputs(coreOnly)
    const unknownMethod = bytes.slice()
    unknownMethod[4] = 99
    expect(() => decodeAddressCommittedInputs(unknownMethod)).toThrow("Unknown verification method")
    const unknownLink = bytes.slice()
    unknownLink[5] = 3
    expect(() => decodeAddressCommittedInputs(unknownLink)).toThrow("Unknown address holder link")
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
      sha256(new Uint8Array([12, 0x01, 0xfd, ...encodeAddressCommittedInputs(everything)])),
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
