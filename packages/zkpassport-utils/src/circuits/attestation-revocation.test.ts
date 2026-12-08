import { describe, expect, test } from "bun:test"
import {
  EMPTY_ATTESTATION_REVOCATION_ROOT,
  getAttestationRevocationProofs,
  getAttestationRevocationRoot,
  getCertificateSerialNumber,
  getRevokedAttestationSerials,
} from "./attested-id"

const revoked = { status: "REVOKED", reason: "KEY_COMPROMISE" }

describe("attestation status list", () => {
  test("a key with a hex letter is one hex serial", () => {
    expect(
      getRevokedAttestationSerials({ entries: { c35747a084470c3135aeefe2b8d40cd6: revoked } }),
    ).toEqual([0xc35747a084470c3135aeefe2b8d40cd6n])
  })

  test("a key of digits alone is revoked as decimal and as hex", () => {
    expect(getRevokedAttestationSerials({ entries: { "6681152659205225093": revoked } })).toEqual([
      6681152659205225093n,
      0x6681152659205225093n,
    ])
  })

  test("a suspended entry is revoked too", () => {
    expect(getRevokedAttestationSerials({ entries: { "0a": { status: "SUSPENDED" } } })).toEqual([
      10n,
    ])
  })

  test("refuses a key that is not a serial", () => {
    expect(() => getRevokedAttestationSerials({ entries: { "not a serial": revoked } })).toThrow(
      "Unreadable serial",
    )
  })

  test("no entries gives the empty tree's root", async () => {
    expect(
      await getAttestationRevocationRoot(getRevokedAttestationSerials({ entries: {} })),
    ).toEqual(EMPTY_ATTESTATION_REVOCATION_ROOT)
  })

  test("a certificate whose serial is listed in either form cannot be proven absent", async () => {
    const serials = getRevokedAttestationSerials({
      entries: { "6681152659205225093": revoked, "c35747a084470c3135aeefe2b8d40cd6": revoked },
    })
    const decimalForm = getCertificateSerialNumber(
      Uint8Array.from(Buffer.from(6681152659205225093n.toString(16), "hex")),
    )
    const hexForm = getCertificateSerialNumber(
      Uint8Array.from(Buffer.from("c35747a084470c3135aeefe2b8d40cd6", "hex")),
    )
    await expect(getAttestationRevocationProofs(serials, [decimalForm])).rejects.toThrow(
      "is revoked",
    )
    await expect(getAttestationRevocationProofs(serials, [hexForm])).rejects.toThrow("is revoked")
    const { root, proofs } = await getAttestationRevocationProofs(serials, [1n])
    expect(root).toEqual(await getAttestationRevocationRoot(serials))
    expect(proofs).toHaveLength(1)
  })
})
