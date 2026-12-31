import { describe, expect, test } from "bun:test"
import { getOprfAuthCircuitInputs } from "./circuit-matcher"
import { createMockPassport } from "./mock-passports"

describe("getOprfAuthCircuitInputs", () => {
  test("blinds the holder's private nullifier", async () => {
    const salts = { dg1Salt: 1n, expiryDateSalt: 2n, dg2HashSalt: 3n, privateNullifierSalt: 4n }
    const { inputs, privateNullifier } = await getOprfAuthCircuitInputs(
      createMockPassport(),
      salts,
      5n,
    )
    expect(BigInt(inputs.salted_private_nullifier.value)).toBe(privateNullifier)
  })
})
