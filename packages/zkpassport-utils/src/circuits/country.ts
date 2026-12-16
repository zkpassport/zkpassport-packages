import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { numberToBytesBE, packBeBytesIntoField, rightPadArrayWithZeros } from "../utils"
import type { CountryCode, CountryCommittedInputs } from "../types"
import { sha256 } from "@noble/hashes/sha2.js"
import { ProofType, ProofTypeLength } from "."

export function getCountryWeightedSum(country: CountryCode): number {
  return country.charCodeAt(0) * 0x10000 + country.charCodeAt(1) * 0x100 + country.charCodeAt(2)
}

export function getCountryFromWeightedSum(weightedSum: number): CountryCode {
  return String.fromCharCode(
    Math.floor(weightedSum / 0x10000),
    Math.floor(weightedSum / 0x100) % 256,
    weightedSum % 256,
  ) as CountryCode
}

export function getCountryListFromCommittedInputs(
  committedInputs: CountryCommittedInputs,
): CountryCode[] {
  const result: CountryCode[] = []
  for (let i = 0; i < committedInputs.countries.length; i += 3) {
    if (Number(committedInputs.countries[i]) !== 0) {
      result.push(
        new TextDecoder().decode(
          new Uint8Array(committedInputs.countries.slice(i, i + 3).map(Number)),
        ) as CountryCode,
      )
    }
  }
  return result
}

/**
 * Get the parameter commitment for the country proof (inclusion and exclusion alike).
 * @param proofType - The proof type.
 * @param countries - The list of countries.
 * @param sorted - Whether the countries are sorted.
 * @returns The parameter commitment.
 */
export async function getCountryParameterCommitment(
  proofType: ProofType,
  countries: CountryCode[],
  sorted = false,
): Promise<bigint> {
  const countrySums = countries.map((c) => getCountryWeightedSum(c))
  const countrySumsBigInt = rightPadArrayWithZeros(
    sorted ? countrySums.sort((a, b) => a - b) : countrySums,
    200,
  ).map((x) => BigInt(x))
  const countryParameterCommitment = await poseidon2HashAsync([
    BigInt(proofType),
    BigInt(ProofTypeLength[proofType].standard),
    ...countrySumsBigInt,
  ])
  return countryParameterCommitment
}

/**
 * Get the EVM parameter commitment for the country proof (inclusion and exclusion alike).
 * @param proofType - The proof type.
 * @param countries - The list of countries.
 * @param sorted - Whether the countries are sorted.
 * @returns The parameter commitment.
 */
export async function getCountryEVMParameterCommitment(
  proofType: ProofType,
  countries: CountryCode[],
  sorted = false,
): Promise<bigint> {
  if (sorted) {
    countries.sort((a, b) => a.localeCompare(b))
  }
  const countryBytes = countries.map((c) => Array.from(new TextEncoder().encode(c))).flat()
  // 200 country code of 3 bytes each, so 600 bytes total
  const countryBytesHash = sha256(
    new Uint8Array([
      proofType,
      ...numberToBytesBE(ProofTypeLength[proofType].evm, 2),
      ...rightPadArrayWithZeros(countryBytes, 600),
    ]),
  )
  const countryBytesHashBigInt = packBeBytesIntoField(countryBytesHash, 31)
  return countryBytesHashBigInt
}
