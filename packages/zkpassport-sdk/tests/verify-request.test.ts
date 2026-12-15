/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { NullifierType, ZKPassport, type ProofEnvelope, type QueryResult } from "../src/index"
import { fromWireBind } from "../src/public-query"
import { toLegacyVerifyArguments, toPublicResult } from "../src/verify-request"

const proofs = [{ proof: "0xdeadbeef", version: "0.21.0" as const, name: "outer_evm_5" }]
const queryResult: QueryResult = { age: { gte: { expected: 18, result: true } } }
const envelope: ProofEnvelope = {
  system: "zkpassport-noir-bb-v1",
  circuitVersion: "0.21.0",
  mode: "compressed-evm",
  proofs,
  queryResult,
}
const day = (value: string) => new Date(`${value}T00:00:00.000Z`)

describe("toLegacyVerifyArguments", () => {
  const cases: Array<[string, Parameters<typeof toLegacyVerifyArguments>, object]> = [
    [
      "a query alone",
      [{ proof: envelope, query: { age: { min: 18 } } }],
      { proofs, queryResult, originalQuery: { age: { gte: 18 } } },
    ],
    [
      "service and overrides",
      [
        {
          proof: envelope,
          query: { nationality: { excluded: ["PRK"] } },
          service: {
            scope: "signup",
            uniqueIdentifierType: "salted",
            validity: 3600,
            devMode: true,
            allowedVerificationMethods: [1, 2],
          },
          overrides: { rpcUrl: "http://rpc.test" },
        },
      ],
      {
        proofs,
        queryResult,
        originalQuery: { nationality: { out: ["PRK"] } },
        scope: "signup",
        uniqueIdentifierType: NullifierType.SALTED,
        validity: 3600,
        devMode: true,
        allowedVerificationMethods: [1, 2],
        config: { rpcUrl: "http://rpc.test" },
      },
    ],
    [
      "a policy supplies the query and the default scope",
      [{ proof: envelope }, { id: "kyc-v1", query: { age: { gt: 17 }, bind: { chain: "base" } } }],
      { proofs, queryResult, originalQuery: { age: { gt: 17 } }, scope: "kyc-v1" },
    ],
    [
      "the reported bound data becomes the expected bind",
      [{ proof: { ...envelope, queryResult: { bind: { chain: "base" } } }, query: {} }],
      {
        proofs,
        queryResult: { bind: { chain: "base" } },
        originalQuery: { bind: { chain: "base" } },
      },
    ],
  ]
  for (const [name, args, expected] of cases) {
    test(name, () => expect(toLegacyVerifyArguments(...args)).toEqual(expected as any))
  }

  test("rejects an envelope without the query result", () => {
    expect(() =>
      toLegacyVerifyArguments({ proof: { ...envelope, queryResult: undefined }, query: {} }),
    ).toThrow("queryResult")
  })
})

describe("toPublicResult", () => {
  const cases: Array<[string, QueryResult, object]> = [
    [
      "bounds and sets echo the proven parameters",
      {
        age: { gte: { expected: 18, result: true }, lt: { expected: 65, result: true } },
        birthdate: { lte: { expected: day("2006-12-31"), result: true } },
        nationality: {
          in: { expected: ["FRA"], result: true },
          out: { expected: ["PRK"], result: true },
        },
      },
      {
        age: { min: 18, max: 64 },
        birthdate: { max: "2006-12-31" },
        nationality: { included: ["FRA"], excluded: ["PRK"] },
      },
    ],
    [
      "disclosures carry a value",
      {
        firstname: { disclose: { result: "Jane" } },
        issuing_country: { disclose: { result: "FRA" } },
        expiry_date: { disclose: { result: "2031-03-09T00:00:00.000Z" as any } },
      },
      {
        firstname: { value: "Jane" },
        issuing_country: { value: "FRA" },
        expiry_date: { value: "2031-03-09" },
      },
    ],
    [
      "sanctions and facematch",
      { sanctions: { passed: true, isStrict: true }, facematch: { passed: true, mode: "regular" } },
      { sanctions: true, facematch: { mode: "regular" } },
    ],
    [
      "checks that did not pass and bound data are left out",
      {
        age: { gte: { expected: 18, result: false } },
        sanctions: { passed: false, isStrict: true },
        bind: { chain: "base" },
      },
      {},
    ],
  ]
  for (const [name, input, expected] of cases) {
    test(name, () => expect(toPublicResult(input)).toEqual(expected))
  }
})

test("fromWireBind", () => {
  expect(fromWireBind({})).toEqual({})
  expect(fromWireBind({ user_address: "0xabc", chain: "base", custom_data: "nonce" })).toEqual({
    account: "0xabc",
    chainId: 8453,
    data: "nonce",
  })
})

describe("verify({ proof })", () => {
  const originalFetch = globalThis.fetch
  let localSpy: ReturnType<typeof spyOn>
  const verified = { verified: true, uniqueIdentifier: "uid-1", uniqueIdentifierType: 0 }

  beforeEach(() => {
    localSpy = spyOn(ZKPassport.prototype as any, "verifyLocally").mockResolvedValue(verified)
  })
  afterEach(() => {
    globalThis.fetch = originalFetch
    localSpy.mockRestore()
  })

  test("the original call form is unchanged", async () => {
    const zk = new ZKPassport("example.com")
    const result = await zk.verify({ proofs, originalQuery: { age: { gte: 18 } }, queryResult })
    expect(result).toEqual(verified)
  })

  test("returns the public shape for a passing proof", async () => {
    const zk = new ZKPassport("example.com")
    const response = await zk.verify({
      proof: {
        ...envelope,
        queryResult: { ...queryResult, bind: { user_address: "0xabc", chain: "base" } },
      },
      query: { age: { min: 18 } },
    })
    expect(response).toEqual({
      uniqueIdentifier: "uid-1",
      result: { age: { min: 18 } },
      bind: { account: "0xabc", chainId: 8453 },
    })
  })

  test("throws with the failed checks for a failing proof", async () => {
    const queryResultErrors = { age: { gte: { message: "no" } } }
    localSpy.mockResolvedValue({ verified: false, queryResultErrors })
    const zk = new ZKPassport("example.com")
    const error = await zk
      .verify({
        proof: envelope,
        query: { age: { min: 18 } },
        overrides: { registryChain: "base" },
      })
      .catch((e) => e)
    expect(error).toMatchObject({ kind: "not-verified", queryResultErrors })
  })

  test("resolves a dashboard policy and refuses an on-chain one", async () => {
    globalThis.fetch = (async () =>
      Response.json({
        project: { name: "Example" },
        policies: [{ id: "kyc-v1", query: { age: { gte: 18 } } }],
      })) as unknown as typeof globalThis.fetch
    const zk = new ZKPassport("example.com")
    expect(await zk.verify({ proof: envelope, policyId: "kyc-v1" })).toEqual({
      uniqueIdentifier: "uid-1",
      result: { age: { min: 18 } },
    })
    const error = await zk.verify({ proof: envelope, policyId: "0x7b" }).catch((e) => e)
    expect(error).toMatchObject({ kind: "unsupported" })
  })
})
