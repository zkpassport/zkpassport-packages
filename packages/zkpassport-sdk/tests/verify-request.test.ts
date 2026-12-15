/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { ZKPassport, type ProofEnvelope, type QueryResult } from "../src/index"

const proofs = [{ proof: "0xdeadbeef", version: "0.21.0" as const, name: "outer_evm_5" }]
const queryResult: QueryResult = {
  age: { gte: { expected: 18, result: true } },
  bind: { chain: "base" },
}
const proof: ProofEnvelope = {
  system: "zkpassport-noir-bb-v1",
  circuitVersion: "0.21.0",
  mode: "compressed-evm",
  proofs,
  queryResult,
}
const verified = { verified: true, uniqueIdentifier: "uid-1", uniqueIdentifierType: 1 }

describe("verify({ proof })", () => {
  const originalFetch = globalThis.fetch
  let localSpy: ReturnType<typeof spyOn>
  beforeEach(() => {
    localSpy = spyOn(ZKPassport.prototype as any, "verifyLocally").mockResolvedValue(verified)
  })
  afterEach(() => {
    globalThis.fetch = originalFetch
    localSpy.mockRestore()
  })

  test("maps the query and the service to the original arguments", async () => {
    const result = await new ZKPassport("example.com").verify({
      proof,
      query: { age: { min: 18 } },
      service: { scope: "signup", uniqueIdentifierType: "salted", validity: 60, devMode: true },
      overrides: { rpcUrl: "http://rpc.test" },
    })
    expect(result).toEqual(verified)
    expect(localSpy.mock.calls[0][0]).toMatchObject({
      proofs,
      queryResult,
      originalQuery: { age: { gte: 18 }, bind: { chain: "base" } },
      scope: "signup",
      validity: 60,
      devMode: true,
      config: { rpcUrl: "http://rpc.test" },
    })
  })

  test("resolves a dashboard policy and refuses an on-chain one", async () => {
    globalThis.fetch = (async () =>
      Response.json({
        project: { name: "Example" },
        policies: [{ id: "kyc-v1", query: { age: { gte: 18 } } }],
      })) as unknown as typeof globalThis.fetch
    const zk = new ZKPassport("example.com")
    expect(await zk.verify({ proof, policyId: "kyc-v1" })).toEqual(verified)
    expect(localSpy.mock.calls[0][0]).toMatchObject({
      originalQuery: { age: { gte: 18 } },
      scope: "kyc-v1",
    })
    await expect(zk.verify({ proof, policyId: "0x7b" })).rejects.toThrow("on-chain")
  })

  test("rejects an envelope without the query result", async () => {
    const zk = new ZKPassport("example.com")
    await expect(
      zk.verify({ proof: { ...proof, queryResult: undefined }, query: {} }),
    ).rejects.toThrow("queryResult")
  })
})
