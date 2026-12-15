/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { MockWebSocket } from "./helpers/mock-websocket"
import { ZKPassport, type ProofEnvelope, type QueryResult } from "../src/index"

const proofs = [{ proof: "0xdeadbeef", version: "0.21.0" as const, name: "outer_evm_5" }]
const queryResult: QueryResult = {
  age: { gte: { expected: 18, result: true }, lt: { expected: 65, result: true } },
  birthdate: { disclose: { result: "1995-06-15T00:00:00.000Z" as any } },
  nationality: { out: { expected: ["PRK"], result: true } },
  firstname: { disclose: { result: "Jane" } },
  sanctions: { passed: true, isStrict: true },
  facematch: { passed: true, mode: "regular" },
  bind: { user_address: "0xabc", chain: "base", custom_data: "nonce" },
}
const publicResult = {
  result: {
    age: { min: 18, max: 64 },
    birthdate: { value: "1995-06-15" },
    nationality: { excluded: ["PRK"] },
    firstname: { value: "Jane" },
    sanctions: true,
    facematch: { mode: "regular" },
  },
  bind: { account: "0xabc", chainId: 8453, data: "nonce" },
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
    expect(result).toEqual({ ...verified, ...publicResult } as any)
    expect(localSpy.mock.calls[0][0]).toMatchObject({
      proofs,
      queryResult,
      originalQuery: { age: { gte: 18 }, bind: queryResult.bind },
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
    expect(await zk.verify({ proof, policyId: "kyc-v1" })).toMatchObject(verified)
    expect(localSpy.mock.calls[0][0]).toMatchObject({
      originalQuery: { age: { gte: 18 } },
      scope: "kyc-v1",
    })
    await expect(zk.verify({ proof, policyId: "0x7b" })).rejects.toThrow("on-chain")
  })

  test("a failing proof and the original call form return the original shape", async () => {
    const zk = new ZKPassport("example.com")
    const legacy = { proofs, originalQuery: { age: { gte: 18 } }, queryResult }
    expect(await zk.verify(legacy)).toEqual(verified)
    const failed = { verified: false, queryResultErrors: { age: { gte: { message: "no" } } } }
    localSpy.mockResolvedValue(failed)
    const overrides = { registryChain: "base" as const }
    expect(await zk.verify({ proof, query: { age: { min: 18 } }, overrides })).toEqual(
      failed as any,
    )
  })

  test("rejects an envelope without the query result", async () => {
    const zk = new ZKPassport("example.com")
    await expect(
      zk.verify({ proof: { ...proof, queryResult: undefined }, query: {} }),
    ).rejects.toThrow("queryResult")
  })

  test("createRequest builds the request and hands onSuccess the envelope verify() takes", async () => {
    MockWebSocket.clearHub()
    globalThis.fetch = (async () => new Response("{}", { status: 404 })) as any
    const zk = new ZKPassport("example.com")
    const request = await zk.createRequest({
      query: { age: { min: 18 } },
      bind: { account: "0xabc", chainId: 8453 },
      service: { scope: "signup" },
      mode: "compressed",
    })
    expect(request.query).toEqual({
      age: { gte: 18 },
      bind: { user_address: "0xabc", chain: "base" },
    })
    expect(request.url).toContain("example.com")

    const received: unknown[] = []
    request.onSuccess((response) => void received.push(response))
    const internals = zk as any
    internals.topicToProofs[request.requestId] = proofs
    internals.topicToResults[request.requestId] = queryResult
    await internals.handleResult(request.requestId)
    expect(received).toEqual([
      {
        proof: { ...proof, mode: "compressed" },
        ...publicResult,
      },
    ])
  })
})
