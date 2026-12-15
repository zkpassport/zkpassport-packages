/* eslint-disable @typescript-eslint/no-explicit-any */
import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import {
  NullifierType,
  ZKPassport,
  ZKPassportVerifyError,
  fromWireBind,
  parsePolicyId,
  toLegacyVerifyArguments,
  toPublicBind,
  toPublicResult,
  type ProofEnvelope,
  type QueryResult,
} from "../src/index"

const proofs = [{ proof: "0xdeadbeef", version: "0.21.0" as const, name: "outer_evm_5" }]
const queryResult: QueryResult = { age: { gte: { expected: 18, result: true } } }
const envelope: ProofEnvelope = {
  system: "zkpassport-noir-bb-v1",
  circuitVersion: "0.21.0",
  mode: "compressed-evm",
  proofs,
  queryResult,
}

describe("toLegacyVerifyArguments", () => {
  const cases: Array<[string, Parameters<typeof toLegacyVerifyArguments>, object]> = [
    [
      "a query alone",
      [{ proof: envelope, query: { age: { min: 18 } } }],
      { proofs, queryResult, originalQuery: { age: { gte: 18 } } },
    ],
    [
      "every service field",
      [
        {
          proof: envelope,
          query: { nationality: { excluded: ["PRK"], disclose: true }, sanctions: true },
          service: {
            domain: "example.com",
            scope: "signup",
            uniqueIdentifierType: "salted",
            validity: 3600,
            devMode: true,
            allowedVerificationMethods: [1, 2],
          },
        },
      ],
      {
        proofs,
        queryResult,
        originalQuery: {
          nationality: { out: ["PRK"], disclose: true },
          sanctions: { strict: true },
        },
        scope: "signup",
        uniqueIdentifierType: NullifierType.SALTED,
        validity: 3600,
        devMode: true,
        allowedVerificationMethods: [1, 2],
      },
    ],
    [
      "the other unique identifier types",
      [{ proof: envelope, query: {}, service: { uniqueIdentifierType: "none" } }],
      { proofs, queryResult, originalQuery: {}, uniqueIdentifierType: NullifierType.NONE },
    ],
    [
      "a non-salted unique identifier",
      [{ proof: envelope, query: {}, service: { uniqueIdentifierType: "non-salted" } }],
      { proofs, queryResult, originalQuery: {}, uniqueIdentifierType: NullifierType.NON_SALTED },
    ],
    [
      "overrides become the verification config",
      [{ proof: envelope, query: {}, overrides: { rpcUrl: "http://rpc.test" } }],
      { proofs, queryResult, originalQuery: {}, config: { rpcUrl: "http://rpc.test" } },
    ],
    [
      "a policy supplies the query and the default scope",
      [{ proof: envelope }, { id: "kyc-v1", query: { age: { gt: 17 } } }],
      { proofs, queryResult, originalQuery: { age: { gt: 17 } }, scope: "kyc-v1" },
    ],
    [
      "an explicit scope wins over the policy id",
      [
        { proof: envelope, service: { scope: "signup" } },
        { id: "kyc-v1", query: { age: { gte: 18 } } },
      ],
      { proofs, queryResult, originalQuery: { age: { gte: 18 } }, scope: "signup" },
    ],
    [
      "a policy's own bind is dropped",
      [
        { proof: envelope },
        { id: "kyc-v1", query: { age: { gte: 18 }, bind: { custom_data: "stale" } } },
      ],
      { proofs, queryResult, originalQuery: { age: { gte: 18 } }, scope: "kyc-v1" },
    ],
  ]

  for (const [name, args, expected] of cases) {
    test(name, () => {
      expect(toLegacyVerifyArguments(...args)).toEqual(expected as any)
    })
  }

  test("the bound data the client reports becomes the expected bind", () => {
    const bound: QueryResult = { bind: { user_address: "0xabc", chain: "base" } }
    const args = toLegacyVerifyArguments({
      proof: { ...envelope, queryResult: bound },
      query: { age: { min: 18 } },
    })
    expect(args.originalQuery).toEqual({
      age: { gte: 18 },
      bind: { user_address: "0xabc", chain: "base" },
    })
  })

  const invalid: Array<[string, Parameters<typeof toLegacyVerifyArguments>, string]> = [
    ["no envelope", [{ proof: undefined as any, query: {} }], "`proof` envelope"],
    [
      "another proof system",
      [{ proof: { ...envelope, system: "other" as any }, query: {} }],
      "Unknown proof system",
    ],
    ["no proofs", [{ proof: { ...envelope, proofs: undefined as any }, query: {} }], "`proofs`"],
    [
      "no queryResult",
      [{ proof: { ...envelope, queryResult: undefined }, query: {} }],
      "no `queryResult`",
    ],
    ["neither a query nor a policy", [{ proof: envelope }], "A query or a policyId is required"],
    [
      "both a query and a policy",
      [
        { proof: envelope, query: {} },
        { id: "kyc-v1", query: {} },
      ],
      "carries its own query",
    ],
    [
      "an unknown unique identifier type",
      [{ proof: envelope, query: {}, service: { uniqueIdentifierType: "random" as any } }],
      "Unknown uniqueIdentifierType",
    ],
  ]

  for (const [name, args, message] of invalid) {
    test(`rejects ${name}`, () => {
      let error: unknown
      try {
        toLegacyVerifyArguments(...args)
      } catch (e) {
        error = e
      }
      expect(error).toBeInstanceOf(ZKPassportVerifyError)
      expect((error as ZKPassportVerifyError).kind).toBe("invalid-request")
      expect((error as ZKPassportVerifyError).message).toContain(message)
    })
  }
})

describe("toPublicResult", () => {
  const day = (value: string) => new Date(`${value}T00:00:00.000Z`)
  const cases: Array<[string, QueryResult, object]> = [
    ["nothing", {}, {}],
    [
      "inclusive age bounds",
      {
        age: { gte: { expected: 18, result: true }, lte: { expected: 64, result: true } },
      },
      { age: { min: 18, max: 64 } },
    ],
    [
      "exclusive age bounds as the inclusive ones the circuits commit",
      { age: { gt: { expected: 17, result: true }, lt: { expected: 65, result: true } } },
      { age: { min: 18, max: 64 } },
    ],
    [
      "an age range",
      { age: { range: { expected: [21, 30], result: true } } },
      { age: { min: 21, max: 30 } },
    ],
    [
      "an exact age",
      { age: { eq: { expected: 30, result: true } } },
      { age: { min: 30, max: 30 } },
    ],
    [
      "date bounds and a disclosed date as day strings",
      {
        birthdate: {
          gte: { expected: day("1990-01-01"), result: true },
          lte: { expected: day("2006-12-31"), result: true },
          disclose: { result: day("1995-06-15") },
        },
      },
      { birthdate: { min: "1990-01-01", max: "2006-12-31", value: "1995-06-15" } },
    ],
    [
      "dates that arrived as JSON strings",
      {
        expiry_date: {
          gte: { expected: "2027-01-01T00:00:00.000Z" as any, result: true },
          disclose: { result: "2031-03-09T00:00:00.000Z" as any },
        },
      },
      { expiry_date: { min: "2027-01-01", value: "2031-03-09" } },
    ],
    [
      "exclusive date bounds moved by a day",
      {
        expiry_date: {
          gt: { expected: day("2026-12-31"), result: true },
          lt: { expected: day("2030-01-01"), result: true },
        },
      },
      { expiry_date: { min: "2027-01-01", max: "2029-12-31" } },
    ],
    [
      "a date range",
      {
        birthdate: { range: { expected: [day("1990-01-01"), day("1999-12-31")], result: true } },
      },
      { birthdate: { min: "1990-01-01", max: "1999-12-31" } },
    ],
    [
      "country sets and a disclosed country",
      {
        nationality: {
          in: { expected: ["FRA", "DEU"], result: true },
          out: { expected: ["PRK"], result: true },
          disclose: { result: "FRA" },
        },
        issuing_country: { out: { expected: ["PRK"], result: true } },
      },
      {
        nationality: { included: ["FRA", "DEU"], excluded: ["PRK"], value: "FRA" },
        issuing_country: { excluded: ["PRK"] },
      },
    ],
    [
      "disclosures",
      {
        firstname: { disclose: { result: "Jane" } },
        lastname: { disclose: { result: "Doe" } },
        fullname: { disclose: { result: "Jane Doe" } },
        gender: { disclose: { result: "female" } },
        document_number: { disclose: { result: "X123" } },
        document_type: { disclose: { result: "passport" } },
      },
      {
        firstname: { value: "Jane" },
        lastname: { value: "Doe" },
        fullname: { value: "Jane Doe" },
        gender: { value: "female" },
        document_number: { value: "X123" },
        document_type: { value: "passport" },
      },
    ],
    [
      "an equality as the value it proves",
      {
        nationality: { eq: { expected: "FRA", result: true } },
        document_type: { eq: { expected: "passport", result: true } },
      },
      { nationality: { value: "FRA" }, document_type: { value: "passport" } },
    ],
    [
      "sanctions and facematch",
      {
        sanctions: { passed: true, isStrict: true },
        facematch: { passed: true, mode: "regular" },
      },
      { sanctions: true, facematch: { mode: "regular" } },
    ],
    [
      "checks that did not pass are left out",
      {
        age: { gte: { expected: 18, result: false } },
        nationality: { in: { expected: ["FRA"], result: false } },
        sanctions: { passed: false, isStrict: true },
        facematch: { passed: false, mode: "strict" },
      },
      {},
    ],
    [
      "bound data stays out of the result",
      { bind: { user_address: "0xabc" }, age: { gte: { expected: 18, result: true } } },
      { age: { min: 18 } },
    ],
  ]

  for (const [name, input, expected] of cases) {
    test(name, () => {
      expect(toPublicResult(input)).toEqual(expected)
    })
  }
})

describe("wire bind to public bind", () => {
  const cases: Array<[string, NonNullable<QueryResult["bind"]>, object]> = [
    ["nothing", {}, {}],
    ["an account", { user_address: "0xabc" }, { account: "0xabc" }],
    ["a chain as its id", { chain: "base" }, { chainId: 8453 }],
    ["custom data", { custom_data: "nonce" }, { data: "nonce" }],
    [
      "all three",
      { user_address: "0xabc", chain: "ethereum", custom_data: "nonce" },
      { account: "0xabc", chainId: 1, data: "nonce" },
    ],
  ]

  for (const [name, wire, expected] of cases) {
    test(name, () => {
      expect(fromWireBind(wire)).toEqual(expected)
    })
  }

  test("a result without bound data has no bind", () => {
    expect(toPublicBind({})).toBeUndefined()
    expect(toPublicBind({ bind: {} })).toBeUndefined()
    expect(toPublicBind({ bind: { chain: "base" } })).toEqual({ chainId: 8453 })
  })
})

describe("parsePolicyId", () => {
  test("tells dashboard ids from on-chain ones", () => {
    expect(parsePolicyId("kyc-v1")).toEqual({ kind: "dashboard", id: "kyc-v1" })
    expect(parsePolicyId("0x7b")).toEqual({ kind: "onchain", policyId: "0x7b" })
    expect(parsePolicyId("eip155:8453:0x7b")).toEqual({
      kind: "onchain",
      chainId: 8453,
      policyId: "0x7b",
    })
    expect(() => parsePolicyId("eip155:base:0x7b")).toThrow("Malformed on-chain policy id")
  })
})

describe("verify({ proof })", () => {
  let originalFetch: typeof globalThis.fetch
  let originalWarn: typeof console.warn
  let fetchedUrls: string[]
  let localSpy: ReturnType<typeof spyOn>
  let localArguments: any[]
  let dashboard: unknown

  const verified = {
    verified: true,
    uniqueIdentifier: "uid-1",
    uniqueIdentifierType: NullifierType.NON_SALTED,
  }
  const notVerified = {
    verified: false,
    uniqueIdentifier: undefined,
    uniqueIdentifierType: undefined,
  }
  const policies = {
    project: { name: "Example", domain: "example.com", logoUrl: null, allowedOrigins: [] },
    policies: [
      { id: "kyc-v1", name: "KYC", purpose: "KYC", projectId: null, query: { age: { gte: 18 } } },
    ],
  }

  const caught = async (promise: Promise<unknown>): Promise<ZKPassportVerifyError> => {
    try {
      await promise
    } catch (e) {
      expect(e).toBeInstanceOf(ZKPassportVerifyError)
      return e as ZKPassportVerifyError
    }
    throw new Error("verify() did not throw")
  }

  beforeEach(() => {
    originalFetch = globalThis.fetch
    originalWarn = console.warn
    console.warn = () => {}
    fetchedUrls = []
    dashboard = policies
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = input.toString()
      fetchedUrls.push(url)
      if (url.includes("/public/project")) return Response.json(dashboard)
      return Response.json({ verified: false, error: "not supported yet" }, { status: 501 })
    }) as unknown as typeof globalThis.fetch
    localArguments = []
    localSpy = spyOn(ZKPassport.prototype as any, "verifyLocally").mockImplementation(
      async (args: unknown) => {
        localArguments.push(args)
        return verified
      },
    )
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    console.warn = originalWarn
    localSpy.mockRestore()
  })

  test("the original call form still returns a verified flag", async () => {
    const zk = new ZKPassport("example.com")

    const result = await zk.verify({
      proofs,
      originalQuery: { age: { gte: 18 } },
      queryResult,
      scope: "signup",
    })

    expect(result).toEqual(verified)
    expect(localArguments[0]).toMatchObject({
      proofs,
      originalQuery: { age: { gte: 18 } },
      queryResult,
      scope: "signup",
      devMode: false,
    })
  })

  test("the original call form reports a failing proof without throwing", async () => {
    const failed = { ...notVerified, queryResultErrors: { age: { gte: { message: "no" } } } }
    localSpy.mockResolvedValue(failed)
    const zk = new ZKPassport("example.com")

    const result = await zk.verify({ proofs, originalQuery: { age: { gte: 18 } }, queryResult })

    expect(result).toEqual(failed as any)
  })

  test("returns the result in the public layout for a passing proof", async () => {
    const zk = new ZKPassport("example.com")

    const response = await zk.verify({
      proof: {
        ...envelope,
        queryResult: {
          age: { gte: { expected: 18, result: true } },
          firstname: { disclose: { result: "Jane" } },
          bind: { user_address: "0xabc", chain: "base", custom_data: "nonce" },
        },
      },
      query: { age: { min: 18 }, firstname: { disclose: true } },
      service: { scope: "signup", uniqueIdentifierType: "non-salted" },
    })

    expect(response).toEqual({
      uniqueIdentifier: "uid-1",
      result: { age: { min: 18 }, firstname: { value: "Jane" } },
      bind: { account: "0xabc", chainId: 8453, data: "nonce" },
    })
    expect(localArguments[0]).toMatchObject({
      proofs,
      originalQuery: {
        age: { gte: 18 },
        firstname: { disclose: true },
        bind: { user_address: "0xabc", chain: "base", custom_data: "nonce" },
      },
      scope: "signup",
    })
  })

  test("leaves out the unique identifier and the bind when there are none", async () => {
    localSpy.mockResolvedValue({
      verified: true,
      uniqueIdentifier: undefined,
      uniqueIdentifierType: NullifierType.NONE,
    })
    const zk = new ZKPassport("example.com")

    const response = await zk.verify({
      proof: envelope,
      query: { age: { min: 18 } },
      service: { uniqueIdentifierType: "none" },
    })

    expect(response).toEqual({ result: { age: { min: 18 } } })
    expect(Object.keys(response)).toEqual(["result"])
  })

  test("throws with the failed checks for a failing proof", async () => {
    const queryResultErrors = { age: { gte: { message: "Age is not as expected" } } }
    localSpy.mockResolvedValue({ ...notVerified, queryResultErrors })
    const zk = new ZKPassport("example.com")

    const error = await caught(zk.verify({ proof: envelope, query: { age: { min: 18 } } }))

    expect(error.kind).toBe("not-verified")
    expect(error.queryResultErrors).toEqual(queryResultErrors as any)
  })

  test("throws when the proof has another unique identifier type than the service asked for", async () => {
    const zk = new ZKPassport("example.com")

    const error = await caught(
      zk.verify({
        proof: envelope,
        query: { age: { min: 18 } },
        service: { uniqueIdentifierType: "salted" },
      }),
    )

    expect(error.kind).toBe("not-verified")
  })

  test("throws for an envelope without the query result, before verifying", async () => {
    const zk = new ZKPassport("example.com")

    const error = await caught(
      zk.verify({ proof: { ...envelope, queryResult: undefined }, query: { age: { min: 18 } } }),
    )

    expect(error.kind).toBe("invalid-request")
    expect(error.message).toContain("queryResult")
    expect(localArguments).toEqual([])
  })

  test("verifies for the service's domain when it is not the constructor's", async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      fetchedUrls.push(input.toString())
      const { serviceConfig } = JSON.parse(init?.body as string)
      return Response.json({ ...verified, uniqueIdentifier: serviceConfig.domain })
    }) as unknown as typeof globalThis.fetch
    localSpy.mockResolvedValue(notVerified)
    const zk = new ZKPassport("example.com")

    const own = await zk.verify({ proof: envelope, query: { age: { min: 18 } } })
    const other = await zk.verify({
      proof: envelope,
      query: { age: { min: 18 } },
      service: { domain: "other.example" },
    })

    expect(own.uniqueIdentifier).toBe("example.com")
    expect(other.uniqueIdentifier).toBe("other.example")
  })

  test("resolves a dashboard policy and scopes to it by default", async () => {
    const zk = new ZKPassport("example.com")

    const response = await zk.verify({ proof: envelope, policyId: "kyc-v1" })

    expect(response).toEqual({ uniqueIdentifier: "uid-1", result: { age: { min: 18 } } })
    expect(fetchedUrls).toEqual([
      "https://dashboard-api.zkpassport.id/public/project?domain=example.com",
    ])
    expect(localArguments[0]).toMatchObject({
      originalQuery: { age: { gte: 18 } },
      scope: "kyc-v1",
    })
  })

  const policyFailures: Array<[string, () => void, string, string, string]> = [
    ["an on-chain policy id", () => {}, "0x7b", "unsupported", "on-chain"],
    ["a chain-scoped policy id", () => {}, "eip155:8453:0x7b", "unsupported", "on-chain"],
    ["a malformed chain-scoped id", () => {}, "eip155:base:0x7b", "invalid-request", "Malformed"],
    ["a policy the dashboard does not have", () => {}, "kyc-v2", "policy-unavailable", "kyc-v2"],
    [
      "a domain without a dashboard project",
      () => {
        dashboard = { project: null }
      },
      "kyc-v1",
      "policy-unavailable",
      "no dashboard project",
    ],
  ]

  for (const [name, arrange, policyId, kind, message] of policyFailures) {
    test(`throws for ${name}`, async () => {
      arrange()
      const zk = new ZKPassport("example.com")

      const error = await caught(zk.verify({ proof: envelope, policyId }))

      expect(error.kind).toBe(kind as any)
      expect(error.message).toContain(message)
      expect(localArguments).toEqual([])
    })
  }

  test("throws for a query together with a policy id, before any lookup", async () => {
    const zk = new ZKPassport("example.com")

    const error = await caught(
      zk.verify({ proof: envelope, policyId: "kyc-v1", query: { age: { min: 18 } } } as any),
    )

    expect(error.kind).toBe("invalid-request")
    expect(fetchedUrls).toEqual([])
  })
})
