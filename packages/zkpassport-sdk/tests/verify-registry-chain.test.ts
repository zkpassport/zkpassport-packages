import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test"
import { createRegistryClient, type RegistryClient } from "@zkpassport/registry"
import {
  getChainFromQuery,
  NullifierType,
  type ProofResult,
  type Query,
  type QueryResult,
  type SupportedChain,
} from "@zkpassport/utils"
import { calculateCircuitRoot } from "@zkpassport/utils/registry"
import { encodeFunctionResult } from "viem"
import ZKPassportVerifierAbi from "../src/assets/abi/ZKPassportVerifier.json"
import * as bbVerifier from "../src/bb-verifier"
import { VERIFIER_API_BASE_URL } from "../src/constants"
import { ZKPassport } from "../src/index"
import { PublicInputChecker } from "../src/public-input-checker"

describe("verify() registry chain", () => {
  const circuitVersion = "0.21.0"
  const outerEvmProofName = "outer_evm_3"
  const outerEvmCircuitHash = "0x0000000000000000000000000000000000000000000000000000000000000001"
  const proofs: ProofResult[] = [
    {
      name: outerEvmProofName,
      version: circuitVersion,
      vkeyHash: outerEvmCircuitHash,
      proof: "00".repeat(32 * 20),
    },
  ]
  const queryResult: QueryResult = { age: { gte: { expected: 18, result: true } } }

  let circuitRoot: string
  let originalFetch: typeof globalThis.fetch
  let fetchedUrls: string[]
  let publicInputCheckerSpy: ReturnType<typeof spyOn>
  let bbVerifierSpy: ReturnType<typeof spyOn>

  beforeEach(async () => {
    circuitRoot = await calculateCircuitRoot({ hashes: [outerEvmCircuitHash] })

    originalFetch = globalThis.fetch
    fetchedUrls = []
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input.toString()).href
      fetchedUrls.push(url)
      if (url.includes("/by-root/")) {
        return Response.json({
          version: circuitVersion,
          root: circuitRoot,
          circuits: { [outerEvmProofName]: { hash: outerEvmCircuitHash } },
        })
      }
      if (url.includes("/by-hash/")) {
        return Response.json({
          name: outerEvmProofName,
          hash: outerEvmCircuitHash,
          noir_version: "1.0.0",
          bb_version: "1.0.0",
          vkey: "",
        })
      }
      const { id } = JSON.parse(init?.body as string) as { id: number }
      const verifyResult = encodeFunctionResult({
        abi: ZKPassportVerifierAbi.abi,
        functionName: "verify",
        result: [true, `0x${"00".repeat(32)}`, `0x${"00".repeat(20)}`],
      })
      return Response.json({ jsonrpc: "2.0", id, result: verifyResult })
    }) as typeof globalThis.fetch

    publicInputCheckerSpy = spyOn(PublicInputChecker, "checkPublicInputs").mockResolvedValue({
      isCorrect: true,
      uniqueIdentifier: "1",
      uniqueIdentifierType: NullifierType.NON_SALTED,
      queryResultErrors: {},
      rootTimestamp: undefined,
      circuitRegistryRoot: circuitRoot,
      verificationMethod: 100,
      addressVerificationMethod: undefined,
    })
    bbVerifierSpy = spyOn(bbVerifier, "createUltraHonkVerifier").mockResolvedValue({
      verifier: { verifyProof: async () => true },
      destroy: async () => {},
    })
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
    publicInputCheckerSpy.mockRestore()
    bbVerifierSpy.mockRestore()
  })

  /** Normalized URLs of the circuit manifest, packaged circuit and RPC endpoint of a chain */
  function getChainUrls(chain: SupportedChain): string[] {
    const registryClient = createRegistryClient(chain)
    return [
      registryClient.getUrlForCircuitManifestByRoot(circuitRoot),
      registryClient.getUrlForPackagedCircuits(outerEvmCircuitHash),
      registryClient.getRpcUrl(),
    ].map((url) => new URL(url).href)
  }

  async function verifyOuterEvmProof(
    originalQuery: Query,
    devMode: boolean,
    registryChain?: SupportedChain,
  ) {
    const zkPassport = new ZKPassport("example.com")
    return zkPassport.verify({
      proofs,
      originalQuery,
      queryResult,
      devMode,
      verifierMode: "local",
      config: registryChain ? { registryChain } : undefined,
    })
  }

  test("verifies an outer EVM proof on the query's bound chain", async () => {
    for (const chain of ["base", "robinhood", "ethereum_sepolia"] as const) {
      fetchedUrls = []
      const originalQuery: Query = { age: { gte: 18 }, bind: { chain } }

      const { verified } = await verifyOuterEvmProof(originalQuery, false)

      expect(verified).toBe(true)
      expect(fetchedUrls).toEqual(getChainUrls(chain))
    }
  })

  test("verifies an unbound query's outer EVM proof on Sepolia in dev mode and on Ethereum otherwise", async () => {
    const originalQuery: Query = { age: { gte: 18 } }

    for (const devMode of [true, false]) {
      fetchedUrls = []

      const { verified } = await verifyOuterEvmProof(originalQuery, devMode)

      expect(verified).toBe(true)
      expect(fetchedUrls).toEqual(getChainUrls(getChainFromQuery(originalQuery, devMode)))
    }
  })

  test("verifies on config.registryChain in place of the chain the query implies", async () => {
    const originalQuery: Query = { age: { gte: 18 } }

    for (const [registryChain, devMode] of [
      ["ethereum_sepolia", false],
      ["base", true],
    ] as const) {
      fetchedUrls = []

      const { verified } = await verifyOuterEvmProof(originalQuery, devMode, registryChain)

      expect(verified).toBe(true)
      expect(fetchedUrls).toEqual(getChainUrls(registryChain))
      const registryClient = publicInputCheckerSpy.mock.lastCall?.[8] as RegistryClient | undefined
      expect(registryClient?.getRpcUrl()).toBe(createRegistryClient(registryChain).getRpcUrl())
    }
  })

  test("never falls back to the hosted verifier, which checks the query's chain, when config.registryChain is set", async () => {
    publicInputCheckerSpy.mockResolvedValue({
      isCorrect: false,
      uniqueIdentifier: undefined,
      uniqueIdentifierType: undefined,
      queryResultErrors: {},
      rootTimestamp: undefined,
      circuitRegistryRoot: circuitRoot,
      verificationMethod: 100,
    })

    const { verified } = await new ZKPassport("example.com").verify({
      proofs,
      originalQuery: { age: { gte: 18 } },
      queryResult,
      verifierMode: "auto",
      config: { registryChain: "ethereum_sepolia" },
    })

    expect(verified).toBe(false)
    expect(fetchedUrls.filter((url) => url.startsWith(VERIFIER_API_BASE_URL))).toEqual([])
  })
})
