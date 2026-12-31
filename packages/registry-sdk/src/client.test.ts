import { getIdFromChain, type SupportedChain } from "@zkpassport/utils"
import { describe, expect, test } from "bun:test"
import { createRegistryClient } from "./client"

describe("createRegistryClient", () => {
  test("throws for a chain RegistryClient does not support", () => {
    const arbitrum = "arbitrum" as string as SupportedChain
    const arbitrumChainId = 42161

    expect(() => createRegistryClient(arbitrum)).toThrow("Unsupported chain: arbitrum")
    expect(() => createRegistryClient(arbitrumChainId)).toThrow(
      `Unsupported chain: ${arbitrumChainId}`,
    )
  })

  test("applies overrides over the chain's network constants", () => {
    const customRootRegistry = "0x0000000000000000000000000000000000000001"

    const clientByName = createRegistryClient("base", { rootRegistry: customRootRegistry })
    const clientById = createRegistryClient(getIdFromChain("base"), {
      rootRegistry: customRootRegistry,
    })

    expect(clientByName.getRootRegistryAddress()).toBe(customRootRegistry)
    expect(clientById.getRootRegistryAddress()).toBe(customRootRegistry)
  })
})

describe("getSanctionsTree", () => {
  const root = `0x${"0c".repeat(32)}`
  const mainnetUrl = `https://sanctions.zkpassport.id/mainnet/${root}.tree.json.gz`
  const testnetUrl = `https://sanctions.zkpassport.id/testnet/${root}.tree.json.gz`

  test.each([
    ["ethereum", mainnetUrl],
    ["base", mainnetUrl],
    ["robinhood", mainnetUrl],
    ["aztec", mainnetUrl],
    ["ethereum_sepolia", testnetUrl],
    ["aztec_testnet", testnetUrl],
  ] as const)("downloads %s's tree from the CDN of its network type", async (chain, url) => {
    const fetchedUrls: string[] = []
    const originalFetch = globalThis.fetch
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      fetchedUrls.push(input.toString())
      return Response.json([[root]])
    }) as typeof globalThis.fetch

    try {
      await createRegistryClient(chain).getSanctionsTree(root)
    } finally {
      globalThis.fetch = originalFetch
    }

    expect(new Set(fetchedUrls)).toEqual(new Set([url]))
  })
})

describe("getAttestationRevocationLeaves", () => {
  const root = `0x${"0d".repeat(32)}`
  const leaves = [`0x${"01".repeat(32)}`, `0x${"02".repeat(32)}`]
  const withFetch = async <T>(body: unknown, run: (urls: string[]) => Promise<T>) => {
    const urls: string[] = []
    const originalFetch = globalThis.fetch
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      urls.push(input.toString())
      return Response.json(body)
    }) as typeof globalThis.fetch
    try {
      return await run(urls)
    } finally {
      globalThis.fetch = originalFetch
    }
  }

  test.each([
    ["ethereum", `https://attestations.zkpassport.id/mainnet/${root}.leaves.json`],
    ["ethereum_sepolia", `https://attestations.zkpassport.id/testnet/${root}.leaves.json`],
  ] as const)("downloads %s's leaves from the CDN of its network type", async (chain, url) => {
    await withFetch(leaves, async (urls) => {
      expect(await createRegistryClient(chain).getAttestationRevocationLeaves(root)).toEqual({
        root,
        leaves,
      })
      expect(urls).toEqual([url])
    })
  })

  test("refuses a file that is not a list of leaves", async () => {
    await withFetch({ leaves }, async () => {
      await expect(
        createRegistryClient("ethereum").getAttestationRevocationLeaves(root),
      ).rejects.toThrow("Invalid attestation revocation leaves returned")
    })
  })
})
