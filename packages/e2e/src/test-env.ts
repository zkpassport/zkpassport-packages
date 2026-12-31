import {
  createRegistryClient,
  getNetworkConstants,
  type RegistryClient,
} from "@zkpassport/registry"
import { type QueryBuilder, type VerificationResult, ZKPassport } from "@zkpassport/sdk"
import {
  type CircuitManifest,
  getIdFromChain,
  type PassportViewModel,
  type ProofMode,
  type ProofResult,
  type Query,
  type QueryResult,
} from "@zkpassport/utils"
import { startBridgeRelay } from "./bridge-relay"
import { type ChainFork, startChainFork, startFetchProxy } from "./chain-fork"
import { type HeadlessApp, runHeadlessApp } from "./headless-app"
import {
  compileOuterEvmVerifiers,
  loadPackagedCircuits,
  type PackagedCircuits,
  serveCircuits,
} from "./packaged-circuits"
import type { ProvingOverrides } from "./prove"

const SEPOLIA = getNetworkConstants(getIdFromChain("ethereum_sepolia"))
const SEPOLIA_RPC_URL = process.env.SEPOLIA_RPC_URL || SEPOLIA.rpcUrl
const LOCAL_CIRCUITS_DIR = process.env.LOCAL_CIRCUITS_DIR
const TESTNET_SANCTIONS_URL = "https://sanctions.zkpassport.id/testnet"
const SEPOLIA_FILE_HOSTS = [
  SEPOLIA.packagedCertificatesUrl,
  SEPOLIA.circuitUrl,
  TESTNET_SANCTIONS_URL,
].map((url) => new URL(url).hostname)
const CIRCUIT_VERSION = process.env.CIRCUIT_VERSION || "0.23.0"
const DOMAIN = "localhost"

type RequestOptions = Parameters<ZKPassport["request"]>[0]
type VerifyOptions = Parameters<ZKPassport["verify"]>[0]

export type TestEnv = {
  /** The fork of Sepolia the tests run on */
  fork: ChainFork
  /** The domain every request is made for */
  domain: string
  /** The RootVerifier that verifies outer EVM proofs on the fork */
  rootVerifier: `0x${string}`
  /** A registry client for Sepolia that reads the fork */
  registry: RegistryClient
  /** URLs the fetch proxy blocked */
  blockedFetches: string[]
  /**
   * A dev-mode request in `mode`, fast by default, with `query`, answered by the headless app with
   * `passport`
   */
  runHeadlessApp: (options: {
    passport: PassportViewModel
    query: (query: QueryBuilder) => QueryBuilder
    mode?: ProofMode
    overrides?: ProvingOverrides
    request?: Pick<
      RequestOptions,
      "scope" | "allowedVerificationMethods" | "allowedAddressVerificationMethods"
    >
  }) => Promise<HeadlessApp>
  /** The parameters a contract passes to the RootVerifier for a dev-mode outer EVM proof */
  getSolidityVerifierParameters: (options: {
    proof: ProofResult
    scope?: string
  }) => ReturnType<ZKPassport["getSolidityVerifierParameters"]>
  /** verify() in dev mode with the local verifier, reading the fork's registries */
  verify: (
    options: {
      proofs: ProofResult[]
      queryResult: QueryResult
      originalQuery: Query
      /** The circuit manifest the circuits CDN serves verify(), whichever manifest it asks for */
      circuitManifest?: CircuitManifest
    } & Pick<VerifyOptions, "allowedVerificationMethods" | "allowedAddressVerificationMethods">,
  ) => Promise<VerificationResult>
  /** Stop everything, including the bridges of every headless app it ran */
  stop: () => Promise<void>
}

/** Whether the circuits the tests prove with, LOCAL_CIRCUITS_DIR's or CIRCUIT_VERSION's, have `circuit` */
export async function circuitsHave(circuit: string): Promise<boolean> {
  const { circuits } = LOCAL_CIRCUITS_DIR
    ? loadPackagedCircuits(LOCAL_CIRCUITS_DIR).manifest
    : await createRegistryClient("ethereum_sepolia").getCircuitManifest(undefined, {
        version: CIRCUIT_VERSION,
        validate: false,
      })
  return circuit in circuits
}

/** Fork Sepolia, start the bridge relay, then restrict fetch to this machine and Sepolia's CDNs */
export async function startTestEnv(): Promise<TestEnv> {
  const zkPassport = new ZKPassport(DOMAIN)

  const fork = await startChainFork(SEPOLIA_RPC_URL)
  const registry = createRegistryClient("ethereum_sepolia", fork.registry)
  let loadedCircuits
  let bridgeRelay
  try {
    loadedCircuits = await loadCircuits(fork, registry, zkPassport, LOCAL_CIRCUITS_DIR)
    bridgeRelay = startBridgeRelay()
  } catch (error) {
    fork.stop()
    throw error
  }
  const { circuits, circuitVersion } = loadedCircuits
  const serveLocalCircuits = circuits && serveCircuits(circuits, SEPOLIA.circuitUrl)
  let manifestOverride: CircuitManifest | undefined
  const fetchProxy = startFetchProxy(SEPOLIA_FILE_HOSTS, (url) => {
    const isManifestRequest = url.startsWith(SEPOLIA.circuitUrl) && url.endsWith("/manifest.json")
    return manifestOverride && isManifestRequest
      ? Response.json(manifestOverride)
      : serveLocalCircuits?.(url)
  })

  const apps: HeadlessApp[] = []

  return {
    fork,
    domain: DOMAIN,
    rootVerifier: zkPassport.getSolidityVerifierDetails().address,
    registry,
    blockedFetches: fetchProxy.blocked,
    runHeadlessApp: async ({ passport, query, mode = "fast", overrides, request }) => {
      const queryBuilder = await zkPassport.request({
        name: "ZKPassport e2e",
        logo: "https://zkpassport.id/favicon.png",
        purpose: "End-to-end test",
        mode,
        devMode: true,
        bridgeUrl: bridgeRelay.url,
        ...request,
      })
      const app = await runHeadlessApp({
        query: query(queryBuilder).done(),
        passport,
        registry: fork.registry,
        circuitVersion,
        overrides,
      })
      apps.push(app)
      return app
    },
    getSolidityVerifierParameters: ({ proof, scope }) =>
      zkPassport.getSolidityVerifierParameters({ proof, scope, devMode: true }),
    verify: async ({
      proofs,
      queryResult,
      originalQuery,
      circuitManifest,
      allowedVerificationMethods,
      allowedAddressVerificationMethods,
    }) => {
      manifestOverride = circuitManifest

      try {
        return await zkPassport.verify({
          proofs: proofs.map((proof) => ({ ...proof })),
          originalQuery,
          queryResult,
          devMode: true,
          verifierMode: "local",
          config: { rpcUrl: fork.rpcUrl },
          allowedVerificationMethods,
          allowedAddressVerificationMethods,
        })
      } finally {
        manifestOverride = undefined
      }
    },
    stop: async () => {
      fetchProxy.stop()
      for (const app of apps) {
        app.bridge.cleanup()
      }
      await bridgeRelay.stop()
      fork.stop()
    },
  }
}

async function loadCircuits(
  fork: ChainFork,
  registry: RegistryClient,
  zkPassport: ZKPassport,
  circuitsDir: string | undefined,
): Promise<{ circuits: PackagedCircuits | undefined; circuitVersion: string }> {
  if (!circuitsDir) {
    return { circuits: undefined, circuitVersion: CIRCUIT_VERSION }
  }

  const circuits = loadPackagedCircuits(circuitsDir)
  await fork.registerCircuitRoot(circuits.manifest, registry)

  const verifiers = compileOuterEvmVerifiers(circuitsDir, circuits)
  if (verifiers.length > 0) {
    await fork.registerSubVerifier({
      rootVerifier: zkPassport.getSolidityVerifierDetails().address,
      version: circuits.manifest.version,
      verifiers,
      settingsFrom: CIRCUIT_VERSION,
    })
  }

  return { circuits, circuitVersion: circuits.manifest.version }
}
