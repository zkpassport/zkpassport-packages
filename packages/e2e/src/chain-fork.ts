import { spawn } from "node:child_process"
import { createServer } from "node:net"
import { createRegistryClient, type RegistryClient } from "@zkpassport/registry"
import {
  ATTESTATION_REVOCATION_REGISTRY_ID,
  buildAndroidAttestationTree,
  circuitVersionToBytes32,
  type CircuitManifest,
  type PackagedCertificatesFile,
} from "@zkpassport/utils"
import AttestationRevocationRegistry from "registry-contracts/out/AttestationRevocationRegistry.sol/AttestationRevocationRegistry.json"
import RegistryInstance from "registry-contracts/out/RegistryInstance.sol/RegistryInstance.json"
import RootRegistry from "registry-contracts/out/RootRegistry.sol/RootRegistry.json"
import RootVerifier from "registry-contracts/out/RootVerifier.sol/RootVerifier.json"
import SubVerifier from "registry-contracts/out/SubVerifier.sol/SubVerifier.json"
import InputsExtractor from "registry-contracts/out/InputsExtractor.sol/InputsExtractor.json"
import VerifierHelper from "registry-contracts/out/VerifierHelper.sol/VerifierHelper.json"
import PolicyEvaluatorV3 from "onchain-credentials-contracts/out/PolicyEvaluatorV3.sol/PolicyEvaluatorV3.json"
import ZKPassportCredentials from "onchain-credentials-contracts/out/ZKPassportCredentials.sol/ZKPassportCredentials.json"
import {
  type Abi,
  type Address,
  createTestClient,
  type Hash,
  type Hex,
  http,
  numberToHex,
  parseEther,
  publicActions,
  type TransactionReceipt,
  walletActions,
  zeroAddress,
  zeroHash,
} from "viem"
import type { OuterEvmVerifier } from "./packaged-circuits"

export type RegistryOverrides = NonNullable<Parameters<typeof createRegistryClient>[1]>

export type ContractCall = {
  address: Address
  abi: Abi | readonly unknown[]
  functionName: string
  args: readonly unknown[]
}

export type ChainFork = {
  rpcUrl: string
  /** Options for a registry client to read this fork */
  registry: RegistryOverrides
  /**
   * Make `manifest`'s root the latest root of the circuit registry that `registry` reads on this
   * fork, sending the update as the registry's oracle
   */
  registerCircuitRoot: (manifest: CircuitManifest, registry: RegistryClient) => Promise<void>
  /**
   * Make `certificates`' root the latest root of the certificate registry that `registry` reads
   * on this fork, sending the update as the registry's oracle
   */
  registerCertificateRoot: (
    certificates: PackagedCertificatesFile,
    registry: RegistryClient,
  ) => Promise<void>
  /**
   * Make the root of the tree of `leaves` the latest root of the Android attestation registry that
   * `registry` reads on this fork, adding that registry to a chain that has none
   */
  registerAndroidAttestationRoot: (leaves: bigint[], registry: RegistryClient) => Promise<void>
  /** Revoke the latest root of the Android attestation registry `registry` reads, or restore it */
  setAndroidAttestationRootRevoked: (revoked: boolean, registry: RegistryClient) => Promise<void>
  /**
   * Make the RootVerifier at `rootVerifier` verify `version`'s outer EVM proofs with `verifiers`,
   * through a SubVerifier deployed on this fork with the OPRF key hash of `settingsFrom`'s
   * SubVerifier, and hand contracts this checkout's VerifierHelper for `version`, sending
   * everything as the RootVerifier's admin
   */
  registerSubVerifier: (options: {
    rootVerifier: Address
    version: string
    verifiers: OuterEvmVerifier[]
    settingsFrom: string
  }) => Promise<void>
  /**
   * Deploy a dev-mode PolicyEvaluatorV3 that verifies through `rootVerifier`, and a
   * ZKPassportCredentials for `domain` that uses it, both as `admin`. Returns the credentials
   * contract's address.
   */
  deployCredentials: (options: {
    rootVerifier: Address
    domain: string
    admin: Address
  }) => Promise<Address>
  /** Send `call` as `account`, impersonated and funded, and wait for it to succeed */
  sendAs: (account: Address, call: ContractCall) => Promise<TransactionReceipt>
  stop: () => void
}

export type FetchProxy = { blocked: string[]; stop: () => void }

type AnvilClient = ReturnType<typeof createAnvilClient>

type LinkReference = { start: number; length: number }

// A JSON import types the ABIs' fields as plain strings, not the literals viem's Abi expects
const REGISTRY_INSTANCE_ABI = RegistryInstance.abi as Abi
const ROOT_REGISTRY_ABI = RootRegistry.abi as Abi
const ROOT_VERIFIER_ABI = RootVerifier.abi as Abi
const SUB_VERIFIER_ABI = SubVerifier.abi as Abi
const VERIFIER_HELPER_ABI = VerifierHelper.abi as Abi
const POLICY_EVALUATOR_V3_ABI = PolicyEvaluatorV3.abi as Abi
const ZKPASSPORT_CREDENTIALS_ABI = ZKPassportCredentials.abi as Abi

// The NullifierType PolicyEvaluatorV3 requires of a policy that enforces uniqueness
const NON_SALTED_MOCK_NULLIFIER = 2

/**
 * Start Anvil with a fork of the chain at `forkUrl`, at its latest block, mining a block every
 * second so that block.timestamp keeps up with the proofs' dates.
 */
export async function startChainFork(forkUrl: string): Promise<ChainFork> {
  const port = await freePort()
  const rpcUrl = `http://127.0.0.1:${port}`
  const anvil = spawn(
    "anvil",
    ["--fork-url", forkUrl, "--port", `${port}`, "--block-time", "1", "--silent"],
    { stdio: "ignore" },
  )

  try {
    await waitForRpc(rpcUrl)
  } catch (error) {
    anvil.kill()
    throw error
  }

  return {
    rpcUrl,
    registry: { rpcUrl },
    registerCircuitRoot: async (manifest, registry) =>
      updateRegistryRoot(rpcUrl, {
        address: (await registry.getCircuitRegistryAddress()) as Address,
        latestRoot: (await registry.getLatestCircuitRoot()) as Hex,
        root: manifest.root as Hex,
        leaves: Object.keys(manifest.circuits).length,
        action: `Registering circuit root ${manifest.root}`,
      }),
    registerCertificateRoot: async (certificates, registry) =>
      updateRegistryRoot(rpcUrl, {
        address: (await registry.getCertificateRegistryAddress()) as Address,
        latestRoot: (await registry.getLatestCertificateRoot()) as Hex,
        root: certificates.root as Hex,
        leaves: certificates.certificates.length,
        action: `Registering certificate root ${certificates.root}`,
      }),
    registerAndroidAttestationRoot: async (leaves, registry) => {
      const { root } = await buildAndroidAttestationTree(leaves)
      await updateRegistryRoot(rpcUrl, {
        address: await getOrAddAndroidAttestationRegistry(rpcUrl, registry),
        latestRoot: (await registry.getLatestAttestationRevocationRoot()) as Hex,
        root: root as Hex,
        leaves: leaves.length,
        action: `Registering Android attestation root ${root}`,
      })
    },
    setAndroidAttestationRootRevoked: async (revoked, registry) =>
      setRegistryRootRevoked(rpcUrl, {
        address: (await registry.getRegistryAddress(ATTESTATION_REVOCATION_REGISTRY_ID)) as Address,
        root: (await registry.getLatestAttestationRevocationRoot()) as Hex,
        revoked,
      }),
    registerSubVerifier: (options) => registerSubVerifier(rpcUrl, options),
    deployCredentials: (options) => deployCredentials(rpcUrl, options),
    sendAs: (account, call) => {
      const client = createAnvilClient(rpcUrl)
      return sendAs(client, account, async () => {
        const hash = await client.writeContract({
          account,
          chain: null,
          address: call.address,
          abi: call.abi as Abi,
          functionName: call.functionName,
          args: call.args,
        })
        return waitForSuccess(client, hash, `Sending ${call.functionName}`)
      })
    },
    stop: () => anvil.kill(),
  }
}

/**
 * Make fetch() answer the URLs `serve` has a response for, reach only this machine and
 * `allowedHosts` otherwise, and record every other URL something tried to fetch.
 * It covers fetch only: child processes and libraries using their own HTTP stack (e.g. bb.js
 * downloading its CRS) bypass it.
 */
export function startFetchProxy(
  allowedHosts: string[] = [],
  serve: (url: string) => Response | undefined = () => undefined,
): FetchProxy {
  const allowed = ["127.0.0.1", "localhost", ...allowedHosts]
  const blocked: string[] = []
  const realFetch = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    const localResponse = serve(url)
    if (localResponse) {
      return localResponse
    }

    if (allowed.includes(new URL(url).hostname)) {
      return realFetch(input, init)
    }

    blocked.push(url)
    throw new Error(`e2e fetch proxy: blocked ${url}`)
  }) as typeof fetch
  return { blocked, stop: () => (globalThis.fetch = realFetch) }
}

/** Make `root` the latest root of the registry at `address`, sent as its oracle */
async function updateRegistryRoot(
  rpcUrl: string,
  {
    address,
    latestRoot,
    root,
    leaves,
    action,
  }: { address: Address; latestRoot: Hex; root: Hex; leaves: number; action: string },
) {
  const client = createAnvilClient(rpcUrl)
  const oracle = await getOracle(client, address)
  const { timestamp } = await client.getBlock()

  await sendAs(client, oracle, async () => {
    const hash = await client.writeContract({
      account: oracle,
      chain: null,
      address,
      abi: REGISTRY_INSTANCE_ABI,
      functionName: "updateRoot",
      args: [root, latestRoot, timestamp, BigInt(leaves), zeroHash],
    })
    await waitForSuccess(client, hash, action)
  })
}

/** Revoke `root` of the registry at `address`, or restore it, sent as its oracle */
async function setRegistryRootRevoked(
  rpcUrl: string,
  { address, root, revoked }: { address: Address; root: Hex; revoked: boolean },
) {
  const client = createAnvilClient(rpcUrl)
  const oracle = await getOracle(client, address)

  await sendAs(client, oracle, async () => {
    const hash = await client.writeContract({
      account: oracle,
      chain: null,
      address,
      abi: REGISTRY_INSTANCE_ABI,
      functionName: "setRevocationStatus",
      args: [root, revoked],
    })
    await waitForSuccess(client, hash, `Setting whether root ${root} is revoked`)
  })
}

async function getOracle(client: AnvilClient, registry: Address) {
  return (await client.readContract({
    address: registry,
    abi: REGISTRY_INSTANCE_ABI,
    functionName: "oracle",
  })) as Address
}

/** The Android attestation registry of `registry`'s chain, deployed as its RootRegistry's admin if it has none */
async function getOrAddAndroidAttestationRegistry(
  rpcUrl: string,
  registry: RegistryClient,
): Promise<Address> {
  const client = createAnvilClient(rpcUrl)
  const rootRegistry = {
    address: registry.getRootRegistryAddress() as Address,
    abi: ROOT_REGISTRY_ABI,
  }
  const id = numberToHex(ATTESTATION_REVOCATION_REGISTRY_ID, { size: 32 })
  const current = (await client.readContract({
    ...rootRegistry,
    functionName: "registries",
    args: [id],
  })) as Address
  if (current !== zeroAddress) {
    return current
  }

  const admin = (await client.readContract({ ...rootRegistry, functionName: "admin" })) as Address
  return sendAs(client, admin, async () => {
    const address = await deploy(
      client,
      admin,
      {
        abi: AttestationRevocationRegistry.abi as Abi,
        bytecode: AttestationRevocationRegistry.bytecode.object as Hex,
        args: [admin, admin, admin],
      },
      "the AttestationRevocationRegistry",
    )
    const hash = await client.writeContract({
      ...rootRegistry,
      account: admin,
      chain: null,
      functionName: "addRegistry",
      args: [id, address],
    })
    await waitForSuccess(client, hash, "Adding the AttestationRevocationRegistry")
    return address
  })
}

async function registerSubVerifier(
  rpcUrl: string,
  {
    rootVerifier,
    version,
    verifiers,
    settingsFrom,
  }: {
    rootVerifier: Address
    version: string
    verifiers: OuterEvmVerifier[]
    settingsFrom: string
  },
) {
  const client = createAnvilClient(rpcUrl)
  const readRootVerifier = (functionName: string, args: unknown[] = []) =>
    client.readContract({ address: rootVerifier, abi: ROOT_VERIFIER_ABI, functionName, args })
  const versionKey = circuitVersionToBytes32(version) as Hex
  const admin = (await readRootVerifier("admin")) as Address
  const currentSubVerifier = (await readRootVerifier("subverifiers", [versionKey])) as Address
  const currentHelper = (await readRootVerifier("helpers", [versionKey])) as Address
  const rootRegistry = (await readRootVerifier("rootRegistry")) as Address
  const globalOPRFPubKeyHash = (await client.readContract({
    address: (await readRootVerifier("subverifiers", [
      circuitVersionToBytes32(settingsFrom),
    ])) as Address,
    abi: SUB_VERIFIER_ABI,
    functionName: "globalOPRFPubKeyHash",
  })) as Hex

  await sendAs(client, admin, async () => {
    const proofVerifiers = []
    for (const { vkeyHash, bytecode } of verifiers) {
      const verifier = await deploy(
        client,
        admin,
        { abi: [], bytecode },
        `the verifier for ${vkeyHash}`,
      )
      proofVerifiers.push({ vkeyHash, verifier })
    }
    const subVerifier = await deploy(
      client,
      admin,
      {
        abi: SUB_VERIFIER_ABI,
        bytecode: SubVerifier.bytecode.object as Hex,
        args: [admin, rootVerifier, globalOPRFPubKeyHash],
      },
      "the SubVerifier",
    )

    const addProofVerifiers = await client.writeContract({
      account: admin,
      chain: null,
      address: subVerifier,
      abi: SUB_VERIFIER_ABI,
      functionName: "addProofVerifiers",
      args: [proofVerifiers],
    })
    await waitForSuccess(client, addProofVerifiers, "Adding the proof verifiers")

    const register = await client.writeContract({
      account: admin,
      chain: null,
      address: rootVerifier,
      abi: ROOT_VERIFIER_ABI,
      functionName: currentSubVerifier === zeroAddress ? "addSubVerifier" : "updateSubVerifier",
      args: [versionKey, subVerifier],
    })
    await waitForSuccess(client, register, `Registering the SubVerifier for ${version}`)

    const inputsExtractor = await deploy(
      client,
      admin,
      { abi: [], bytecode: InputsExtractor.bytecode.object as Hex },
      "the InputsExtractor library",
    )
    const helper = await deploy(
      client,
      admin,
      {
        abi: VERIFIER_HELPER_ABI,
        bytecode: linkLibrary(VerifierHelper.bytecode, inputsExtractor),
        args: [rootRegistry],
      },
      "the VerifierHelper",
    )
    const registerHelper = await client.writeContract({
      account: admin,
      chain: null,
      address: rootVerifier,
      abi: ROOT_VERIFIER_ABI,
      functionName: currentHelper === zeroAddress ? "addHelper" : "updateHelper",
      args: [versionKey, helper],
    })
    await waitForSuccess(client, registerHelper, `Registering the VerifierHelper for ${version}`)
  })
}

async function deployCredentials(
  rpcUrl: string,
  { rootVerifier, domain, admin }: { rootVerifier: Address; domain: string; admin: Address },
): Promise<Address> {
  const client = createAnvilClient(rpcUrl)

  return sendAs(client, admin, async () => {
    const evaluator = await deploy(
      client,
      admin,
      {
        abi: POLICY_EVALUATOR_V3_ABI,
        bytecode: PolicyEvaluatorV3.bytecode.object as Hex,
        args: [rootVerifier, true, NON_SALTED_MOCK_NULLIFIER],
      },
      "PolicyEvaluatorV3",
    )
    return deploy(
      client,
      admin,
      {
        abi: ZKPASSPORT_CREDENTIALS_ABI,
        bytecode: ZKPassportCredentials.bytecode.object as Hex,
        args: [domain, admin, evaluator],
      },
      "ZKPassportCredentials",
    )
  })
}

/** `bytecode` with every library placeholder it holds replaced by `library`, its only library */
function linkLibrary(
  bytecode: { object: string; linkReferences: Record<string, Record<string, LinkReference[]>> },
  library: Address,
): Hex {
  let linked = bytecode.object
  for (const references of Object.values(bytecode.linkReferences)) {
    for (const { start, length } of Object.values(references).flat()) {
      const offset = 2 + start * 2
      linked =
        linked.slice(0, offset) + library.slice(2).toLowerCase() + linked.slice(offset + length * 2)
    }
  }
  return linked as Hex
}

function createAnvilClient(rpcUrl: string) {
  // Blocks come every second, so poll for receipts more often than viem's default
  return createTestClient({ mode: "anvil", transport: http(rpcUrl), pollingInterval: 250 })
    .extend(publicActions)
    .extend(walletActions)
}

/** Run `send` with `account` impersonated and funded */
async function sendAs<T>(client: AnvilClient, account: Address, send: () => Promise<T>) {
  await client.impersonateAccount({ address: account })
  await client.setBalance({ address: account, value: parseEther("1") })
  try {
    return await send()
  } finally {
    await client.stopImpersonatingAccount({ address: account })
  }
}

async function deploy(
  client: AnvilClient,
  account: Address,
  { abi, bytecode, args = [] }: { abi: Abi; bytecode: Hex; args?: unknown[] },
  name: string,
): Promise<Address> {
  const hash = await client.deployContract({ account, chain: null, abi, bytecode, args })
  const { contractAddress } = await waitForSuccess(client, hash, `Deploying ${name}`)
  return contractAddress as Address
}

async function waitForSuccess(client: AnvilClient, hash: Hash, action: string) {
  const receipt = await client.waitForTransactionReceipt({ hash })
  if (receipt.status !== "success") {
    throw new Error(`${action} reverted on the fork`)
  }
  return receipt
}

async function waitForRpc(rpcUrl: string) {
  for (let attempt = 0; attempt <= 300; attempt++) {
    try {
      const response = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      })
      if (response.ok) {
        return
      }
    } catch {
      // Not accepting connections yet
    }
    await Bun.sleep(100)
  }
  throw new Error(`Nothing answered on ${rpcUrl}`)
}

async function freePort(): Promise<number> {
  return new Promise((resolvePort) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolvePort(port))
    })
  })
}
