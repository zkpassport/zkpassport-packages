import { poseidon2HashAsync } from "@zkpassport/poseidon2"
import { Binary, getIdFromChain, normaliseHash, strip0x } from "@zkpassport/utils"
import { PackagedCertificatesFile } from "@zkpassport/utils/types"
import { ultraVkToFields } from "@zkpassport/utils/circuits"
import {
  ATTESTATION_REVOCATION_REGISTRY_ID,
  calculateCircuitRoot,
  calculatePackagedCertificatesRoot,
  CERTIFICATE_REGISTRY_ID,
  CIRCUIT_REGISTRY_ID,
  hexToCidv0,
  isCscaCertificate,
  SANCTIONS_REGISTRY_ID,
} from "@zkpassport/utils/registry"
import type {
  CircuitManifest,
  CircuitManifestEntry,
  PackagedCircuit,
  SupportedChain,
} from "@zkpassport/utils/types"
import debug from "debug"
import {
  CIRCUIT_MANIFEST_URL_TEMPLATE,
  DEFAULT_HISTORICAL_ROOTS_PAGE_SIZE,
  DEFAULT_FALLBACK_RPC_TIMEOUT_MS,
  DEFAULT_RETRY_COUNT,
  DEFAULT_RPC_TIMEOUT_MS,
  GET_HISTORICAL_ROOTS_BY_HASH_SIGNATURE,
  GET_HISTORICAL_ROOTS_SIGNATURE,
  GET_LATEST_ROOT_DETAILS_SIGNATURE,
  GET_ROOT_DETAILS_BY_ROOT_SIGNATURE,
  IS_ROOT_VALID_SIGNATURE,
  LATEST_ROOT_WITH_PARAM_SIGNATURE,
  PACKAGED_CERTIFICATES_URL_TEMPLATE,
  PACKAGED_CIRCUIT_URL_TEMPLATE,
  REGISTRIES_MAPPING_SIGNATURE,
  SANCTIONS_TREE_URL_TEMPLATE,
  ATTESTATION_REVOCATION_LEAVES_URL_TEMPLATE,
} from "./constants"
import { RegistryRequestTimeoutError, RpcEndpointError, withTimeout } from "./errors"
import { AztecRegistryReader } from "./aztec-registry"
import { findNetworkConstants } from "./networks"
import {
  DocumentSupport,
  DocumentSupportRule,
  RegistryClientOptions,
  type RootDetails,
} from "./types"
import { withRetry } from "@zkpassport/utils"
import documentSupportRules from "./document-support-rules.json"

const log = debug("zkpassport:registry")

/** A registry ID as the bytes32 word the Root Registry's functions take */
const registryIdWord = (registryId: number) => registryId.toString(16).padStart(64, "0")

/**
 * Create a registry client for a chain RegistryClient supports
 * @param chain - The chain's name or ID
 * @param overrides - Options that take precedence over the chain's network constants
 * @throws If RegistryClient does not support the chain
 */
export function createRegistryClient(
  chain: SupportedChain | number,
  overrides: Omit<Partial<RegistryClientOptions>, "chainId"> = {},
): RegistryClient {
  const chainId = typeof chain === "number" ? chain : getIdFromChain(chain)
  if (!findNetworkConstants(chainId)) {
    throw new Error(`Unsupported chain: ${chain}`)
  }

  return new RegistryClient({ ...overrides, chainId })
}

/**
 * Client for interacting with the ZKPassport Registry
 */
export class RegistryClient {
  private readonly chainId: number
  private readonly rpcUrls: string[]
  private preferredRpcIndex = 0
  private readonly rootRegistry: string
  private readonly registryHelper: string | undefined
  private readonly aztecRegistry: AztecRegistryReader | undefined
  private readonly packagedCertsUrlGenerator: (
    chainId: number,
    root: string,
    cid?: string,
  ) => string
  private readonly circuitManifestUrlGenerator: (
    chainId: number,
    { root, version, cid }: { root?: string; version?: string; cid?: string },
  ) => string
  private readonly packagedCircuitUrlGenerator: (
    chainId: number,
    hash: string,
    cid?: string,
  ) => string
  private readonly sanctionsTreeUrlGenerator: (chainId: number, root: string) => string
  private readonly attestationRevocationLeavesUrlGenerator: (
    chainId: number,
    root: string,
  ) => string
  private readonly retryCount: number
  private readonly rpcTimeoutMs: number
  private readonly fallbackRpcTimeoutMs: number

  constructor({
    rpcUrl,
    rootRegistry,
    chainId,
    registryHelper,
    packagedCertsUrlGenerator,
    circuitManifestUrlGenerator,
    packagedCircuitUrlGenerator,
    sanctionsTreeUrlGenerator,
    attestationRevocationLeavesUrlGenerator,
    retryCount,
    fallbackRpcUrls,
    rpcTimeoutMs,
    fallbackRpcTimeoutMs,
  }: Partial<RegistryClientOptions> = {}) {
    if (chainId === undefined) throw new Error("chainId is required")
    this.chainId = chainId

    const network = findNetworkConstants(chainId)
    const resolvedRpcUrl = rpcUrl || network?.rpcUrl
    const resolvedRootRegistry = rootRegistry || network?.rootRegistry
    const resolvedRegistryHelper = registryHelper || network?.registryHelper
    const isAztec = network?.kind === "aztec"
    if (!resolvedRpcUrl || !resolvedRootRegistry || (!isAztec && !resolvedRegistryHelper)) {
      throw new Error(`Unsupported chain ID: ${chainId}`)
    }

    const resolvedFallbackRpcUrls =
      fallbackRpcUrls ?? (rpcUrl ? [] : (network?.fallbackRpcUrls ?? []))
    this.rpcUrls = [resolvedRpcUrl, ...resolvedFallbackRpcUrls]
    this.rootRegistry = resolvedRootRegistry
    this.registryHelper = resolvedRegistryHelper
    this.packagedCertsUrlGenerator = packagedCertsUrlGenerator || PACKAGED_CERTIFICATES_URL_TEMPLATE
    this.circuitManifestUrlGenerator = circuitManifestUrlGenerator || CIRCUIT_MANIFEST_URL_TEMPLATE
    this.packagedCircuitUrlGenerator = packagedCircuitUrlGenerator || PACKAGED_CIRCUIT_URL_TEMPLATE
    this.sanctionsTreeUrlGenerator = sanctionsTreeUrlGenerator || SANCTIONS_TREE_URL_TEMPLATE
    this.attestationRevocationLeavesUrlGenerator =
      attestationRevocationLeavesUrlGenerator || ATTESTATION_REVOCATION_LEAVES_URL_TEMPLATE
    this.retryCount = retryCount || DEFAULT_RETRY_COUNT
    this.rpcTimeoutMs = rpcTimeoutMs || DEFAULT_RPC_TIMEOUT_MS
    this.fallbackRpcTimeoutMs = fallbackRpcTimeoutMs || DEFAULT_FALLBACK_RPC_TIMEOUT_MS
    this.aztecRegistry = isAztec
      ? new AztecRegistryReader(
          (read) => this.onRpcEndpoint("Aztec registry storage", read),
          this.rootRegistry,
        )
      : undefined
  }

  /**
   * Get latest Certificate Registry root
   */
  async getLatestCertificateRoot(): Promise<string> {
    return this.getLatestRoot(CERTIFICATE_REGISTRY_ID, "certificate")
  }

  /**
   * Check if a certificate root is valid
   *
   * @param root The root hash to check
   * @param timestamp Optional timestamp to check validity for (defaults to current time)
   * @returns True if the root is valid, false otherwise
   */
  async isCertificateRootValid(root: string, timestamp?: number): Promise<boolean> {
    return this.isRootValid(CERTIFICATE_REGISTRY_ID, "certificate", root, timestamp)
  }

  /**
   * Get packaged certificates
   *
   * @param root The root hash to get certificates for (defaults to latest root)
   * @param validate Whether to validate the certificates against the root hash (defaults to true)
   */
  async getCertificates(
    root?: string,
    { validate = true, ipfs = false }: { validate?: boolean; ipfs?: boolean } = {},
  ): Promise<PackagedCertificatesFile> {
    if (!root) root = await this.getLatestCertificateRoot()
    else root = normaliseHash(root)

    // TODO: Add support for IPFS flag by looking up the CID for this root
    if (ipfs) throw new Error("IPFS flag not implemented")

    const data = await this.fetchJson<PackagedCertificatesFile>(
      this.packagedCertsUrlGenerator(this.chainId, root),
      `certificates for root ${root}`,
    )
    if (!data.version) data.version = 0
    log(
      `Got ${data.certificates?.length || 0} packaged certificates (schema version ${data.version})`,
    )

    // Handle invalid responses
    if (!data.certificates || !Array.isArray(data.certificates))
      throw new Error("Invalid certificates returned")
    const serialisedCerts = data.version === 0 ? data.serialised : data.certificates_serialised
    if (!serialisedCerts || !Array.isArray(serialisedCerts))
      throw new Error("Invalid serialised certificates tree returned")

    // Normalise fingerprints
    for (const cert of data.certificates) {
      if (cert.fingerprint) cert.fingerprint = normaliseHash(cert.fingerprint)
    }

    if (validate) {
      const valid = await RegistryClient.validateCertificates(data, root)
      if (!valid) throw new Error(`Validation failed for packaged certificates: ${root}`)
    }
    return data
  }

  /**
   * Validate certificates against a root hash
   */
  static async validateCertificates(
    packagedCerts: PackagedCertificatesFile,
    root: string,
  ): Promise<boolean> {
    try {
      const calculatedRoot = await calculatePackagedCertificatesRoot(packagedCerts)
      const expectedRoot = normaliseHash(root)
      const valid = calculatedRoot.toLowerCase() === expectedRoot.toLowerCase()
      if (valid) {
        log(`Validated packaged certificates against root ${calculatedRoot}`)
      } else {
        log(
          `Error validating packaged certificates. Expected: ${expectedRoot} Got: ${calculatedRoot}`,
        )
      }
      return valid
    } catch (error) {
      console.error("Error validating circuit manifest:", error)
      return false
    }
  }

  /**
   * Get historical certificate roots
   *
   * @param from The root index or hash to start from (defaults to 1, the genesis root)
   * @param limit Maximum number of roots to return per page
   * @returns The roots for this page and a flag indicating if this is the last page
   */
  async getHistoricalCertificateRoots(
    from: number | string,
    limit: number = DEFAULT_HISTORICAL_ROOTS_PAGE_SIZE,
  ): Promise<{ roots: RootDetails[]; isLastPage: boolean }> {
    const fromRoot = typeof from === "string" ? strip0x(from) : (from ?? 1)
    const requestData =
      typeof fromRoot === "number"
        ? `${GET_HISTORICAL_ROOTS_SIGNATURE}${
            // registryId parameter (bytes32) padded to 32 bytes
            CERTIFICATE_REGISTRY_ID.toString(16).padStart(64, "0")
          }${
            // startIndex parameter (uint256) padded to 32 bytes
            fromRoot.toString(16).padStart(64, "0")
          }${
            // limit parameter (uint256) padded to 32 bytes
            limit.toString(16).padStart(64, "0")
          }`
        : `${GET_HISTORICAL_ROOTS_BY_HASH_SIGNATURE}${
            // registryId parameter (bytes32) padded to 32 bytes
            CERTIFICATE_REGISTRY_ID.toString(16).padStart(64, "0")
          }${
            // fromRoot parameter (bytes32) padded to 32 bytes
            fromRoot.padStart(64, "0")
          }${
            // limit parameter (uint256) padded to 32 bytes
            limit.toString(16).padStart(64, "0")
          }`
    try {
      const response = await this.rpcRequest(this.getRegistryHelperAddress(), requestData)
      return this._handleHistoricalRootsResponse(response)
    } catch (err) {
      throw err instanceof Error ? err : new Error(String(err))
    }
  }

  /**
   * Get all historical certificate registry roots by handling pagination internally
   * This method starts from the first root and collects all roots by handling pagination automatically
   *
   * @param pageSize Number of roots to get per page
   * @param onProgress Optional callback to report progress during pagination
   * @returns All historical roots from the registry
   */
  async getAllHistoricalCertificateRoots(
    pageSize: number = DEFAULT_HISTORICAL_ROOTS_PAGE_SIZE,
    onProgress?: (
      pageNumber: number,
      pageRoots: RootDetails[],
      totalRootsSoFar: number,
      isLastPage: boolean,
    ) => void,
  ): Promise<RootDetails[]> {
    let pageNumber = 0
    let isLastPage = false
    let currentIndex = 1
    const allRoots: RootDetails[] = []
    while (!isLastPage) {
      const { roots, isLastPage: lastPage } = await this.getHistoricalCertificateRoots(
        currentIndex,
        pageSize,
      )
      allRoots.push(...roots)
      isLastPage = lastPage
      pageNumber++
      // Update currentIndex for next pagination
      if (roots.length > 0) currentIndex += roots.length
      // Invoke progress callback if provided
      if (onProgress) {
        onProgress(pageNumber, roots, allRoots.length, isLastPage)
      }
      // Safety check in case the contract doesn't properly return isLastPage
      if (roots.length === 0) break
    }
    return allRoots
  }

  /**
   * Get certificate root details
   * @param root Optional root to get details for (defaults to latest)
   */
  async getCertificateRootDetails(root?: string): Promise<RootDetails> {
    return this.getRootDetails(CERTIFICATE_REGISTRY_ID, "certificate", root)
  }

  /**
   * Get latest Circuit Registry root
   */
  async getLatestCircuitRoot(): Promise<string> {
    return this.getLatestRoot(CIRCUIT_REGISTRY_ID, "circuit")
  }

  /**
   * Check if a circuit root is valid
   *
   * @param root The root hash to check
   * @param timestamp Optional timestamp to check validity for (defaults to current time)
   * @returns True if the root is valid, false otherwise
   */
  async isCircuitRootValid(root: string, timestamp?: number): Promise<boolean> {
    return this.isRootValid(CIRCUIT_REGISTRY_ID, "circuit", root, timestamp)
  }

  /**
   * Get circuit manifest
   *
   * @param root Optional root hash to get circuit manifest for (defaults to latest root)
   * @param validate Whether to validate the circuit manifest against the root hash (defaults to true)
   * @param version Optional version to get circuit manifest for (defaults to latest version)
   */
  async getCircuitManifest(
    root?: string,
    {
      validate = true,
      ipfs = false,
      version = undefined,
    }: { validate?: boolean; ipfs?: boolean; version?: string } = {},
  ): Promise<CircuitManifest> {
    if (!root && !version) root = await this.getLatestCircuitRoot()
    else if (root) root = normaliseHash(root)

    // TODO: Add support for IPFS flag
    if (ipfs) throw new Error("IPFS flag not implemented")

    const data = await this.fetchJson<CircuitManifest>(
      this.circuitManifestUrlGenerator(this.chainId, { root, version }),
      `circuit manifest for root ${root}`,
    )
    if (!data.version || !data.root || !data.circuits)
      throw new Error("Invalid circuit manifest returned")
    log(`Got circuit manifest for root ${root}`)

    if (validate) {
      const valid = await this.validateCircuitManifest(data, root)
      if (!valid) throw new Error(`Validation failed for circuit manifest: ${root}`)
    }
    return data
  }

  /**
   * Validate circuit manifest against a root hash
   */
  async validateCircuitManifest(manifest: CircuitManifest, root?: string): Promise<boolean> {
    try {
      // Validate circuit root in manifest against calculated root from circuit vkey hashes
      const circuitHashes = (Object.values(manifest.circuits) as CircuitManifestEntry[]).map(
        (circuit: { hash: string }) => circuit.hash,
      )
      const calculatedRoot = normaliseHash(await calculateCircuitRoot({ hashes: circuitHashes }))
      // Compare using the provided root or manifest root
      const expectedRoot = normaliseHash(root || manifest.root)

      const valid = calculatedRoot.toLowerCase() === expectedRoot.toLowerCase()
      if (valid) {
        log(`Validated circuit manifest against root ${calculatedRoot}`)
      } else {
        log(`Error validating circuit manifest. Expected: ${expectedRoot} Got: ${calculatedRoot}`)
      }
      return valid
    } catch (error) {
      console.error("Error validating circuit manifest:", error)
      return false
    }
  }

  /**
   * Validate packaged circuit against an optional vkey hash
   *
   * @param circuit The packaged circuit to validate
   * @param hash Optional hash to validate against (defaults to the vkey hash in the circuit)
   */
  // TODO: Update ultraVkToFields to use VerificationKey.fromBuffer() in aztec-packages
  static async validatePackagedCircuit(circuit: PackagedCircuit, hash?: string): Promise<boolean> {
    const expectedHash = normaliseHash(hash || circuit.vkey_hash)
    const vkeyHashFields = ultraVkToFields(Binary.fromBase64(circuit.vkey).toUInt8Array())
    const calculatedHash = normaliseHash(
      (await poseidon2HashAsync(vkeyHashFields.map(BigInt))).toString(16),
    )
    const valid = calculatedHash === expectedHash
    if (valid) {
      log(`Validated packaged circuit against hash ${expectedHash}`)
    } else {
      log(`Error validating packaged circuit. Expected: ${expectedHash} Got: ${calculatedHash}`)
    }
    return valid
  }

  async getPackagedCircuit(
    circuit: string,
    manifest: CircuitManifest,
    { validate = true, ipfs = false }: { validate?: boolean; ipfs?: boolean } = {},
  ): Promise<PackagedCircuit> {
    // TODO: Add support for IPFS flag
    if (ipfs) throw new Error("IPFS flag not implemented")

    const circuitHash = manifest.circuits[circuit]?.hash || null
    if (!circuitHash) throw new Error(`Circuit ${circuit} not found in manifest`)

    const data = await this.fetchJson<PackagedCircuit>(
      this.packagedCircuitUrlGenerator(this.chainId, circuitHash),
      `packaged circuit for ${circuit}`,
    )
    if (!data.name || !data.hash || !data.noir_version || !data.bb_version)
      throw new Error(`Invalid packaged circuit returned for ${circuit}`)
    log(`Got packaged circuit for ${circuit}`)

    if (validate) {
      const valid = await RegistryClient.validatePackagedCircuit(data, circuitHash)
      if (!valid) throw new Error(`Validation failed for packaged circuit: ${circuit}`)
    }
    return data
  }

  /**
   * Get historical circuit roots
   *
   * @param from The root index or hash to start from (defaults to 1, the genesis root)
   * @param limit Maximum number of roots to return per page
   * @returns The roots for this page and a flag indicating if this is the last page
   */
  async getHistoricalCircuitRoots(
    from: number | string,
    limit: number = DEFAULT_HISTORICAL_ROOTS_PAGE_SIZE,
  ): Promise<{ roots: RootDetails[]; isLastPage: boolean }> {
    const fromRoot = typeof from === "string" ? strip0x(from) : (from ?? 1)
    const requestData =
      typeof fromRoot === "number"
        ? `${GET_HISTORICAL_ROOTS_SIGNATURE}${
            // registryId parameter (bytes32) padded to 32 bytes
            CIRCUIT_REGISTRY_ID.toString(16).padStart(64, "0")
          }${
            // startIndex parameter (uint256) padded to 32 bytes
            fromRoot.toString(16).padStart(64, "0")
          }${
            // limit parameter (uint256) padded to 32 bytes
            limit.toString(16).padStart(64, "0")
          }`
        : `${GET_HISTORICAL_ROOTS_BY_HASH_SIGNATURE}${
            // registryId parameter (bytes32) padded to 32 bytes
            CIRCUIT_REGISTRY_ID.toString(16).padStart(64, "0")
          }${
            // fromRoot parameter (bytes32) padded to 32 bytes
            fromRoot.padStart(64, "0")
          }${
            // limit parameter (uint256) padded to 32 bytes
            limit.toString(16).padStart(64, "0")
          }`
    try {
      const response = await this.rpcRequest(this.getRegistryHelperAddress(), requestData)
      return this._handleHistoricalRootsResponse(response)
    } catch (err) {
      throw err instanceof Error ? err : new Error(String(err))
    }
  }

  /**
   * Get all historical circuit registry roots by handling pagination internally
   * This method starts from the first root and collects all roots by handling pagination automatically
   *
   * @param pageSize Number of roots to get per page
   * @param onProgress Optional callback to report progress during pagination
   * @returns All historical roots from the registry
   */
  async getAllHistoricalCircuitRoots(
    pageSize: number = DEFAULT_HISTORICAL_ROOTS_PAGE_SIZE,
    onProgress?: (
      pageNumber: number,
      pageRoots: RootDetails[],
      totalRootsSoFar: number,
      isLastPage: boolean,
    ) => void,
  ): Promise<RootDetails[]> {
    let pageNumber = 0
    let isLastPage = false
    let currentIndex = 1
    const allRoots: RootDetails[] = []
    while (!isLastPage) {
      const { roots, isLastPage: lastPage } = await this.getHistoricalCircuitRoots(
        currentIndex,
        pageSize,
      )
      allRoots.push(...roots)
      isLastPage = lastPage
      pageNumber++
      // Update currentIndex for next pagination
      if (roots.length > 0) currentIndex += roots.length
      // Invoke progress callback if provided
      if (onProgress) {
        onProgress(pageNumber, roots, allRoots.length, isLastPage)
      }
      // Safety check in case the contract doesn't properly return isLastPage
      if (roots.length === 0) break
    }
    return allRoots
  }

  /**
   * Get circuit root details
   * @param root Optional root to get details for (defaults to latest)
   */
  async getCircuitRootDetails(root?: string): Promise<RootDetails> {
    return this.getRootDetails(CIRCUIT_REGISTRY_ID, "circuit", root)
  }

  /**
   * Get latest Sanctions Registry root
   */
  async getLatestSanctionsRoot(): Promise<string> {
    return this.getLatestRoot(SANCTIONS_REGISTRY_ID, "sanctions")
  }

  /**
   * Check if a sanctions root is valid
   *
   * @param root The root hash to check
   * @param timestamp Optional timestamp to check validity for (defaults to current time)
   * @returns True if the root is valid, false otherwise
   */
  async isSanctionsRootValid(root: string, timestamp?: number): Promise<boolean> {
    return this.isRootValid(SANCTIONS_REGISTRY_ID, "sanctions", root, timestamp)
  }

  /**
   * Get the serialised sanctions tree published for a root
   *
   * The file holds the layers of the ordered Merkle tree, as `AsyncOrderedMT.serialize()` returns
   * them, so `AsyncOrderedMT.fromSerialized()` loads it without rebuilding the tree.
   *
   * @param root The root hash to get the tree for (defaults to latest root)
   * @param validate Whether to check that the tree's root node matches the root hash (defaults to true)
   */
  async getSanctionsTree(
    root?: string,
    { validate = true }: { validate?: boolean } = {},
  ): Promise<{ root: string; serialised: string[][] }> {
    if (!root) root = await this.getLatestSanctionsRoot()
    else root = normaliseHash(root)

    const serialised = await this.fetchJson<string[][]>(
      this.sanctionsTreeUrlGenerator(this.chainId, root),
      `sanctions tree for root ${root}`,
      { headers: { "Accept-Encoding": "gzip" } },
    )
    if (!Array.isArray(serialised) || !serialised.every((layer) => Array.isArray(layer)))
      throw new Error("Invalid serialised sanctions tree returned")
    log(`Got sanctions tree with ${serialised.length} layers for root ${root}`)

    // Only the root node is checked: rehashing 2^18 leaves is too slow on a phone
    if (validate) {
      const treeRoot = serialised[serialised.length - 1]?.[0]
      const valid = treeRoot !== undefined && normaliseHash(treeRoot) === root.toLowerCase()
      if (!valid) throw new Error(`Validation failed for sanctions tree: ${root}`)
    }
    return { root, serialised }
  }

  /**
   * Get sanctions root details
   * @param root Optional root to get details for (defaults to latest)
   */
  async getSanctionsRootDetails(root?: string): Promise<RootDetails> {
    return this.getRootDetails(SANCTIONS_REGISTRY_ID, "sanctions", root)
  }

  /**
   * Get latest Android attestation revocation registry root
   */
  async getLatestAttestationRevocationRoot(): Promise<string> {
    return this.getLatestRoot(ATTESTATION_REVOCATION_REGISTRY_ID, "attestation revocation")
  }

  /**
   * Check if an Android attestation revocation root is valid
   *
   * @param root The root hash to check
   * @param timestamp Optional timestamp to check validity for (defaults to current time)
   * @returns True if the root is valid, false otherwise
   */
  async isAttestationRevocationRootValid(root: string, timestamp?: number): Promise<boolean> {
    return this.isRootValid(
      ATTESTATION_REVOCATION_REGISTRY_ID,
      "attestation revocation",
      root,
      timestamp,
    )
  }

  /**
   * Get the leaves published for an Android attestation revocation root: the sorted leaves of
   * the ordered Merkle tree, without its sentinels. The caller rebuilds the tree to prove against
   * it, and checks the tree's root is the one it asked for.
   *
   * @param root The root hash to get the leaves for (defaults to latest root)
   */
  async getAttestationRevocationLeaves(root?: string): Promise<{ root: string; leaves: string[] }> {
    if (!root) root = await this.getLatestAttestationRevocationRoot()
    else root = normaliseHash(root)

    const leaves = await this.fetchJson<string[]>(
      this.attestationRevocationLeavesUrlGenerator(this.chainId, root),
      `attestation revocation leaves for root ${root}`,
    )
    if (!Array.isArray(leaves) || !leaves.every((leaf) => typeof leaf === "string"))
      throw new Error("Invalid attestation revocation leaves returned")
    log(`Got ${leaves.length} attestation revocation leaves for root ${root}`)
    return { root, leaves }
  }

  /**
   * Get Android attestation revocation root details
   * @param root Optional root to get details for (defaults to latest)
   */
  async getAttestationRevocationRootDetails(root?: string): Promise<RootDetails> {
    return this.getRootDetails(ATTESTATION_REVOCATION_REGISTRY_ID, "attestation revocation", root)
  }

  /**
   * Get registry address for a specific registryId
   * @param registryId The registry ID to look up (number or hex string)
   * @returns The registry address as a hex string
   */
  async getRegistryAddress(registryId: number | string): Promise<string> {
    if (this.aztecRegistry) {
      throw new Error(
        `Chain ${this.chainId}'s registry holds every root set itself, so it has no registry addresses`,
      )
    }
    log(`Getting registry address for ID ${registryId} from root registry ${this.rootRegistry}`)

    let formattedRegistryId: string
    if (typeof registryId === "string" && registryId.startsWith("0x")) {
      formattedRegistryId = `0x${registryId.substring(2).padStart(64, "0")}`
    } else if (typeof registryId === "number") {
      formattedRegistryId = `0x${registryId.toString(16).padStart(64, "0")}`
    } else {
      throw new Error(`Invalid registry ID: ${registryId}`)
    }

    try {
      const response = await this.rpcRequest(
        this.rootRegistry,
        `${REGISTRIES_MAPPING_SIGNATURE}${formattedRegistryId.slice(2)}`,
      )
      if (!response.ok) {
        throw new Error(
          `Error getting address for registry ID ${registryId}: ${response.status} ${response.statusText}`,
        )
      }
      const rpcData = await response.json()
      if (rpcData.error) {
        throw new Error(
          `Error getting address for registry ID ${registryId}: ${rpcData.error.message}`,
        )
      }
      if (rpcData.result === "0x0000000000000000000000000000000000000000000000000000000000000000") {
        throw new Error(`Registry ID ${registryId} doesn't exist`)
      }
      // Parse the address from the result
      // Address is 20 bytes (40 hex chars) but padded to 32 bytes in the response
      const address = `0x${rpcData.result.slice(-40)}`
      log(`Got address for registry ID ${registryId}: ${address}`)
      return address
    } catch (err) {
      throw new Error(`Error getting address for registry ID ${registryId}: ${err}`)
    }
  }

  /**
   * Check if a document is likely to be supported for proving
   *
   * @param country The Alpha3 country code of the document
   * @param issueDate The issue date of the document
   * @param type The type of the document (passport, id_card, residence_permit)
   * @returns The document support level (NOT_SUPPORTED, TENTATIVE_SUPPORT, PARTIAL_SUPPORT, GOOD_SUPPORT, FULL_SUPPORT)
   */
  async isDocumentSupported(
    country: string,
    issueDate?: Date,
    type: "passport" | "id_card" | "residence_permit" = "passport",
  ): Promise<DocumentSupport> {
    if (issueDate) {
      const certificates = await this.getCertificates()

      const hasValidCertificate = certificates.certificates
        .filter((c) => isCscaCertificate(c) && c.country === country)
        .some((c) => {
          // Check if the issue date is after the validity start date of
          // one of the certificates of the issuing country
          return Math.floor(issueDate.getTime() / 1000) >= c.validity.not_before
        })

      if (!hasValidCertificate) {
        // Stop here if no valid certificate is found
        // and return NOT_SUPPORTED.
        return DocumentSupport.NOT_SUPPORTED
      }
      // Otherwise, continue with the rest of the logic.
    }

    const countrySupport = documentSupportRules.find(
      (rule: DocumentSupportRule) => rule.country === country,
    )
    if (countrySupport) {
      return countrySupport[`${type}_support`] as DocumentSupport
    } else {
      return DocumentSupport.NOT_SUPPORTED
    }
  }

  /**
   * Get the URL of the RPC endpoint the client calls
   * @returns The RPC URL
   */
  getRpcUrl(): string {
    return this.rpcUrls[0]
  }

  /**
   * Get the address of the Root Registry
   * @returns The address of the Root Registry
   */
  getRootRegistryAddress(): string {
    return this.rootRegistry
  }

  /**
   * Get the address of the Registry Helper
   * @returns The address of the Registry Helper
   */
  getRegistryHelperAddress(): string {
    if (!this.registryHelper) {
      throw new Error(
        `Chain ${this.chainId} has no Registry Helper: root details and historical roots are only available on EVM chains`,
      )
    }
    return this.registryHelper
  }

  /**
   * Get the address of the Certificate Registry
   * @returns The address of the Certificate Registry
   */
  async getCertificateRegistryAddress(): Promise<string> {
    return this.getRegistryAddress(CERTIFICATE_REGISTRY_ID)
  }

  /**
   * Get the address of the Circuit Registry
   * @returns The address of the Circuit Registry
   */
  async getCircuitRegistryAddress(): Promise<string> {
    return this.getRegistryAddress(CIRCUIT_REGISTRY_ID)
  }

  getUrlForPackagedCertificates(root: string, cid?: string): string {
    return this.packagedCertsUrlGenerator(this.chainId, root, cid)
  }

  getUrlForCircuitManifestByRoot(root: string): string {
    return this.circuitManifestUrlGenerator(this.chainId, { root })
  }

  getUrlForCircuitManifestByVersion(version: string): string {
    return this.circuitManifestUrlGenerator(this.chainId, { version })
  }

  getUrlForCircuitManifestByCid(cid: string): string {
    return this.circuitManifestUrlGenerator(this.chainId, { cid })
  }

  getUrlForPackagedCircuits(hash: string, cid?: string): string {
    return this.packagedCircuitUrlGenerator(this.chainId, hash, cid)
  }

  private async getLatestRoot(registryId: number, registryName: string): Promise<string> {
    log(`Getting latest ${registryName} root`, { registry: this.rootRegistry })
    if (this.aztecRegistry) {
      return this.aztecRegistry.getLatestRoot(registryId)
    }
    const response = await this.rpcRequest(
      this.rootRegistry,
      LATEST_ROOT_WITH_PARAM_SIGNATURE + registryIdWord(registryId),
    )
    if (!response.ok) {
      throw new Error(
        `Failed to get latest ${registryName} root: ${response.status} ${response.statusText}`,
      )
    }
    const rpcData = await response.json()
    if (rpcData.error) throw new Error(`Error from blockchain: ${rpcData.error.message}`)
    log(`Got latest ${registryName} root: ${rpcData.result}`)
    return rpcData.result
  }

  private async isRootValid(
    registryId: number,
    registryName: string,
    root: string,
    timestamp?: number,
  ): Promise<boolean> {
    root = normaliseHash(root)
    const ts = timestamp ?? Math.floor(Date.now() / 1000)
    if (this.aztecRegistry) {
      return this.aztecRegistry.isRootValid(registryId, root, ts)
    }
    const response = await this.rpcRequest(
      this.rootRegistry,
      IS_ROOT_VALID_SIGNATURE +
        registryIdWord(registryId) +
        strip0x(root) +
        ts.toString(16).padStart(64, "0"),
    )
    if (!response.ok) {
      throw new Error(
        `Error checking if ${registryName} root is valid: ${response.status} ${response.statusText}`,
      )
    }
    const rpcData = await response.json()
    if (rpcData.error) throw new Error(`Error from blockchain: ${rpcData.error.message}`)
    return parseInt(strip0x(rpcData.result)) === 1
  }

  private async getRootDetails(
    registryId: number,
    registryName: string,
    root?: string,
  ): Promise<RootDetails> {
    if (root) {
      log(`Getting ${registryName} root details`)
      const response = await this.rpcRequest(
        this.getRegistryHelperAddress(),
        GET_ROOT_DETAILS_BY_ROOT_SIGNATURE +
          registryIdWord(registryId) +
          strip0x(root).padStart(64, "0"),
      )
      if (!response.ok) {
        throw new Error(
          `Failed to get ${registryName} root details: ${response.status} ${response.statusText}`,
        )
      }
      return this._handleRootDetailsResponse(response)
    }
    log(`Getting latest ${registryName} root details`)
    const response = await this.rpcRequest(
      this.getRegistryHelperAddress(),
      GET_LATEST_ROOT_DETAILS_SIGNATURE + registryIdWord(registryId),
    )
    if (!response.ok) {
      throw new Error(
        `Failed to get latest ${registryName} root details: ${response.status} ${response.statusText}`,
      )
    }
    return this._handleRootDetailsResponse(response)
  }

  private async fetchJson<T>(url: string, what: string, init?: RequestInit): Promise<T> {
    log(`Getting ${what} from:`, url)
    const response = await withRetry(() => fetch(url, init), this.retryCount)
    if (!response.ok) {
      throw new Error(
        `Failed to get ${what}: ${response.status} ${response.statusText}, URL: ${url}`,
      )
    }
    return (await response.json()) as T
  }

  private async rpcRequest(to: string, data: string): Promise<Response> {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: Math.floor(Math.random() * 1000000),
      method: "eth_call",
      params: [{ to, data }, "latest"],
    })
    return this.rpcPost(body, "eth_call")
  }

  private async rpcPost(body: string, what: string): Promise<Response> {
    try {
      return await this.onRpcEndpoint(what, async (post) => {
        const response = await post(body)
        if (!response.ok) throw new RpcEndpointError(`answered ${response.status}`, response)
        return response
      })
    } catch (error) {
      if (error instanceof RpcEndpointError && error.response) return error.response
      throw error
    }
  }

  /**
   * Runs `read` against one RPC URL at a time, from the one that last served a read, until a URL serves it. The URL
   * is given up on when its `post` fails or times out, or when `read` throws an {@link RpcEndpointError}; any other
   * error is thrown at once. Once every URL is given up on, the last one's error is thrown.
   */
  private async onRpcEndpoint<T>(
    what: string,
    read: (post: (body: string) => Promise<Response>) => Promise<T>,
  ): Promise<T> {
    let lastError: unknown = new Error("No RPC URL configured")
    for (let offset = 0; offset < this.rpcUrls.length; offset++) {
      const index = (this.preferredRpcIndex + offset) % this.rpcUrls.length
      const url = this.rpcUrls[index]
      let postFailed = false
      const post = (body: string) =>
        this.rpcAttempt(url, body, what, offset === 0).catch((error: unknown) => {
          postFailed = true
          throw error
        })
      try {
        const result = await read(post)
        this.preferredRpcIndex = index
        return result
      } catch (error) {
        if (!postFailed && !(error instanceof RpcEndpointError)) throw error
        log(`RPC ${url} failed, trying the next one:`, error)
        lastError = error
      }
    }
    throw lastError
  }

  private async rpcAttempt(
    url: string,
    body: string,
    what: string,
    isFirstTried: boolean,
  ): Promise<Response> {
    const timeoutMs = isFirstTried ? this.rpcTimeoutMs : this.fallbackRpcTimeoutMs
    for (let attempt = 0; ; attempt++) {
      try {
        return await withTimeout(
          async (signal) => {
            const response = await fetch(url, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body,
              signal,
            })
            const text = await response.text()
            return new Response(text, { status: response.status, statusText: response.statusText })
          },
          { timeoutMs, url, what },
        )
      } catch (error) {
        if (error instanceof RegistryRequestTimeoutError || attempt >= this.retryCount) throw error
        await new Promise((resolve) => setTimeout(resolve, Math.min(100 * 2 ** attempt, 5000)))
      }
    }
  }

  private async _handleRootDetailsResponse(response: Response): Promise<RootDetails> {
    const data = await response.json()
    if (data.error) throw new Error(`Error from node: ${data.error.message}`)
    if (data.result) {
      // The result is an ABI-encoded RootDetails struct with 10 x bytes32-aligned words:
      //   [0]=index, [1]=root, [2]=validFrom, [3]=validTo, [4]=revoked,
      //   [5]=leaves, [6]=cid, [7]=metadata1, [8]=metadata2, [9]=metadata3
      const result = data.result.slice(2) // Remove '0x' prefix
      // Each field in the struct is 32 bytes (64 hex chars)
      const index = parseInt(result.slice(0, 64), 16)
      const root = `0x${result.slice(64, 128)}`
      const validFrom = new Date(parseInt(result.slice(128, 192), 16) * 1000)
      const validToOrig = parseInt(result.slice(192, 256), 16)
      const validTo = validToOrig === 0 ? undefined : new Date(validToOrig * 1000)
      const revoked = parseInt(result.slice(256, 320), 16) === 1
      const leaves = parseInt(result.slice(320, 384), 16)
      const cid = hexToCidv0(`0x${result.slice(384, 448)}`)
      const metadata1Raw = result.slice(448, 512)
      const metadata2Raw = result.slice(512, 576)
      const metadata3Raw = result.slice(576, 640)
      const metadata1 = metadata1Raw === "" ? undefined : `0x${metadata1Raw}`
      const metadata2 = metadata2Raw === "" ? undefined : `0x${metadata2Raw}`
      const metadata3 = metadata3Raw === "" ? undefined : `0x${metadata3Raw}`
      return {
        index,
        root,
        validFrom,
        validTo,
        revoked,
        leaves,
        cid,
        ...(metadata1 !== undefined && { metadata1 }),
        ...(metadata2 !== undefined && { metadata2 }),
        ...(metadata3 !== undefined && { metadata3 }),
        isLatest: validTo === undefined ? true : false,
      }
    } else throw new Error("No result returned from node")
  }

  async _handleHistoricalRootsResponse(
    response: Response,
  ): Promise<{ roots: RootDetails[]; isLastPage: boolean }> {
    const data = await response.json()
    if (data.error) throw new Error(data?.error?.message || "Error getting roots")
    if (data.result) {
      // The result is an ABI-encoded tuple of (RootDetails[], bool)
      // We need to extract the array and the isLastPage boolean
      const result = data.result.slice(2) // Remove '0x' prefix

      // First 64 bytes (32 bytes * 2) contain pointers
      // The first 32 bytes are the offset to the array data
      const arrayOffset = parseInt(result.slice(0, 64), 16)
      // The second 32 bytes contain the isLastPage boolean
      const isLastPage = parseInt(result.slice(64, 128), 16) === 1
      // The array data starts at the offset (in bytes) from the start of the return value
      // Skipping the prefix '0x' (2 chars), each byte is 2 chars in hex
      const arrayData = result.slice(arrayOffset * 2)
      // First 32 bytes of the array data is the array length
      const arrayLength = parseInt(arrayData.slice(0, 64), 16)
      // Parse each root detail
      const rootDetails: RootDetails[] = []
      // Each root detail is a struct with the following fields:
      // struct RootDetails {
      //   uint256 index;
      //   bytes32 root;
      //   uint256 validFrom;
      //   uint256 validTo;
      //   bool revoked;
      //   uint256 leaves;
      //   bytes32 cid;
      //   bytes32 metadata1;
      //   bytes32 metadata2;
      //   bytes32 metadata3;
      // }
      const FIELDS_PER_ROOT = 10
      for (let i = 0; i < arrayLength; i++) {
        // The RootDetails struct in the helper contract has 10 fields (32 bytes each)
        const startIndex = 64 + i * FIELDS_PER_ROOT * 64 // 64 hex chars per 32 bytes

        const index = parseInt(arrayData.slice(startIndex, startIndex + 64), 16)
        const root = `0x${arrayData.slice(startIndex + 64, startIndex + 128)}`
        const validFrom = new Date(
          parseInt(arrayData.slice(startIndex + 128, startIndex + 192), 16) * 1000,
        )
        const validToOrig = parseInt(arrayData.slice(startIndex + 192, startIndex + 256), 16)
        const validTo = validToOrig === 0 ? undefined : new Date(validToOrig * 1000)
        const revoked = parseInt(arrayData.slice(startIndex + 256, startIndex + 320), 16) === 1
        const leaves = parseInt(arrayData.slice(startIndex + 320, startIndex + 384), 16)
        const cid = hexToCidv0(`0x${arrayData.slice(startIndex + 384, startIndex + 448)}`)
        const metadata1Raw = arrayData.slice(startIndex + 448, startIndex + 512)
        const metadata2Raw = arrayData.slice(startIndex + 512, startIndex + 576)
        const metadata3Raw = arrayData.slice(startIndex + 576, startIndex + 640)
        const metadata1 = metadata1Raw === "" ? undefined : `0x${metadata1Raw}`
        const metadata2 = metadata2Raw === "" ? undefined : `0x${metadata2Raw}`
        const metadata3 = metadata3Raw === "" ? undefined : `0x${metadata3Raw}`
        rootDetails.push({
          root,
          validFrom,
          validTo,
          revoked,
          cid,
          leaves,
          ...(metadata1 !== undefined && { metadata1 }),
          ...(metadata2 !== undefined && { metadata2 }),
          ...(metadata3 !== undefined && { metadata3 }),
          isLatest: i === arrayLength - 1 && isLastPage,
          index,
        })
      }
      return { roots: rootDetails, isLastPage }
    }
    return { roots: [], isLastPage: true }
  }
}
