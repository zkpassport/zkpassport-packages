import {
  type DisclosableIDCredential,
  type IDCredential,
  type IDCredentialValue,
  type NumericalIDCredential,
  type ProofResult,
  type AztecVerifierParameters,
  type QueryResult,
  type CountryName,
  type JsonRpcRequest,
  type Query,
  type FacematchMode,
  type SanctionsCountries,
  type SanctionsLists,
  type SupportedChain,
  type ProofMode,
  type BoundData,
  type Service,
  NullifierType,
  formatQueryResultDates,
  getChainFromQuery,
  VerificationMethod,
  VerificationTier,
  serializeAllowedVerificationMethods,
  isCircuitVersion,
  isVerificationMethodAllowed,
  normalizeHostname,
  type AllowedVerificationMethod,
} from "@zkpassport/utils"
import { noLogger as logger } from "./logger"
import { Buffer } from "buffer/"
import { createRegistryClient } from "@zkpassport/registry"
import { Bridge, BridgeInterface, type KeyPair } from "@obsidion/bridge"
import {
  QueryBuilder,
  QueryBuilderResult,
  OfflineQueryBuilderResult,
  DashboardConfig,
  Policy,
  QueryResultErrors,
  RequestSuccess,
  OnSuccessVerdict,
  VerifierMode,
  VerificationResult,
  RequestedNullifierType,
  VerificationConfig,
} from "./types"
import {
  createOfflineQuery,
  generalCompare,
  normalizeCountry,
  numericalCompare,
  rangeCompare,
} from "./offline-query"
import { PublicInputChecker, withDocumentType } from "./public-input-checker"
import { SolidityVerifier } from "./solidity-verifier"
import { AztecVerifier, type AztecNetwork } from "./aztec-verifier"
import { submitProof } from "./dashboard-api"
import { BBVerifier } from "./bb-verifier"
import { verifyWithVerifierApi } from "./verifier-api"
import { DASHBOARD_API_BASE_URL, DEFAULT_VALIDITY, VERSION } from "./constants"
import { ZKPassportVerifyError } from "./errors"
import { parsePolicyId, type ParsedPolicyId } from "./policy-id"
import {
  toLegacyVerifyArguments,
  toPublicBind,
  toPublicResult,
  type LegacyVerifyArguments,
  type VerifyRequest,
  type VerifyResponse,
} from "./verify-request"

// If Buffer is not defined, then we use the Buffer from the buffer package
if (typeof globalThis.Buffer === "undefined") {
  globalThis.Buffer = Buffer as any // eslint-disable-line
  if (typeof window !== "undefined") {
    window.Buffer = Buffer as any // eslint-disable-line
  }
}

const DEFAULT_PURPOSE = "Verify identity privately"
const BRIDGE_CONNECT_TIMEOUT_MS = 10_000

/** Resolves once the bridge connection is open, or after the timeout if it never opens */
function waitForBridgeConnection(bridge: BridgeInterface, timeoutMs: number): Promise<void> {
  if (bridge.isBridgeConnected()) return Promise.resolve()
  return new Promise((resolve) => {
    const settle = () => {
      clearTimeout(timer)
      unsubscribe.forEach((stop) => stop())
      resolve()
    }
    const timer = setTimeout(settle, timeoutMs)
    const unsubscribe = [bridge.onConnect(settle), bridge.onFailedToConnect(settle)]
  })
}

type RegistryClientOptions = NonNullable<Parameters<typeof createRegistryClient>[1]>

/** The registry client overrides a {@link VerificationConfig} asks for */
export function getRegistryClientOptions(
  config: VerificationConfig | undefined,
): RegistryClientOptions {
  if (!config) return {}
  const { circuitsUrl, registryChain: _registryChain, ...options } = config
  if (!circuitsUrl) return options
  const base = circuitsUrl.replace(/\/+$/, "")
  return {
    ...options,
    circuitManifestUrlGenerator: (_chainId, { root, version }) =>
      root
        ? `${base}/by-root/${root}/manifest.json`
        : `${base}/by-version/${version}/manifest.json`,
    packagedCircuitUrlGenerator: (_chainId, hash) => `${base}/by-hash/${hash}.json`,
  }
}

function realNullifierType({
  uniqueIdentifier,
  uniqueIdentifierType,
}: VerificationResult): NullifierType | undefined {
  if (uniqueIdentifierType === NullifierType.SALTED_MOCK) return NullifierType.SALTED
  if (uniqueIdentifierType === NullifierType.NON_SALTED_MOCK) {
    // Mock IDs keep their mock type even when the identifier is hidden
    return uniqueIdentifier === undefined ? NullifierType.NONE : NullifierType.NON_SALTED
  }
  return uniqueIdentifierType
}

/**
 * Applies the service's credential policy to a result, whichever verifier gave it: the hosted
 * verifier checks proofs under the default policy, not the service's. A result without a scheme
 * comes from a verifier that predates it, which only knew chip reads.
 */
function enforceVerificationMethodPolicy(
  result: VerificationResult,
  allowedVerificationMethods: AllowedVerificationMethod[] | undefined,
): VerificationResult {
  if (!result.verified) return result
  const scheme = result.verificationMethod ?? VerificationMethod.ICAO_CHIP
  if (isVerificationMethodAllowed(scheme, allowedVerificationMethods)) return result
  console.warn(`The verification method ${scheme} is not one the service accepts`)
  return {
    ...result,
    verified: false,
    uniqueIdentifier: undefined,
    uniqueIdentifierType: undefined,
  }
}

function enforceUniqueIdentifierType(
  result: VerificationResult,
  requestedType: RequestedNullifierType | undefined,
): VerificationResult {
  if (requestedType == null || !result.verified) return result
  if (realNullifierType(result) === requestedType) return result
  const proofType = result.uniqueIdentifierType
  const proofTypeName = proofType === undefined ? "missing" : NullifierType[proofType]
  console.warn(
    `Unique identifier type mismatch: requested ${NullifierType[requestedType]}, got ${proofTypeName}`,
  )
  return {
    ...result,
    uniqueIdentifier: undefined,
    uniqueIdentifierType: undefined,
    verified: false,
  }
}

export {
  getChainFromId,
  getIdFromChain,
  SANCTIONED_COUNTRIES,
  EU_COUNTRIES,
  EEA_COUNTRIES,
  SCHENGEN_COUNTRIES,
  ASEAN_COUNTRIES,
  MERCOSUR_COUNTRIES,
  ProofType,
  ProofTypeLength,
  NullifierType,
  type ProofResult,
  type AztecCapsule,
  type AztecVerifierParameters,
  type DisclosableIDCredential,
  type IDCredential,
  type IDCredentialValue,
  type NumericalIDCredential,
  type QueryResult,
  type CountryName,
  type JsonRpcRequest,
  type Query,
  type FacematchMode,
  type SanctionsCountries,
  type SanctionsLists,
  type SupportedChain,
  type ProofMode,
  type BoundData,
  type Service,
  VerificationMethod,
  VerificationTier,
  DEFAULT_ALLOWED_VERIFICATION_METHODS,
  getTierForVerificationMethod,
  isVerificationMethodAllowed,
  expandAllowedVerificationMethods,
  type AllowedVerificationMethod,
} from "@zkpassport/utils"

export * from "./types"
export { createOfflineQuery, normalizeCountry } from "./offline-query"
export type { AztecNetwork } from "./aztec-verifier"
export type { KeyPair } from "@obsidion/bridge"
export { VERSION } from "./constants"
export { ZKPassportVerifyError, type ZKPassportVerifyErrorKind } from "./errors"
export { parsePolicyId, type ParsedPolicyId } from "./policy-id"
export { fromWireBind, toWireQuery, type PublicBoundData, type PublicQuery } from "./public-query"
export {
  PROOF_SYSTEM,
  UNIQUE_IDENTIFIER_TYPES,
  toLegacyVerifyArguments,
  toPublicBind,
  toPublicResult,
  type LegacyVerifyArguments,
  type ProofEnvelope,
  type PublicQueryResult,
  type ServiceConfig,
  type VerifyRequest,
  type VerifyResponse,
} from "./verify-request"

let onResultDeprecationWarned = false
function warnOnResultDeprecated() {
  if (onResultDeprecationWarned) return
  onResultDeprecationWarned = true
  console.warn(
    "[zkpassport] onResult is deprecated. Use onSuccess and verify the proofs on your backend with verify().",
  )
}

export class ZKPassport {
  private domain: string
  private domainProvided: boolean
  private topicToConfig: Record<string, Query> = {}
  private topicToLocalConfig: Record<
    string,
    {
      validity: number
      mode: ProofMode
      devMode: boolean
      uniqueIdentifierType: RequestedNullifierType | undefined
      oprfKeyId: string | null
      returnDeepLink: string | undefined
      verifierMode: VerifierMode | undefined
      config: VerificationConfig | undefined
      allowedVerificationMethods: AllowedVerificationMethod[] | undefined
    }
  > = {}
  private topicToPublicKey: Record<string, string> = {}
  private topicToBridge: Record<string, BridgeInterface> = {}
  private topicToRequestReceived: Record<string, boolean> = {}
  private topicToService: Record<string, Service> = {}
  private topicToCallerPurpose: Record<string, string | undefined> = {}
  private topicToProofs: Record<string, Array<ProofResult>> = {}
  private topicToFailedProofCount: Record<string, number> = {}
  private topicToResults: Record<string, QueryResult> = {}
  private topicToPolicy: Record<string, { id: string; proofStorageEnabled: boolean }> = {}
  private dashboardConfig: DashboardConfig | null = null
  private dashboardConfigPromise: Promise<DashboardConfig | null> | null = null
  private dashboardConfigError: Error | null = null

  private onRequestReceivedCallbacks: Record<string, Array<() => void>> = {}
  private onGeneratingProofCallbacks: Record<string, Array<(topic: string) => void>> = {}
  private onBridgeConnectCallbacks: Record<string, Array<() => void>> = {}
  private onBridgeConnectionLostCallbacks: Record<string, Array<() => void>> = {}
  private onProofGeneratedCallbacks: Record<string, Array<(proof: ProofResult) => void>> = {}
  private onSuccessCallbacks: Record<
    string,
    Array<(response: RequestSuccess) => OnSuccessVerdict>
  > = {}
  private onResultCallbacks: Record<
    string,
    Array<
      (response: {
        uniqueIdentifier: string | undefined
        uniqueIdentifierType: NullifierType | undefined
        verified: boolean
        verificationMethod?: VerificationMethod
        result: QueryResult
        queryResultErrors?: Partial<QueryResultErrors>
        proofs: ProofResult[]
        sdkInstance: ZKPassport
      }) => void
    >
  > = {}
  private onRejectCallbacks: Record<string, Array<() => void>> = {}
  private onErrorCallbacks: Record<string, Array<(topic: string) => void>> = {}
  //private wasmVerifierInit: boolean = false

  constructor(_domain?: string) {
    if (!_domain && typeof window === "undefined") {
      throw new Error("Domain argument is required in Node.js environment")
    }
    this.domainProvided = !!_domain
    this.domain = normalizeHostname(_domain || window.location.hostname)
  }

  private async handleResult(topic: string) {
    logger.debug("Handling result for topic:", topic)
    const result = this.topicToResults[topic]
    // Clear the results straight away to avoid concurrency issues
    delete this.topicToResults[topic]
    const proofs = this.topicToProofs[topic]
    const hasFailedProofs = this.topicToFailedProofCount[topic] > 0
    const requestSucceeded = !hasFailedProofs && proofs.length > 0

    if (requestSucceeded) {
      // A throwing callback must not block proof storage or the onResult flow below
      try {
        await Promise.all(
          this.onSuccessCallbacks[topic].map((callback) => callback({ proofs, result })),
        )
      } catch (reason) {
        logger.error("onSuccess callback failed:", reason)
      }
    }

    // Browser-only callers (no explicit domain) can't be authenticated; devMode submits would
    // pollute real-domain stats.
    const devMode = this.topicToLocalConfig[topic]?.devMode === true
    const proofStorageEnabled = this.topicToPolicy[topic]?.proofStorageEnabled === true
    if (requestSucceeded && proofStorageEnabled && this.domainProvided && !devMode) {
      void submitProof({
        domain: this.domain,
        proofs,
        query: this.topicToConfig[topic],
        queryResult: result,
        scope: this.topicToService[topic]?.scope,
        policyId: this.topicToPolicy[topic]?.id,
        requestId: this.topicToPublicKey[topic],
      })
    }

    // Verification only runs for the deprecated onResult listeners
    if (this.onResultCallbacks[topic].length > 0) {
      await this.verifyAndReportResult(topic, proofs, result, hasFailedProofs)
    }

    delete this.topicToProofs[topic]
    delete this.topicToFailedProofCount[topic]
  }

  private async verifyAndReportResult(
    topic: string,
    proofs: Array<ProofResult>,
    result: QueryResult,
    hasFailedProofs: boolean,
  ) {
    let verification: VerificationResult
    try {
      verification = await this.verify({
        proofs,
        originalQuery: this.topicToConfig[topic],
        queryResult: result,
        validity: this.topicToLocalConfig[topic]?.validity,
        scope: this.topicToService[topic]?.scope,
        devMode: this.topicToLocalConfig[topic]?.devMode,
        oprfKeyId: this.topicToLocalConfig[topic]?.oprfKeyId ?? undefined,
        uniqueIdentifierType: this.topicToLocalConfig[topic]?.uniqueIdentifierType,
        verifierMode: this.topicToLocalConfig[topic]?.verifierMode,
        config: this.topicToLocalConfig[topic]?.config,
        allowedVerificationMethods: this.topicToLocalConfig[topic]?.allowedVerificationMethods,
      })
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e)
      await Promise.all(this.onErrorCallbacks[topic].map((callback) => callback(message)))
      return
    }
    const {
      uniqueIdentifier,
      uniqueIdentifierType,
      verified,
      queryResultErrors,
      verificationMethod,
    } = verification
    logger.debug("Verification complete, verified:", verified)
    await Promise.all(
      this.onResultCallbacks[topic].map((callback) =>
        callback({
          // If there are failed proofs, we don't return the unique identifier
          // and we set the verified result to false
          uniqueIdentifier: hasFailedProofs ? undefined : uniqueIdentifier,
          uniqueIdentifierType: hasFailedProofs ? undefined : uniqueIdentifierType,
          verified: hasFailedProofs ? false : verified,
          verificationMethod,
          result,
          queryResultErrors,
          proofs,
          sdkInstance: this,
        }),
      ),
    )
  }

  /**
   * @notice Handle an encrypted message.
   * @param request The request.
   * @param outerRequest The outer request.
   */
  private async handleEncryptedMessage(topic: string, request: JsonRpcRequest) {
    logger.debug("Received encrypted message:", request)
    if (request.method === "accept") {
      logger.debug(`User accepted the request and is generating a proof`)
      await Promise.all(this.onGeneratingProofCallbacks[topic].map((callback) => callback(topic)))
    } else if (request.method === "reject") {
      logger.debug(`User rejected the request`)
      await Promise.all(this.onRejectCallbacks[topic].map((callback) => callback()))
    } else if (request.method === "proof") {
      logger.debug(`User generated proof`)
      this.topicToProofs[topic].push(request.params)
      await Promise.all(
        this.onProofGeneratedCallbacks[topic].map((callback) => callback(request.params)),
      )
      // If the results were received before all the proofs were generated,
      // we can handle the result now
      if (
        this.topicToResults[topic] &&
        request.params.total ===
          this.topicToProofs[topic].length + this.topicToFailedProofCount[topic]
      ) {
        await this.handleResult(topic)
      }
    } else if (request.method === "done") {
      logger.debug(`User sent the query result`)
      this.topicToResults[topic] = formatQueryResultDates(request.params)
      // Make sure all the proofs have been received, otherwise we'll handle the result later
      // once the proofs have all been received
      if (
        this.topicToProofs[topic].length > 0 &&
        this.topicToProofs[topic].length + this.topicToFailedProofCount[topic] ===
          this.topicToProofs[topic][0].total
      ) {
        await this.handleResult(topic)
      }
    } else if (request.method === "error") {
      const error = request.params.error
      if (error && error === "This ID is not supported yet") {
        // This means the user has an ID that is not supported yet
        // So we won't receive any proofs and we can handle the result now
        if (this.topicToResults[topic]) {
          await this.handleResult(topic)
        }
      } else if (error && error.startsWith("Cannot generate proof")) {
        // This means one of the disclosure proofs failed to be generated
        // So we need to keep track of the failed proof count
        this.topicToFailedProofCount[topic] += 1
        // If the expected proof count is now equal to the number of proofs received
        // and the results were received, we can handle the result now
        if (
          this.topicToResults[topic] &&
          this.topicToProofs[topic].length > 0 &&
          this.topicToProofs[topic].length + this.topicToFailedProofCount[topic] ===
            this.topicToProofs[topic][0].total
        ) {
          await this.handleResult(topic)
        }
      }
      await Promise.all(this.onErrorCallbacks[topic].map((callback) => callback(error)))
    }
  }

  private assertNotPolicyLocked(topic: string, method: string) {
    if (this.topicToPolicy[topic]) {
      throw new Error(
        `Cannot call .${method}() on a policy-driven request. The query for policy '${this.topicToPolicy[topic].id}' is immutable.`,
      )
    }
  }

  private getZkPassportRequest<T extends "online" | "offline" = "online">(
    topic: string,
  ): QueryBuilder<T> {
    return {
      eq: <T extends IDCredential>(key: T, value: IDCredentialValue<T>) => {
        this.assertNotPolicyLocked(topic, "eq")
        if (key === "issuing_country" || key === "nationality") {
          value = normalizeCountry(value as CountryName) as IDCredentialValue<T>
        }
        generalCompare("eq", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      gte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
        this.assertNotPolicyLocked(topic, "gte")
        numericalCompare("gte", key, value, topic, this.topicToConfig)
        if (key === "age" && ((value as number) < 1 || (value as number) >= 100)) {
          throw new Error("Age must be between 1 and 99 (inclusive)")
        }
        return this.getZkPassportRequest(topic)
      },
      gt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
        this.assertNotPolicyLocked(topic, "gt")
        numericalCompare("gt", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      lte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
        this.assertNotPolicyLocked(topic, "lte")
        numericalCompare("lte", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      lt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => {
        this.assertNotPolicyLocked(topic, "lt")
        numericalCompare("lt", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      range: <T extends NumericalIDCredential>(
        key: T,
        start: IDCredentialValue<T>,
        end: IDCredentialValue<T>,
      ) => {
        this.assertNotPolicyLocked(topic, "range")
        rangeCompare(key, [start, end], topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      in: <T extends "nationality" | "issuing_country">(key: T, value: IDCredentialValue<T>[]) => {
        this.assertNotPolicyLocked(topic, "in")
        value = value.map((v) => normalizeCountry(v as CountryName)) as IDCredentialValue<T>[]
        generalCompare("in", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      out: <T extends "nationality" | "issuing_country">(key: T, value: IDCredentialValue<T>[]) => {
        this.assertNotPolicyLocked(topic, "out")
        value = value.map((v) => normalizeCountry(v as CountryName)) as IDCredentialValue<T>[]
        generalCompare("out", key, value, topic, this.topicToConfig)
        return this.getZkPassportRequest(topic)
      },
      disclose: (key: DisclosableIDCredential) => {
        this.assertNotPolicyLocked(topic, "disclose")
        this.topicToConfig[topic][key] = {
          ...this.topicToConfig[topic][key],
          disclose: true,
        }
        return this.getZkPassportRequest(topic)
      },
      bind: <T extends keyof BoundData>(
        key: T,
        value: T extends "chain"
          ? SupportedChain
          : T extends "user_address"
            ? `0x${string}`
            : string | undefined,
      ) => {
        this.topicToConfig[topic].bind = {
          ...this.topicToConfig[topic].bind,
          [key]: value,
        }
        return this.getZkPassportRequest(topic)
      },
      sanctions: (
        countries: SanctionsCountries = "all",
        lists: SanctionsLists = "all",
        options: { strict?: boolean } = { strict: true },
      ) => {
        this.assertNotPolicyLocked(topic, "sanctions")
        this.topicToConfig[topic].sanctions = {
          ...this.topicToConfig[topic].sanctions,
          countries,
          // TODO: enable this once the circuits support custom lists
          /*countries === "all"
              ? "all"
              : Array.isArray(countries)
                ? ([
                    ...(this.topicToConfig[topic].sanctions?.countries ?? []),
                    ...countries,
                  ] as SanctionsCountries)
                : ([
                    ...(this.topicToConfig[topic].sanctions?.countries ?? []),
                    countries,
                  ] as SanctionsCountries),*/
          lists,
          // TODO: enable this once the circuits support custom lists
          /*lists === "all"
              ? "all"
              : Array.isArray(lists)
                ? [...(this.topicToConfig[topic].sanctions?.lists ?? []), ...lists]
                : [...(this.topicToConfig[topic].sanctions?.lists ?? []), lists],*/
          strict: options.strict ?? true,
        }
        return this.getZkPassportRequest(topic)
      },
      facematch: (mode: FacematchMode = "strict") => {
        this.assertNotPolicyLocked(topic, "facematch")
        this.topicToConfig[topic].facematch = {
          mode,
        }
        return this.getZkPassportRequest(topic)
      },
      raw: (query: Query) => {
        this.assertNotPolicyLocked(topic, "raw")
        const { policy, bind, ...conditions } = query
        if (policy) {
          if (Object.keys(conditions).length > 0) {
            throw new Error("A query with `policy` cannot also carry conditions (bind is allowed).")
          }
          this.getZkPassportRequest(topic).policy(policy)
          if (bind) this.topicToConfig[topic].bind = bind
        } else {
          this.topicToConfig[topic] = query
        }
        return this.getZkPassportRequest(topic)
      },
      policy: (id: string) => {
        this.assertCanApplyPolicy(topic, id)
        if (!this.dashboardConfig) {
          if (this.dashboardConfigError) throw this.dashboardConfigError
          throw new Error(
            `${this.domain} is not set up for ZKPassport verification. If this is your site, ` +
              `register the domain at https://dashboard.zkpassport.id.`,
          )
        }
        const policy = this.findPolicy(this.dashboardConfig, id)
        // Copy the query: the policy object is reused across requests, and a
        // later .bind() writes into it
        const { bind: _, ...policyQuery } = policy.query
        this.topicToConfig[topic] = policyQuery
        const svc = this.topicToService[topic]
        if (svc) {
          if (!this.topicToCallerPurpose[topic]) {
            svc.purpose = policy.purpose || DEFAULT_PURPOSE
          }
          if (!svc.scope) {
            svc.scope = policy.id
          }
          svc.policyId = policy.id
        }
        this.topicToPolicy[topic] = {
          id: policy.id,
          proofStorageEnabled: policy.proofStorageEnabled === true,
        }
        return this.getZkPassportRequest(topic)
      },
      done: (() => {
        this.topicToFailedProofCount[topic] = 0
        // Expose document_type if any fields are disclosed
        this.topicToConfig[topic] = withDocumentType(this.topicToConfig[topic])
        if (topic === "offline-query") {
          const query = this.topicToConfig[topic]
          delete this.topicToConfig[topic]
          delete this.topicToPolicy[topic]
          return { query }
        }

        const localConfig = this.topicToLocalConfig[topic]
        const query = this.topicToConfig[topic]
        const hasFaceMatch = !!query.facematch
        const hasStrictFacematch = !!query.facematch && query.facematch?.mode === "strict"

        // If nullifier type wasn't explicitly set, default to SALTED only for strict facematch
        // if (localConfig.uniqueIdentifierType === undefined) {
        //   if (hasStrictFacematch) {
        //     localConfig.uniqueIdentifierType = NullifierType.SALTED
        //     if (!localConfig.oprfKeyId) {
        //       localConfig.oprfKeyId = OPRF_DEFAULT_KEY_ID
        //     }
        //   }
        // }

        // Validate: SALTED nullifier requires strict facematch
        if (localConfig.uniqueIdentifierType === NullifierType.SALTED) {
          if ((localConfig.devMode === false && !hasStrictFacematch) || !hasFaceMatch) {
            throw new Error(
              "Salted nullifier requires strict facematch. Add .facematch('strict') to your query or remove the salted nullifier option.",
            )
          }
        }

        return {
          url: this._getUrl(topic),
          query: this.topicToConfig[topic],
          requestId: topic,
          policy: this.topicToPolicy[topic]?.id,
          onRequestReceived: (callback: () => void) =>
            this.onRequestReceivedCallbacks[topic].push(callback),
          onGeneratingProof: (callback: () => void) =>
            this.onGeneratingProofCallbacks[topic].push(callback),
          onBridgeConnect: (callback: () => void) =>
            this.onBridgeConnectCallbacks[topic].push(callback),
          onBridgeConnectionLost: (callback: () => void) =>
            this.onBridgeConnectionLostCallbacks[topic].push(callback),
          onProofGenerated: (callback: (proof: ProofResult) => void) =>
            this.onProofGeneratedCallbacks[topic].push(callback),
          onSuccess: (callback: (response: RequestSuccess) => OnSuccessVerdict) =>
            this.onSuccessCallbacks[topic].push(callback),
          onResult: (
            callback: (response: {
              uniqueIdentifier: string | undefined
              uniqueIdentifierType: NullifierType | undefined
              verified: boolean
              verificationMethod?: VerificationMethod
              result: QueryResult
              queryResultErrors?: Partial<QueryResultErrors>
              proofs: ProofResult[]
              sdkInstance: ZKPassport
            }) => void,
          ) => {
            warnOnResultDeprecated()
            this.onResultCallbacks[topic].push(callback)
          },
          onReject: (callback: () => void) => this.onRejectCallbacks[topic].push(callback),
          onError: (callback: (error: string) => void) =>
            this.onErrorCallbacks[topic].push(callback),
          isBridgeConnected: () => this.topicToBridge[topic].isBridgeConnected(),
          requestReceived: () => this.topicToRequestReceived[topic] === true,
        }
      }) as () => T extends "online" ? QueryBuilderResult : OfflineQueryBuilderResult,
    }
  }

  private async getDashboardConfig(): Promise<DashboardConfig | null> {
    if (this.dashboardConfig) return this.dashboardConfig
    if (!this.dashboardConfigPromise) {
      this.dashboardConfigPromise = this.fetchDashboardConfig()
        .then((c) => {
          this.dashboardConfig = c
          return c
        })
        .catch((e) => {
          this.dashboardConfigPromise = null
          throw e
        })
    }
    return this.dashboardConfigPromise
  }

  // Returns null when the domain is not registered with the dashboard.
  // That answer gets cached like a normal config; only failed requests are retried.
  private async fetchDashboardConfig(): Promise<DashboardConfig | null> {
    const url = `${DASHBOARD_API_BASE_URL}/public/project?domain=${encodeURIComponent(this.domain)}`
    let response: Response
    try {
      response = await fetch(url, { signal: AbortSignal.timeout(10000) })
    } catch (e) {
      throw new Error(
        `Failed to fetch dashboard config for domain '${this.domain}': ${(e as Error).message}`,
      )
    }
    if (!response.ok) {
      throw new Error(
        `Failed to fetch dashboard config for domain '${this.domain}': ${response.status} ${response.statusText}`,
      )
    }
    const config = (await response.json()) as DashboardConfig
    if (config && config.project === null) {
      return null
    }
    if (!config || !config.project || !Array.isArray(config.policies)) {
      throw new Error(`Invalid dashboard config response for domain '${this.domain}'`)
    }
    return config
  }

  private findPolicy(config: DashboardConfig, policyId: string): Policy {
    const policy = config.policies.find((p) => p.id === policyId)
    if (!policy) {
      throw new Error(
        `Policy '${policyId}' not found for domain '${this.domain}'. The dashboard returned ${config.policies.length} policies for this domain.`,
      )
    }
    if (!policy.query || typeof policy.query !== "object") {
      throw new Error(
        `Invalid policy '${policyId}' for domain '${this.domain}': missing query object.`,
      )
    }
    return policy
  }

  private assertCanApplyPolicy(topic: string, id: string): void {
    if (typeof id !== "string" || id.length === 0) {
      throw new Error(".policy() requires a non-empty string id.")
    }
    if (this.topicToPolicy[topic]) {
      throw new Error(
        `Cannot call .policy() more than once on a request (already set to '${this.topicToPolicy[topic].id}').`,
      )
    }
    if (Object.keys(this.topicToConfig[topic]).length > 0) {
      throw new Error(
        "Cannot combine .policy() with builder methods like .gte()/.disclose()/etc. Call .policy() first; only .bind() may follow it.",
      )
    }
  }

  /**
   * @notice Create a new request. To apply a policy, chain `.policy('<id>')` on
   * the returned builder; a policy locks the query.
   * @param name Your service name. Defaults to the dashboard branding, then the domain.
   * @param logo Your service logo. Defaults to the dashboard branding.
   * @param purpose Explanation shown to the user. Defaults to the policy's purpose (if any), then a generic message.
   * @param scope Use-case scope (drives the nullifier). Defaults to the policy id (if any), then the domain.
   * @param projectID The project ID of your service
   * @param validity How many seconds ago the proof checking the expiry date of the ID should have been generated
   * @param mode The proof mode (e.g. "fast" / "compressed").
   * @param devMode Whether to enable dev mode. This will allow you to verify mock proofs (i.e. from ZKR)
   * @param verifierMode How the received proofs are verified: "local", "api" or "auto" (default).
   * @param keyPairOverride A keypair from {@link getRequestKeyPair}, which keeps the request ID and bridge topic.
   * @param replayMissedMessages Redelivers what was already sent on this topic, for a request resumed on a new page.
   * @param config Settings for verifying the received proofs, see {@link VerificationConfig}.
   * @param allowedVerificationMethods The credentials your service accepts: tiers and/or exact schemes,
   * see {@link AllowedVerificationMethod}. Defaults to signed credentials only (tier 1); an ID verified
   * another way is refused by the app before proving and by `verify()` after.
   * @returns The query builder object.
   */
  public async request({
    name,
    logo,
    purpose,
    scope,
    projectID,
    mode,
    validity,
    devMode,
    uniqueIdentifierType,
    oprfKeyId,
    topicOverride,
    keyPairOverride,
    replayMissedMessages,
    cloudProverUrl,
    bridgeUrl,
    returnDeepLink,
    verifierMode,
    config,
    allowedVerificationMethods,
  }: {
    name?: string
    logo?: string
    purpose?: string
    scope?: string
    mode?: ProofMode
    projectID?: string
    validity?: number
    devMode?: boolean
    uniqueIdentifierType?: RequestedNullifierType
    oprfKeyId?: string
    topicOverride?: string
    keyPairOverride?: KeyPair
    replayMissedMessages?: boolean
    cloudProverUrl?: string
    bridgeUrl?: string
    returnDeepLink?: string
    verifierMode?: VerifierMode
    config?: VerificationConfig
    allowedVerificationMethods?: AllowedVerificationMethod[]
  }): Promise<QueryBuilder> {
    if (topicOverride === "offline-query") {
      throw new Error("You cannot override the topic with 'offline-query'")
    }
    // Rejects unknown entries now rather than in the app
    if (allowedVerificationMethods) serializeAllowedVerificationMethods(allowedVerificationMethods)

    if (oprfKeyId && uniqueIdentifierType === NullifierType.NONE) {
      throw new Error(
        "An OPRF key cannot be used with the NONE unique identifier type. Remove the oprfKeyId option or use the SALTED type.",
      )
    }

    let dashboardConfig: DashboardConfig | null = null
    try {
      dashboardConfig = await this.getDashboardConfig()
      this.dashboardConfigError = null
    } catch (e) {
      this.dashboardConfigError = e as Error
    }

    const bridge = await Bridge.create({
      keyPair: keyPairOverride,
      bridgeId: topicOverride,
      bridgeUrl,
      replayFrom: replayMissedMessages ? 1 : undefined,
    })

    // The bridge takes the first connection to a request as the website's. The request must not
    // be handed out, to be scanned, before this connection is open: a phone that got there first
    // would be reported as the website, and its handshake would be missed.
    await waitForBridgeConnection(bridge, BRIDGE_CONNECT_TIMEOUT_MS)

    const topic = bridge.connection.getBridgeId()

    this.topicToConfig[topic] = {}
    this.topicToCallerPurpose[topic] = purpose
    this.topicToService[topic] = {
      name: name || dashboardConfig?.project?.name || this.domain,
      logo: logo || dashboardConfig?.project?.logoUrl || "",
      purpose: purpose || DEFAULT_PURPOSE,
      scope,
      projectID,
      cloudProverUrl,
      bridgeUrl,
    }
    this.topicToProofs[topic] = []
    this.topicToLocalConfig[topic] = {
      validity: validity || DEFAULT_VALIDITY,
      mode: mode || "fast",
      devMode: devMode ?? false,
      uniqueIdentifierType: oprfKeyId ? NullifierType.SALTED : uniqueIdentifierType,
      oprfKeyId: oprfKeyId ?? null,
      returnDeepLink,
      verifierMode,
      config,
      allowedVerificationMethods,
    }

    this.onRequestReceivedCallbacks[topic] = []
    this.onGeneratingProofCallbacks[topic] = []
    this.onBridgeConnectCallbacks[topic] = []
    this.onBridgeConnectionLostCallbacks[topic] = []
    this.onProofGeneratedCallbacks[topic] = []
    this.onSuccessCallbacks[topic] = []
    this.onResultCallbacks[topic] = []
    this.onRejectCallbacks[topic] = []
    this.onErrorCallbacks[topic] = []

    this.topicToPublicKey[topic] = bridge.getPublicKey()

    this.topicToBridge[topic] = bridge

    bridge.onConnect(async (reconnection: boolean) => {
      logger.debug("Bridge connected")
      logger.debug("Is reconnection:", reconnection)
      await Promise.all(this.onBridgeConnectCallbacks[topic].map((callback) => callback()))
    })
    bridge.onDisconnect(async (event) => {
      if (event.wasIntentionalClose || event.willReconnect) return
      logger.debug("Bridge connection lost")
      await Promise.all(this.onBridgeConnectionLostCallbacks[topic].map((callback) => callback()))
    })
    bridge.onSecureChannelEstablished(async () => {
      logger.debug("Secure channel established")
      await Promise.all(this.onRequestReceivedCallbacks[topic].map((callback) => callback()))
    })
    // eslint-disable-next-line
    bridge.onSecureMessage(async (message: any) => {
      logger.debug("Received message:", message)
      try {
        await this.handleEncryptedMessage(topic, message)
      } catch (reason) {
        logger.error("Failed to handle a bridge message:", reason)
      }
    })
    return this.getZkPassportRequest(topic)
  }

  /**
   * @notice Create a new offline query
   * Unlike request(), this function does not connect to the bridge.
   * It returns only the query object and no callbacks and no URL.
   * This can be useful to recreate the same query server-side when calling `verify()`
   * to ensure the original query wasn't tampered with.
   * @returns The query builder object.
   */
  public createQuery(): QueryBuilder<"offline"> {
    return createOfflineQuery()
  }

  /**
   * @notice Verify the proofs received from the mobile app.
   * @param proofs The proofs to verify.
   * @param originalQuery The original query that was sent to the mobile app.
   * @param queryResult The query result to verify against
   * @param validity How many seconds ago the proof checking the expiry date of the ID should have been generated
   * @param scope The scope used in the original request, if any. Proofs generated for a different scope fail verification.
   * @param devMode Whether to enable dev mode. This will allow you to verify mock proofs (i.e. from ZKR)
   * @param writingDirectory The directory (e.g. `./tmp`) where the necessary temporary artifacts for verification are written to.
   * It should only be needed when running the `verify` function on a server with restricted write access (e.g. Vercel)
   * @param oprfKeyId The OPRF key id used in the original request, if any.
   * @param uniqueIdentifierType The unique identifier type requested in the original request, if any.
   * Proofs using a different type fail verification.
   * @param verifierMode "local" verifies with the verifier bundled in this SDK, "api" with the
   * ZKPassport verifier API, and "auto" (default) verifies locally but defers to the API when
   * the local result is not verified — e.g. proofs from a newer bb version than this SDK supports.
   * @param config Verification settings such as the RPC URL, see {@link VerificationConfig}.
   * @param allowedVerificationMethods The credentials your service accepts, see {@link AllowedVerificationMethod}.
   * Defaults to signed credentials only (tier 1).
   * @returns An object containing the unique identifier associated to the user
   * and a boolean indicating whether the proofs were successfully verified.
   */
  public async verify(args: {
    proofs: Array<ProofResult>
    originalQuery: Query
    queryResult: QueryResult
    validity?: number
    scope?: string
    devMode?: boolean
    writingDirectory?: string
    oprfKeyId?: string
    uniqueIdentifierType?: RequestedNullifierType
    verifierMode?: VerifierMode
    config?: VerificationConfig
    allowedVerificationMethods?: AllowedVerificationMethod[]
  }): Promise<VerificationResult>
  /**
   * @notice Verify a proof envelope against the query, or the dashboard policy, it was requested with.
   * Takes the request's own shape and throws instead of returning a `verified` flag.
   * @param proof The envelope the client produced, passed on as received.
   * @param query The query the request was made with. Give this or `policyId`, not both.
   * @param policyId The dashboard policy the request was made with. On-chain policies are not supported here yet.
   * @param service The service settings of the request. `domain` defaults to the constructor's and
   * `scope` to the policy id, if any.
   * @param overrides Verification settings such as the RPC URL, see {@link VerificationConfig}.
   * @returns The unique identifier (absent when none was requested), the proven result keyed like
   * the query, and the data the proof is bound to. The bound data is not checked against anything:
   * compare it with the account or nonce you expected.
   * @throws A {@link ZKPassportVerifyError}, with `kind: "not-verified"` and `queryResultErrors`
   * when the proofs do not satisfy the request.
   */
  public async verify(args: VerifyRequest): Promise<VerifyResponse>
  public async verify(
    args: LegacyVerifyArguments | VerifyRequest,
  ): Promise<VerificationResult | VerifyResponse> {
    if (args && "proof" in args) return this.verifyRequest(args)
    const {
      proofs,
      queryResult,
      validity,
      scope,
      devMode = false,
      writingDirectory,
      oprfKeyId,
      uniqueIdentifierType,
      verifierMode = "auto",
      config,
      allowedVerificationMethods,
    } = args
    let { originalQuery } = args
    if (!originalQuery || !queryResult) {
      throw new Error("verify() requires `originalQuery` and `queryResult`")
    }
    // Expose document_type if any fields are disclosed
    originalQuery = withDocumentType(originalQuery)
    const notVerified: VerificationResult = {
      uniqueIdentifier: undefined,
      uniqueIdentifierType: undefined,
      verified: false,
    }
    // If no proofs were generated, the results can't be trusted.
    // We still return it but verified will be false
    if (!proofs || proofs.length === 0) {
      return notVerified
    }
    const params = {
      proofs,
      originalQuery,
      queryResult,
      validity,
      scope,
      devMode,
      oprfKeyId,
      allowedVerificationMethods,
    }
    const localParams = { ...params, writingDirectory, config }
    const apiParams = { ...params, domain: this.domain }
    const requestedType = oprfKeyId ? NullifierType.SALTED : uniqueIdentifierType

    let result: VerificationResult
    // The hosted verifier only knows the published circuits and checks roots on the query's chain,
    // so proofs made with circuits served from elsewhere, or checked on another registry chain,
    // can only be verified locally, and its errors would be misleading
    if (
      verifierMode === "local" ||
      (verifierMode === "auto" && (config?.circuitsUrl || config?.registryChain))
    ) {
      result = await this.verifyLocally(localParams)
    } else if (verifierMode === "api") {
      result = (await verifyWithVerifierApi(apiParams)) ?? notVerified
    } else {
      let localResult: VerificationResult | undefined
      try {
        localResult = await this.verifyLocally(localParams)
      } catch (e) {
        console.warn("Local proof verification failed:", e)
      }
      result = localResult?.verified
        ? localResult
        : ((await verifyWithVerifierApi(apiParams)) ?? localResult ?? notVerified)
    }
    return enforceUniqueIdentifierType(
      enforceVerificationMethodPolicy(result, allowedVerificationMethods),
      requestedType,
    )
  }

  private async verifyRequest(request: VerifyRequest): Promise<VerifyResponse> {
    if (request.query && request.policyId) {
      throw new ZKPassportVerifyError(
        "invalid-request",
        "A policyId carries its own query; remove the query option or drop the policyId.",
      )
    }
    const domain = request.service?.domain
    const verifier =
      domain === undefined || normalizeHostname(domain) === this.domain
        ? this
        : new ZKPassport(domain)
    const policy =
      request.policyId === undefined
        ? undefined
        : await verifier.resolveDashboardPolicy(request.policyId)
    const legacyArguments = toLegacyVerifyArguments(request, policy)

    const verification = await verifier.verify(legacyArguments)
    if (!verification.verified) {
      throw new ZKPassportVerifyError(
        "not-verified",
        "The proofs do not satisfy the request.",
        verification.queryResultErrors,
      )
    }
    const response: VerifyResponse = { result: toPublicResult(legacyArguments.queryResult) }
    if (verification.uniqueIdentifier !== undefined) {
      response.uniqueIdentifier = verification.uniqueIdentifier
    }
    const bind = toPublicBind(legacyArguments.queryResult)
    if (bind) response.bind = bind
    return response
  }

  private async resolveDashboardPolicy(policyId: string): Promise<Policy> {
    if (typeof policyId !== "string" || policyId.length === 0) {
      throw new ZKPassportVerifyError("invalid-request", "policyId must be a non-empty string.")
    }
    let parsed: ParsedPolicyId
    try {
      parsed = parsePolicyId(policyId)
    } catch (e) {
      throw new ZKPassportVerifyError("invalid-request", (e as Error).message)
    }
    if (parsed.kind === "onchain") {
      throw new ZKPassportVerifyError(
        "unsupported",
        `Policy "${policyId}" lives on-chain, and verify() does not support on-chain policies ` +
          "here yet. Use a dashboard policy or a query.",
      )
    }
    try {
      const config = await this.getDashboardConfig()
      if (!config) {
        throw new Error(
          `Policy '${parsed.id}' cannot be resolved: no dashboard project is registered for domain '${this.domain}'.`,
        )
      }
      return this.findPolicy(config, parsed.id)
    } catch (e) {
      throw new ZKPassportVerifyError("policy-unavailable", (e as Error).message)
    }
  }

  private async verifyLocally({
    proofs,
    originalQuery,
    queryResult,
    validity,
    scope,
    devMode = false,
    writingDirectory,
    oprfKeyId,
    config,
    allowedVerificationMethods,
  }: {
    proofs: Array<ProofResult>
    originalQuery: Query
    queryResult: QueryResult
    validity?: number
    scope?: string
    devMode?: boolean
    writingDirectory?: string
    oprfKeyId?: string
    config?: VerificationConfig
    allowedVerificationMethods?: AllowedVerificationMethod[]
  }): Promise<VerificationResult> {
    const formattedResult: QueryResult = formatQueryResultDates(queryResult)

    // The version picks the public-input layout and the circuit manifest, so every proof must
    // state the same well-formed one: a proof without it would be read with the layout of
    // circuits made before the verification method existed, as a chip read
    const version = proofs[0]?.version
    if (!isCircuitVersion(version) || proofs.some((proof) => proof.version !== version)) {
      console.warn("The proofs must all state the same circuit version")
      return { uniqueIdentifier: undefined, uniqueIdentifierType: undefined, verified: false }
    }

    // Automatically set the writing directory to `/tmp` if it is not provided
    // and the code is not running in the browser
    if (typeof window === "undefined" && !writingDirectory) {
      writingDirectory = "/tmp"
    }
    // Starts bb only once the public inputs check out and a proof needs it, so rejected proofs and
    // outer EVM proofs, which are verified on chain, never spawn bb
    const bbVerifier = new BBVerifier({ writingDirectory })
    let verified = true
    let uniqueIdentifier: string | undefined
    let uniqueIdentifierType: NullifierType | undefined
    let queryResultErrors: Partial<QueryResultErrors> | undefined = undefined
    let verificationMethod: VerificationMethod | undefined
    try {
      const registryClient = createRegistryClient(
        config?.registryChain ?? getChainFromQuery(originalQuery, devMode),
        getRegistryClientOptions(config),
      )
      const {
        isCorrect,
        uniqueIdentifier: uniqueIdentifierFromPublicInputs,
        uniqueIdentifierType: uniqueIdentifierTypeFromPublicInputs,
        queryResultErrors: queryResultErrorsFromPublicInputs,
        rootTimestamp,
        circuitRegistryRoot,
        verificationMethod: verificationMethodFromPublicInputs,
      } = await PublicInputChecker.checkPublicInputs(
        this.domain,
        proofs,
        originalQuery,
        formattedResult,
        validity,
        scope,
        oprfKeyId,
        devMode,
        registryClient,
        allowedVerificationMethods,
      )
      verificationMethod = verificationMethodFromPublicInputs
      uniqueIdentifier = uniqueIdentifierFromPublicInputs
      uniqueIdentifierType = uniqueIdentifierTypeFromPublicInputs
      verified = isCorrect
      queryResultErrors = isCorrect ? undefined : queryResultErrorsFromPublicInputs
      if (
        (uniqueIdentifierType === NullifierType.SALTED_MOCK ||
          uniqueIdentifierType === NullifierType.NON_SALTED_MOCK) &&
        !devMode
      ) {
        // If the unique identifier type is a mock nullifier and it is not in dev mode,
        // the proofs are considered invalid as these are mock proofs only meant
        // for testing purposes
        verified = false
        console.warn(
          "You are trying to verify a mock proof. This is only allowed in dev mode. To enable dev mode, set the `devMode` parameter to `true` in the request function parameters.",
        )
      }
      // Only proceed with the proof verification if the public inputs are correct
      if (verified) {
        // The public input checks accepted the root an outer proof commits to
        const circuitManifest = circuitRegistryRoot
          ? await registryClient.getCircuitManifest(circuitRegistryRoot)
          : await registryClient.getCircuitManifest(undefined, {
              // We assume all proofs have the same version
              version: proofs[0].version,
            })

        if (!circuitRegistryRoot) {
          const circuitRootCheck = await PublicInputChecker.checkCircuitRegistryRoot(
            circuitManifest.root,
            {},
            devMode,
            rootTimestamp,
            originalQuery,
            registryClient,
          )
          verified = circuitRootCheck.isCorrect
          queryResultErrors = verified ? undefined : circuitRootCheck.queryResultErrors
        }

        for (const proof of proofs) {
          if (!verified) {
            // Break the loop if the proof is not valid
            // and don't bother checking the other proofs
            break
          }
          const isOuterEVM = proof.name?.startsWith("outer_evm_")
          const proofName = proof.name!
          const hostedPackagedCircuit = await registryClient.getPackagedCircuit(
            proofName,
            circuitManifest,
            // TODO: set to always validate when the issue is vkey hash calculation is fixed
            { validate: !isOuterEVM },
          )
          if (isOuterEVM) {
            verified = await SolidityVerifier.verify({
              proof,
              rpcUrl: registryClient.getRpcUrl(),
              validityPeriodInSeconds: validity,
              domain: this.domain,
              scope,
              devMode,
            })
          } else {
            verified = await bbVerifier.verify(proof, hostedPackagedCircuit)
          }
        }
      }
    } finally {
      // Always release the bb.js instance, or its worker threads keep the process alive
      await bbVerifier.destroy()
    }

    // If the proofs are not verified, we don't return the unique identifier
    uniqueIdentifier = verified ? uniqueIdentifier : undefined
    uniqueIdentifierType = verified ? uniqueIdentifierType : undefined
    return {
      uniqueIdentifier,
      uniqueIdentifierType,
      verified,
      queryResultErrors,
      verificationMethod,
    }
  }

  public getSolidityVerifierDetails(): {
    address: `0x${string}`
    functionName: string
    abi: {
      type: "function" | "event" | "constructor"
      name: string
      inputs: { name: string; type: string; internalType: string }[]
      outputs: { name: string; type: string; internalType: string }[]
    }[]
  } {
    return SolidityVerifier.getDetails()
  }

  public getSolidityVerifierParameters({
    proof,
    validityPeriodInSeconds = DEFAULT_VALIDITY,
    domain,
    scope,
    devMode = false,
  }: {
    proof: ProofResult
    validityPeriodInSeconds?: number
    domain?: string
    scope?: string
    devMode?: boolean
  }) {
    return SolidityVerifier.getParameters({
      proof,
      validityPeriodInSeconds,
      domain: domain ?? this.domain,
      scope,
      devMode,
    })
  }

  /**
   * Get the capsules an Aztec contract's `verify_zkpassport_proof` reads for a proof, as plain
   * data: `{ capsules: [{ slot, fields }] }`, fields as 0x-prefixed hex. `@zkpassport/aztec`'s
   * `toAztecCapsules` turns them into aztec.js capsules for a contract and a sender.
   * @param proof The `outer_count_N` proof of a circuits 0.23.x request made in `compressed` mode.
   * @param network The Aztec network the proof will be verified on, `aztec` or `aztec_testnet`.
   * Required for a proof bound to no Aztec network; for a bound one it must be the bound network.
   * @returns The proof capsule, then a disclose, sanctions or face match capsule for each of those
   * the proof carries.
   */
  public async getAztecVerifierParameters({
    proof,
    network,
  }: {
    proof: ProofResult
    network?: AztecNetwork
  }): Promise<AztecVerifierParameters> {
    return AztecVerifier.getParameters({
      proof,
      registryClient: createRegistryClient(AztecVerifier.getChain(proof, network)),
    })
  }

  private _getUrl(requestId: string) {
    const base64Config = Buffer.from(JSON.stringify(this.topicToConfig[requestId])).toString(
      "base64",
    )
    const base64Service = Buffer.from(JSON.stringify(this.topicToService[requestId])).toString(
      "base64",
    )
    const pubkey = this.topicToPublicKey[requestId]
    // The timestamp is the current time minus the validity period
    // essentially, the data integrity check proof needs to have been generated after the timestamp
    const timestamp = Math.floor(Date.now() / 1000) - this.topicToLocalConfig[requestId].validity
    const nullifierType = this.topicToLocalConfig[requestId].uniqueIdentifierType
    const oprfKeyId = this.topicToLocalConfig[requestId].oprfKeyId
    const returnDeepLink = this.topicToLocalConfig[requestId].returnDeepLink
    // The popup moves a request the App Clip can start to the `/c` link; the SDK's own URL
    // stays on `/r`
    let url = `https://zkpassport.id/r?d=${this.domain}&t=${requestId}&c=${encodeURIComponent(base64Config)}&s=${encodeURIComponent(base64Service)}&p=${pubkey}&m=${this.topicToLocalConfig[requestId].mode}&v=${VERSION}&dt=${timestamp}&dev=${this.topicToLocalConfig[requestId].devMode ? "1" : "0"}`
    if (nullifierType != null) {
      url += `&nt=${nullifierType}`
    }
    if (oprfKeyId) {
      url += `&oprf_k=${oprfKeyId}`
    }
    if (returnDeepLink) {
      url += `&r=${encodeURIComponent(returnDeepLink)}`
    }
    const allowedVerificationMethods = this.topicToLocalConfig[requestId].allowedVerificationMethods
    if (allowedVerificationMethods) {
      url += `&ac=${serializeAllowedVerificationMethods(allowedVerificationMethods)}`
    }
    return url
  }

  /**
   * @notice Returns the URL of the request.
   * @param requestId The request ID.
   * @returns The URL of the request.
   */
  public getUrl(requestId: string) {
    return this._getUrl(requestId)
  }

  /**
   * @notice Returns the resolved service details (name, logo, purpose) shown to the
   * user for a pending request, including branding resolved from the dashboard config.
   * @param requestId The request ID.
   */
  public getServiceDetails(requestId: string): Service | undefined {
    return this.topicToService[requestId]
  }

  /**
   * @notice Returns the bridge keypair of a request. A request ID is its public key, so passing the
   * keypair back as `keyPairOverride` rebuilds the same request on the same bridge topic.
   * @param requestId The request ID.
   * @returns The keypair, or undefined once the request has been cancelled.
   */
  public getRequestKeyPair(requestId: string): KeyPair | undefined {
    return this.topicToBridge[requestId]?.getKeyPair()
  }

  /**
   * @notice Checks whether the phone that picked up a request is still on its bridge, by sending a
   * ping that the phone answers. A request read back after a reload only knows how far the phone
   * once got, not that it is still there.
   * @param requestId The request ID.
   * @param timeoutMs How long to wait for the phone to answer.
   * @returns True when the phone answers in time; false when it does not, or the request is gone.
   */
  public isPhoneConnected(requestId: string, timeoutMs = 5000): Promise<boolean> {
    const bridge = this.topicToBridge[requestId]
    if (!bridge) return Promise.resolve(false)
    return new Promise((resolve) => {
      let settled = false
      const ping = () => {
        try {
          bridge.connection
            .getWebSocket()
            ?.send(JSON.stringify({ method: "ping", params: {}, nocache: true }))
        } catch (reason) {
          logger.debug("Could not ping the phone:", reason)
        }
      }
      const stopListening = bridge.onRawMessage((raw: unknown) => {
        let method: unknown
        try {
          method = JSON.parse(String(raw))?.method
        } catch {
          return
        }
        if (method === "pong" || method === "ping") finish(true)
      })
      const stopWaitingForConnect = bridge.onConnect(ping)
      const timer = setTimeout(() => finish(false), timeoutMs)
      function finish(connected: boolean) {
        if (settled) return
        settled = true
        clearTimeout(timer)
        stopListening()
        stopWaitingForConnect()
        resolve(connected)
      }
      if (bridge.isBridgeConnected()) ping()
    })
  }

  /**
   * @notice Cancels a request by closing the WebSocket connection and deleting the associated data.
   * @param requestId The request ID.
   */
  public cancelRequest(requestId: string) {
    if (this.topicToBridge[requestId]) {
      this.topicToBridge[requestId].close()
      delete this.topicToBridge[requestId]
    }
    delete this.topicToPublicKey[requestId]
    delete this.topicToConfig[requestId]
    delete this.topicToLocalConfig[requestId]
    delete this.topicToProofs[requestId]
    delete this.topicToFailedProofCount[requestId]
    delete this.topicToResults[requestId]
    delete this.topicToPolicy[requestId]
    this.onRequestReceivedCallbacks[requestId] = []
    this.onGeneratingProofCallbacks[requestId] = []
    this.onBridgeConnectCallbacks[requestId] = []
    this.onBridgeConnectionLostCallbacks[requestId] = []
    this.onProofGeneratedCallbacks[requestId] = []
    this.onSuccessCallbacks[requestId] = []
    this.onResultCallbacks[requestId] = []
    this.onRejectCallbacks[requestId] = []
    this.onErrorCallbacks[requestId] = []
  }

  /**
   * @notice Clears all requests.
   */
  public clearAllRequests() {
    for (const requestId in this.topicToBridge) {
      this.cancelRequest(requestId)
    }
  }
}
