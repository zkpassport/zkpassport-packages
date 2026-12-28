import {
  BoundData,
  IDCredential,
  IDCredentialValue,
  NumericalIDCredential,
  NullifierType,
  QueryResult,
  SanctionsCountries,
  SanctionsLists,
  DisclosableCredential,
  FacematchMode,
  ProofResult,
  SupportedChain,
  Query,
  VerificationMethod,
  type AllowedVerificationMethod,
} from "@zkpassport/utils"
import type { ZKPassport } from "./index"

export type QueryResultError<T> = {
  expected?: T
  received?: T
  message: string
}

export type QueryResultErrors = {
  [
    key in
      | IDCredential
      | "sig_check_dsc"
      | "sig_check_id_data"
      | "data_check_integrity"
      | "attested_id"
      | "verification_method"
      | "outer"
      | "disclose"
      | "bind"
      | "facematch"
      | "sanctions"
      | "address"
  ]: {
    disclose?: QueryResultError<string | number | Date>
    gte?: QueryResultError<number | Date>
    gt?: QueryResultError<number | Date>
    lte?: QueryResultError<number | Date>
    lt?: QueryResultError<number | Date>
    range?: QueryResultError<[number | Date, number | Date]>
    in?: QueryResultError<string[]>
    out?: QueryResultError<string[]>
    eq?: QueryResultError<string | number | Date>
    commitment?: QueryResultError<string>
    date?: QueryResultError<string>
    certificate?: QueryResultError<string>
    circuit?: QueryResultError<string>
    revocation?: QueryResultError<string>
    scope?: QueryResultError<string>
  }
}

// How verify() checks proofs: "local" uses the verifier bundled with this SDK,
// "api" uses the hosted ZKPassport verifier API, and "auto" verifies locally
// but defers to the API when the local result is not verified.
export type VerifierMode = "auto" | "local" | "api"

export type VerificationConfig = {
  /**
   * RPC used for the on-chain reads during local verification: the registry root checks
   * and the Solidity verifier. It must serve the chain whose registry checks the proofs (see
   * `registryChain`). Defaults to the built-in endpoint for that chain.
   */
  rpcUrl?: string
  /**
   * The chain whose registry checks the proofs' roots during local verification. Defaults to the
   * chain the query binds to, or Sepolia in dev mode and Ethereum otherwise. For a verifier that
   * receives proofs without their query's binding, such as an OPRF node's auth bundle, and finds
   * the chain from the proofs' roots.
   */
  registryChain?: SupportedChain
  /**
   * Where to fetch the circuit manifest and the packaged circuits (the verification keys) from,
   * instead of ZKPassport's CDN. For verifying proofs made with locally packaged circuits, served
   * with the circuits repo's `serve-circuits` script: it must be the same server the app proved
   * with. Expects `<url>/by-version/<version>/manifest.json`, `<url>/by-root/<root>/manifest.json`
   * and `<url>/by-hash/<vkey hash>.json`.
   */
  circuitsUrl?: string
}

// The nullifier types a service can ask for. The mock ones only ever come from the app in dev mode.
export type RequestedNullifierType =
  NullifierType.NON_SALTED | NullifierType.SALTED | NullifierType.NONE

export type VerificationResult = {
  uniqueIdentifier: string | undefined
  uniqueIdentifierType: NullifierType | undefined
  verified: boolean
  /**
   * The scheme the proofs were made under. Its tier (`getTierForVerificationMethod`) says what
   * they rest on. Tier 1: the ID's chip, signed by its issuing country. Tier 2: the printed data
   * page read by camera and attested by the device (App Attest or Android key attestation) together with
   * a strict face match. A Tier 2 unique identifier is derived from the printed MRZ, not from a
   * signature, so it is not proof against fabricated documents.
   */
  verificationMethod?: VerificationMethod
  /** The scheme the address was verified with, when the request asked about the address */
  addressVerificationMethod?: VerificationMethod
  queryResultErrors?: Partial<QueryResultErrors>
}

export type SolidityProofVerificationData = {
  vkeyHash: string
  proof: string
  publicInputs: string[]
}

export type SolidityServiceConfig = {
  validityPeriodInSeconds: number
  domain: string
  scope: string
  devMode: boolean
  /** The credentials the service accepts; empty means signed credentials only */
  allowedVerificationMethods?: AllowedVerificationMethod[]
}

export type SolidityVerifierParameters = {
  version: string
  proofVerificationData: SolidityProofVerificationData
  committedInputs: string
  serviceConfig: SolidityServiceConfig
}

export type Policy = {
  id: string
  name: string
  purpose: string
  projectId: string | null
  query: Query
  proofStorageEnabled?: boolean
}

export type DashboardConfig = {
  project: {
    name: string
    domain: string
    logoUrl: string | null
    allowedOrigins: string[]
  }
  policies: Policy[]
}

// The completed request's raw proofs and query result, before any verification
export type RequestSuccess = {
  proofs: ProofResult[]
  result: QueryResult
}

// What an onSuccess handler may return: false (or a promise resolving to false)
// makes the UI components show their error state instead of success
export type OnSuccessVerdict = void | boolean | Promise<void | boolean>

export type QueryBuilderResult = {
  /**
   * The URL of the request.
   *
   * You can either encode the URL in a QR code or let the user click the link
   * to this URL on your website if they're visiting your website on their phone.
   */
  url: string
  /**
   * The query object.
   */
  query: Query
  /**
   * The id of the request.
   */
  requestId: string
  /**
   * The id of the policy used to build the request, if one was provided.
   */
  policy?: string
  /**
   * Called when the user has scanned the QR code or clicked the link to the request.
   *
   * This means the user is currently viewing the request popup with your website information
   * and the information requested from them.
   */
  onRequestReceived: (callback: () => void) => void
  /**
   * Called when the user has accepted the request and
   * started to generate the proof on their phone.
   */
  onGeneratingProof: (callback: () => void) => void
  /**
   * Called when the SDK successfully connects to the bridge with the mobile app.
   */
  onBridgeConnect: (callback: () => void) => void
  /**
   * Called when the connection to the bridge is lost and the SDK has stopped
   * trying to reconnect on its own. A later `onBridgeConnect` means it came back.
   */
  onBridgeConnectionLost: (callback: () => void) => void
  /**
   * Called when the user has generated a proof.
   *
   * There is a minimum of 4 proofs, but there can be more depending
   * on the type of information requested from the user.
   */
  onProofGenerated: (callback: (proof: ProofResult) => void) => void
  /**
   * Called when the user has completed the request and all proofs were received.
   *
   * The proofs are not verified at this point: send them along with the result
   * to your backend and verify them there with `verify()`. The UI components wait
   * for this callback before showing their success state; return `false` (or throw)
   * to show the error state instead, e.g. when your backend rejects the proofs.
   */
  onSuccess: (callback: (response: RequestSuccess) => OnSuccessVerdict) => void
  /**
   * Called when the user has sent the query result.
   *
   * The response contains the unique identifier associated to the user,
   * your domain name and chosen scope, along with the query result and whether
   * the proofs were successfully verified.
   *
   * @deprecated The verified flag can be tampered with in the browser. Use `onSuccess`
   * and verify the proofs on your backend with `verify()`.
   */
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
  ) => void
  /**
   * Called when the user has rejected the request.
   */
  onReject: (callback: () => void) => void
  /**
   * Called when an error occurs, such as one of the requirements not being met
   * or a proof failing to be generated.
   */
  onError: (callback: (error: string) => void) => void
  /**
   * @returns true if the bridge with the mobile app is connected
   */
  isBridgeConnected: () => boolean
  /**
   * Get if the user has scanned the QR code or the link to this request
   * @returns true if the request has been received by the user on their phone
   */
  requestReceived: () => boolean
}

export type OfflineQueryBuilderResult = {
  query: Query
}

export type QueryBuilder<T extends "online" | "offline" = "online"> = {
  /**
   * Requires this attribute to be equal to the provided value.
   * @param key The attribute to compare.
   * @param value The value of the attribute you require.
   */
  eq: <T extends IDCredential>(key: T, value: IDCredentialValue<T>) => QueryBuilder
  /**
   * Requires this attribute to be greater than or equal to the provided value.
   * @param key The attribute to compare.
   * @param value The value of the attribute you require.
   */
  gte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => QueryBuilder
  /**
   * Requires this attribute to be greater than the provided value.
   * @param key The attribute to compare.
   * @param value The value of the attribute you require.
   */
  gt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => QueryBuilder
  /**
   * Requires this attribute to be less than or equal to the provided value.
   * @param key The attribute to compare.
   * @param value The value of the attribute you require.
   */
  lte: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => QueryBuilder
  /**
   * Requires this attribute to be less than the provided value.
   * @param key The attribute to compare.
   * @param value The value of the attribute you require.
   */
  lt: <T extends NumericalIDCredential>(key: T, value: IDCredentialValue<T>) => QueryBuilder
  /**
   * Requires this attribute to be included in the provided range.
   * @param key The attribute to compare.
   * @param start The start of the range.
   * @param end The end of the range.
   */
  range: <T extends NumericalIDCredential>(
    key: T,
    start: IDCredentialValue<T>,
    end: IDCredentialValue<T>,
  ) => QueryBuilder
  /**
   * Requires this attribute to be included in the provided list.
   * @param key The attribute to compare.
   * @param value The list of values to check inclusion against.
   */
  in: <T extends "nationality" | "issuing_country">(
    key: T,
    value: IDCredentialValue<T>[],
  ) => QueryBuilder
  /**
   * Requires this attribute to be excluded from the provided list.
   * @param key The attribute to compare.
   * @param value The list of values to check exclusion against.
   */
  out: <T extends "nationality" | "issuing_country">(
    key: T,
    value: IDCredentialValue<T>[],
  ) => QueryBuilder
  /**
   * Requires this attribute to be disclosed. `"address"` discloses the holder's whole address.
   * @param key The attribute to disclose.
   */
  disclose: (key: DisclosableCredential) => QueryBuilder
  /**
   * Binds a value to the request.
   * @param key The key of the value to bind.
   * @param value The value to bind the request to.
   */
  bind: <T extends keyof BoundData>(
    key: T,
    value: T extends "chain"
      ? SupportedChain
      : T extends "user_address"
        ? `0x${string}`
        : string | undefined,
  ) => QueryBuilder
  /**
   * Requires that the ID holder is not part of any of the specified sanction lists.
   * @param countries The country or list of countries whose sanction lists to check against. Defaults to "all".
   * e.g. "US", ["US", "GB", "CH", "EU"], "all"
   * @param lists The specific lists from a given country to check against. Defaults to "all".
   * e.g. ["OFAC_SDN"], "all"
   * @param options The options to use for the sanction check.
   * @param options.strict Whether to use a strict sanction check. Defaults to true.
   *
   * Both modes reject a match on name and date of birth, name and year of birth, or passport
   * number and nationality. Strict mode also rejects a match on first and last name alone, so it
   * has a higher false positive rate but is harder to evade.
   */
  sanctions: (
    countries?: SanctionsCountries,
    lists?: SanctionsLists,
    options?: { strict?: boolean },
  ) => QueryBuilder
  /**
   * Requires that the ID holder's face matches the photo on the ID.
   * @param mode The mode to use for the face match. Defaults to "strict".
   * @param mode "strict" - The user will have to go through an extensive liveness check to prevent spoofing making it more secure.
   * Best for high security requirements such as KYC.
   * @param mode "regular" - The user will only have to go through a basic liveness check to prevent spoofing, making it faster for the user.
   * Best for lower security requirements that requires fast verification such as age verification.
   */
  facematch: (mode?: FacematchMode) => QueryBuilder
  /**
   * Requires a proof of the ID holder's address, by the verification methods the service's
   * `allowedAddressVerificationMethods` accepts, without disclosing it. `.disclose("address")`
   * also asks for the address itself.
   */
  address: () => QueryBuilder
  // @internal Seed from an already-built (serialized) Query, replacing anything
  // set so far. Used by the hosted popup.
  raw: (query: Query) => QueryBuilder<T>
  /**
   * Applies a policy fetched from the dashboard. The policy's query is locked, and its
   * purpose and scope are used unless the request sets its own. Combining with builder
   * methods (except `.bind()`, which may follow it) or calling twice throws.
   * @param id The policy id (e.g. `'pol_xyz'`).
   */
  policy: (id: string) => QueryBuilder<T>
  /**
   * Builds the request.
   *
   * This will return the URL of the request, which you can either encode in a QR code
   * or provide as a link to the user if they're visiting your website on their phone.
   * It also returns all the callbacks you can use to handle the user's response.
   */
  done: () => T extends "online" ? QueryBuilderResult : OfflineQueryBuilderResult
}
