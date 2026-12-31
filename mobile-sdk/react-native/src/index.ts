import { requireNativeModule } from "expo"

/** What the proofs must show. A field left out is not asked. */
export type Query = {
  /** Inclusive bounds: "under 65" is `{ max: 64 }`. */
  age?: { min?: number; max?: number }
  birthdate?: DateBounds
  expiry_date?: DateBounds
  nationality?: Countries
  issuing_country?: Countries
  document_type?: Disclosure
  firstname?: Disclosure
  lastname?: Disclosure
  fullname?: Disclosure
  gender?: Disclosure
  document_number?: Disclosure
  sanctions?: boolean
  /** A live face scan matched to the ID's photo. `true` is strict mode, which adds a head turn. */
  facematch?: true | { mode: "strict" | "regular" }
}

/** Inclusive bounds. A date is a day as the ID prints it, written like "2007-12-31". `disclose` reveals the date itself. */
export type DateBounds = { min?: string; max?: string; disclose?: boolean }

/** Countries as alpha-3 codes, such as "FRA". `disclose` reveals the country itself. */
export type Countries = { included?: string[]; excluded?: string[]; disclose?: boolean }

/** Reveals a field's value. */
export type Disclosure = { disclose: true }

/** How the client's service checks the proofs. Its server checks them with the same values. */
export type Service = {
  /** A name for the check inside the domain, for example "signup". */
  scope?: string
  /** The server checks proofs against the test network, which accepts test passports. */
  devMode?: boolean
  /**
   * The unique id the proofs give the client's server: the same for one ID at one domain, or none. "salted" salts it
   * with a secret from TACEO's OPRF nodes; it needs a strict face match and an ID with a chip or an Aadhaar.
   */
  uniqueIdentifierType: "non-salted" | "salted" | "none"
  /** The ways of verifying an ID that the service accepts. Empty or left out: data its issuer signed only (tier 1). */
  allowedVerificationMethods?: AllowedVerificationMethod[]
  /** How old, in seconds, the server's `verify()` lets the proof of the ID's expiry date be. The phone does not use it. */
  validity?: number
}

/** The numbers are the JavaScript SDK's (`VerificationTier` in `@zkpassport/utils`). */
export enum VerificationTier {
  GOVERNMENT_SIGNED = 1,
  DEVICE_ATTESTED = 2,
}

/** The numbers are the JavaScript SDK's (`VerificationMethod` in `@zkpassport/utils`). */
export enum VerificationMethod {
  ICAO_CHIP = 100,
  UIDAI_AADHAAR = 101,
  JPKI = 102,
  ISO_MDOC = 103,
  ATTESTED_CAPTURE_IOS = 200,
  ATTESTED_CAPTURE_ANDROID = 201,
}

/** A tier, which stands for every method in it, or one method. */
export type AllowedVerificationMethod = VerificationTier | VerificationMethod

/** Data the proofs commit to. A one-time value from the client's server in `data` stops a proof from being used twice. */
export type Bind = { account?: string; chainId?: number; data?: string }

/**
 * How the proofs reach the client: several proofs checked on a server (fast), or one proof that our cloud
 * prover combines, which contracts can check (compressed on Aztec, compressed-evm on EVM chains).
 */
export type ProofMode = "fast" | "compressed" | "compressed-evm"

/**
 * What to prove: a query built in the app, or the id of a policy of the client's project in the ZKPassport
 * dashboard. A policy holds its own query. Without a scope in `service` the policy's id is the scope, and
 * without a `purpose` the policy's purpose is shown.
 */
export type RequestOptions = ({ query: Query } | { policyId: string }) & {
  service: Service
  bind?: Bind
  /** Shown to the user on the first screen, for example "Check that you are 18 or older". */
  purpose?: string
  mode?: ProofMode
}

/** The proofs and the query result, as the server SDK's `verify()` takes them. */
export type ProofResult = { proofs: unknown[]; queryResult: Record<string, unknown> }

/** The `code` of the error `createRequest` and `start` reject with. "cancelled": the user closed the screens. */
export type ZKPassportErrorCode =
  | "cancelled"
  | "invalid-request"
  | "network"
  | "registry"
  | "unsupported-id"
  | "id-not-accepted"
  | "requirements-not-met"
  | "face-does-not-match"
  | "prover"
  | "cloud-prover"
  | "failed"

type NativeRequest = { start(): Promise<string> }
type NativeSdk = { createRequest(requestJson: string): Promise<NativeRequest> }

const nativeModule = requireNativeModule<{ ZKPassport: new (domain: string) => NativeSdk }>(
  "ZKPassport",
)

/** Entry point of the ZKPassport SDK. Create one for the client's domain, then build requests with `createRequest`. */
export class ZKPassport {
  private readonly nativeSdk: NativeSdk

  /** `domain` is the client's domain, the same as its server uses. Proofs are bound to it. */
  constructor(domain: string) {
    this.nativeSdk = new nativeModule.ZKPassport(domain)
  }

  /**
   * A proof request, built in the app. The client's server checks the proofs against its own copy of the
   * query and service, so it needs no request from the app. Without a `mode`, the proofs are made in fast
   * mode. Rejects with an error that has the `code` "invalid-request" when the request cannot be made, and
   * "network" when a policy cannot be loaded.
   */
  async createRequest(request: RequestOptions): Promise<Request> {
    return new Request(await this.nativeSdk.createRequest(JSON.stringify(request)))
  }
}

export class Request {
  /** Build a request with `ZKPassport.createRequest`. */
  constructor(private readonly nativeRequest: NativeRequest) {}

  /**
   * Runs the whole check on the SDK's own screens: what is asked, the ID scan and its chip read, and the
   * proofs. Returns the proofs for the client's server. Rejects with an error that has a
   * `ZKPassportErrorCode` in `code`. An ID without a chip is offered only in an app built with the config
   * plugin's `regulaLicence`; without it, a request that accepts only those IDs is rejected.
   */
  async start(): Promise<ProofResult> {
    return JSON.parse(await this.nativeRequest.start())
  }
}
