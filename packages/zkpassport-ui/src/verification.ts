import {
  openVerificationPopup,
  type OpenVerificationPopupOptions,
  type PopupCredentialConfig,
  type PopupErrorCode,
  type PopupRequestConfig,
  type PopupSuccess,
  type VerificationPopupHandle,
} from "@zkpassport/sdk/popup"
import {
  getChainFromId,
  inferProofMode,
  parsePolicyId,
  toPolicy,
  toRequestResponse,
  toWireQuery,
  UNIQUE_IDENTIFIER_TYPES,
  type ProofMode,
  type PublicBoundData as BoundData,
  type PublicQuery as Query,
  type RequestResponse,
  type ServiceConfig,
  type VerificationPolicy,
} from "@zkpassport/sdk"

import { detectMobileOs } from "./app-link"
import { isInAppBrowser, isMobileLike } from "./environment"
import { ZKPassportError, type ZKPassportErrorKind } from "./errors"
import { logger } from "./logger"
import {
  forgetPendingVerification,
  loadPendingVerification,
  markPhoneJoined,
  rememberPendingVerification,
} from "./pending-verification"

export type VerificationStatus = "idle" | "in-progress" | "success" | "error"

export type VerificationState = {
  status: VerificationStatus
  // Only set when there is a message worth showing the user
  error: string | null
  errorKind: ZKPassportErrorKind | null
  /** This page's own URL, set when the browser can't host the verification window. */
  openInBrowserUrl: string | null
  /** A verification started before this page loaded is still open; verify() picks that one up. */
  resumable: boolean
}

export type { ServiceConfig }

/** Points the flow at your own deployment of the services ZKPassport runs. */
export type VerificationOverrides = {
  bridgeUrl?: string
  cloudProverUrl?: string
  /** @internal Points the flow at another popup origin; for testing. */
  popupUrl?: string
}

type SharedOptions = {
  bind?: BoundData
  overrides?: VerificationOverrides
  onError?: (error: ZKPassportError) => void
}
type Credential = { credential?: PopupSuccess["credential"] }
type MintBind = BoundData & { account: `0x${string}`; chainId: number }

type PolicyOptions = SharedOptions & {
  /** A query and service, or a policy id. With `mint`, an on-chain policy id. */
  policy: VerificationPolicy | string
  onSuccess?: (response: RequestResponse & Credential) => unknown
  query?: never
  policyId?: never
  service?: never
  purpose?: never
} & ({ mode?: ProofMode; mint?: never } | { mint: true; bind: MintBind; mode?: never })

/** @deprecated Pass `policy`. */
type FlatOptions = SharedOptions & {
  policy?: undefined
  purpose?: string
  service?: ServiceConfig
  onSuccess?: (
    response: Omit<PopupSuccess, "zkpassport" | "type" | "session"> &
      Pick<RequestResponse, "proof">,
  ) => unknown
} & (
    | { query?: Query; policyId?: string; mode?: ProofMode; mint?: never }
    | { mint: true; policyId: string; bind: MintBind; query?: never; mode?: never }
  )

/**
 * A verification proves a query, proves a dashboard policy, or mints the credential an on-chain
 * policy defines. An on-chain policy is only evaluated by its contract, so it always mints.
 */
export type VerificationOptions = PolicyOptions | FlatOptions

function flatten(options: VerificationOptions): FlatOptions {
  if (options.policy === undefined) return options
  const { query, id, service, purpose } = toPolicy(options.policy)
  const mode = options.mint ? undefined : (options.mode ?? inferProofMode(options.bind))
  return {
    ...options,
    policy: undefined,
    onSuccess: undefined,
    query,
    policyId: id,
    service,
    purpose,
    mode,
  } as FlatOptions
}

export type VerificationController = {
  readonly state: VerificationState
  verify: () => void
  /** Close the popup window. */
  close: () => void
  /**
   * Call when the button goes away. A popup that already delivered its result
   * stays open for the user; one still in progress is closed like `close()`.
   */
  dispose: () => void
}

// Browsers on iOS have one pop-up switch for every site, so there is no per-site permission to grant
function popupBlockedMessage(): string {
  if (detectMobileOs() === "ios") {
    return "The verification window didn’t open. Tap the button again, or turn off pop-up blocking in your browser’s settings."
  }
  return "Your browser blocked the verification window. Allow pop-ups for this site, then try again."
}
// Names the site so the user knows what to reopen
function inAppBrowserMessage(): string {
  const site = window.location.hostname.replace(/^www\./, "") || "this page"
  return `This browser can’t open the verification window. Open ${site} in your browser instead.`
}

const HIDDEN_POPUP_MESSAGE =
  "The verification window opened behind this page. Tap the button again to continue."
const HIDDEN_POPUP_GRACE_MS = 1000

function watchForHiddenPopup(onHidden: () => void): () => void {
  if (typeof document === "undefined" || !isMobileLike()) return () => {}
  let wentAway = false
  const note = () => {
    if (document.visibilityState === "hidden") wentAway = true
  }
  document.addEventListener("visibilitychange", note)
  const stop = () => {
    clearTimeout(timer)
    document.removeEventListener("visibilitychange", note)
  }
  const timer = setTimeout(() => {
    stop()
    if (!wentAway && document.visibilityState === "visible") onHidden()
  }, HIDDEN_POPUP_GRACE_MS)
  return stop
}

// Opens the hosted popup and tracks the outcome. Shared by both buttons and the React hook.
export function createVerification(
  getCallerOptions: () => VerificationOptions,
  onStateChange: (state: VerificationState) => void,
): VerificationController {
  const getOptions = () => flatten(getCallerOptions())
  // A rebuilt tab has nothing else: its callbacks and its window handle went with the old page
  const resumableNow = (status: VerificationStatus) =>
    (status !== "in-progress" || isMobileLike()) &&
    !!loadPendingVerification(toRequestKey(getOptions()))

  let state: VerificationState = {
    status: "idle",
    error: null,
    errorKind: null,
    openInBrowserUrl: null,
    resumable: resumableNow("idle"),
  }
  let popupHandle: VerificationPopupHandle | null = null
  // Set once the popup delivered a result; from then on the window belongs to the user
  let popupFinished = false
  // Numbers each verify() so a slow onSuccess from an old popup
  // can't overwrite the status of a newer one
  let latestAttempt = 0
  // Options can change after the click, so close() clears the key verify() used, not a new one
  let pendingKey: string | null = null
  let stopHiddenWatch: (() => void) | null = null

  const setStatus = (
    status: VerificationStatus,
    error: string | null = null,
    errorKind: ZKPassportErrorKind | null = null,
    openInBrowserUrl: string | null = null,
  ) => {
    state = { status, error, errorKind, openInBrowserUrl, resumable: resumableNow(status) }
    onStateChange(state)
  }

  const verify = () => {
    const options = getOptions()
    // Reopening with the same session returns to the verification already running, rather than
    // starting a second one the phone knows nothing about
    const requestKey = toRequestKey(options)
    const resuming = loadPendingVerification(requestKey)

    if (popupHandle) {
      if (!popupHandle.popup.closed && !isMobileLike()) {
        popupHandle.popup.focus()
        return
      }
      // A closed popup's handle may still hold a live close-poll; dispose it
      popupHandle.close()
      popupHandle = null
    }

    const thisAttempt = ++latestAttempt
    popupFinished = false
    pendingKey = requestKey
    stopHiddenWatch?.()
    stopHiddenWatch = null

    // Only one terminal callback ever fires: a failure followed by the user closing the window is
    // one outcome, not two
    let settled = false
    const fail = (
      kind: ZKPassportError["kind"],
      message: string,
      { status, openInBrowserUrl }: { status?: VerificationStatus; openInBrowserUrl?: string } = {},
      code?: PopupErrorCode,
    ) => {
      if (settled || latestAttempt !== thisAttempt) return
      settled = true
      // A discarded tab also reports as closed, so only a phone that never joined ends things here.
      // "blocked" is this browser refusing to open a window, not an outcome for the verification.
      const stillRunning =
        kind === "blocked" ||
        (kind === "closed" &&
          (isMobileLike() || loadPendingVerification(requestKey)?.phoneJoined === true))
      if (!stillRunning) forgetPendingVerification(requestKey)
      setStatus(
        status ?? "error",
        kind === "closed" ? null : message,
        kind,
        openInBrowserUrl ?? null,
      )
      getCallerOptions().onError?.(new ZKPassportError(kind, message, code))
    }

    let request: { config: PopupRequestConfig; query: object; credential?: PopupCredentialConfig }
    try {
      request = buildRequest(options)
    } catch (reason) {
      logger.error(reason)
      const message =
        reason instanceof Error ? reason.message : "Failed to build the verification request"
      fail("failed", message)
      return
    }

    // Checked before opening, not after: an in-app browser can return a null handle and still
    // perform the navigation, leaving a dead second window on top of the message
    if (isInAppBrowser()) {
      fail("blocked", inAppBrowserMessage(), { openInBrowserUrl: window.location.href })
      return
    }

    const popupOptions: OpenVerificationPopupOptions = {
      popupUrl: options.overrides?.popupUrl,
      request: request.config,
      query: request.query as never,
      credential: request.credential,
      // Callbacks resolve at event time: results arrive minutes after the
      // click, and React consumers swap callbacks between renders
      callbacks: {
        onRequestReceived: () => {
          if (latestAttempt === thisAttempt) markPhoneJoined(requestKey)
        },
        // Success waits for the app's onSuccess handler, which can veto it by
        // returning false (e.g. when its backend did not verify the proofs)
        onSuccess: (response) => {
          if (latestAttempt !== thisAttempt) return
          popupFinished = true
          settled = true
          forgetPendingVerification(requestKey)
          const finish = (next: "success" | "error") => {
            if (latestAttempt === thisAttempt) setStatus(next)
          }
          let verdict: unknown
          try {
            const { mint, mode = "fast" } = getOptions()
            const envelope = toRequestResponse(response, mint ? "compressed-evm" : mode)
            const caller = getCallerOptions()
            verdict =
              caller.policy === undefined
                ? caller.onSuccess?.({ ...response, proof: envelope.proof })
                : caller.onSuccess?.({
                    ...envelope,
                    ...(response.credential && { credential: response.credential }),
                  })
          } catch (reason) {
            logger.error(reason)
            finish("error")
            return
          }
          Promise.resolve(verdict).then(
            (value) => finish(value === false ? "error" : "success"),
            (reason) => {
              logger.error(reason)
              finish("error")
            },
          )
        },
        onReject: () => fail("rejected", "Verification was declined."),
        onError: (message, code) => fail("failed", message, {}, code),
        // Closing without a result returns the button to idle: nothing failed, the user left
        onClose: () => fail("closed", "The verification window was closed.", { status: "idle" }),
      },
    }
    // A browser can refuse to bring back the earlier verification's window yet open a new one, so
    // the tap still gets the user a verification
    const handle =
      openVerificationPopup({ ...popupOptions, session: resuming?.session }) ??
      (resuming ? openVerificationPopup(popupOptions) : null)

    if (!handle) {
      fail("blocked", popupBlockedMessage())
      return
    }

    popupHandle = handle
    // Noted before the user leaves for the app, so a page rebuilt while they are away can return
    rememberPendingVerification(handle.session, requestKey)
    setStatus("in-progress")

    if (handle.session === resuming?.session) {
      stopHiddenWatch = watchForHiddenPopup(() => {
        stopHiddenWatch = null
        if (settled || latestAttempt !== thisAttempt) return
        handle.close()
        popupHandle = null
        fail("blocked", HIDDEN_POPUP_MESSAGE)
      })
    }
  }

  const close = () => {
    latestAttempt++
    stopHiddenWatch?.()
    stopHiddenWatch = null
    if (pendingKey) forgetPendingVerification(pendingKey)
    popupHandle?.close()
    popupHandle = null
  }

  const dispose = () => {
    latestAttempt++
    stopHiddenWatch?.()
    stopHiddenWatch = null
    if (popupFinished) popupHandle?.release()
    else popupHandle?.close()
    popupHandle = null
  }

  return {
    get state() {
      return state
    },
    verify,
    close,
    dispose,
  }
}

/** Identifies what a button asks for, so a pending verification is only offered back to its own. */
function toRequestKey(options: FlatOptions): string {
  // Everything that reaches the popup: a field left out lets buttons share a verification
  return JSON.stringify([
    options.policyId ?? null,
    options.query ?? null,
    options.bind ?? null,
    options.mint ?? false,
    options.mode ?? null,
    options.purpose ?? null,
    options.service ?? null,
    options.overrides ?? null,
  ])
}

function buildRequest(options: FlatOptions): {
  config: PopupRequestConfig
  query: object
  credential?: PopupCredentialConfig
} {
  const policy = options.policyId ? parsePolicyId(options.policyId) : undefined

  if (options.mint) {
    if (!policy || policy.kind !== "onchain") {
      throw new Error(
        "mint requires an on-chain policyId, for example eip155:8453:0x7b — a dashboard policy has " +
          "no contract to evaluate it.",
      )
    }
    const { account, chainId } = options.bind
    if (!/^0x[0-9a-fA-F]{40}$/.test(account)) {
      throw new Error(
        "bind.account must be a 0x-prefixed 20-byte address; it receives the credential.",
      )
    }
    // A chainless id resolves to the bound chain: the credential is minted there, so that is the
    // only chain whose copy of the policy could govern it
    if (policy.chainId !== undefined && policy.chainId !== chainId) {
      throw new Error(
        `bind.chainId (${chainId}) must match the policy's chain (${policy.chainId}).`,
      )
    }
    return {
      // No scope fallback: the evaluator checks the scope the contract stores, so the popup takes it
      // from the policy rather than from anything this page sends
      config: toPopupRequest(options),
      // A mint request carries no query: the popup derives it from the policy
      query: {},
      credential: {
        chain: getChainFromId(chainId),
        policyId: policy.policyId,
        recipient: account,
      },
    }
  }

  if (policy?.kind === "onchain") {
    throw new Error(
      `Policy "${options.policyId}" lives on-chain and can only be used with mint: true. To ` +
        "verify without minting, use a dashboard policy or a query.",
    )
  }
  if (!options.query && !policy) {
    throw new Error("A query or a policyId is required.")
  }
  if (options.query && policy) {
    throw new Error(
      "A policyId carries its own query; remove the query option or drop the policyId.",
    )
  }

  return {
    config: toPopupRequest(options, policy?.kind === "dashboard" ? policy.id : undefined),
    query: toWireQuery(options.query ?? {}, options.bind),
  }
}

function toPopupRequest(
  options: VerificationOptions,
  dashboardPolicy?: string,
): PopupRequestConfig {
  const service = options.service ?? {}
  const identifier = service.uniqueIdentifierType
  const config: PopupRequestConfig = {
    purpose: options.purpose,
    policyId: dashboardPolicy,
    domain: service.domain,
    // The identifier is scoped to the flow, so a policy is the natural default: the same person is
    // recognised across visits to it and not across a service's other flows
    scope: service.scope ?? dashboardPolicy,
    mode: options.mint ? "compressed-evm" : options.mode,
    validity: service.validity,
    devMode: service.devMode,
    bridgeUrl: options.overrides?.bridgeUrl,
    cloudProverUrl: options.overrides?.cloudProverUrl,
    // Left unset when not configured, so the SDK's own default applies
    uniqueIdentifierType: identifier ? UNIQUE_IDENTIFIER_TYPES[identifier] : undefined,
    allowedVerificationMethods: service.allowedVerificationMethods,
  }
  for (const key of Object.keys(config) as Array<keyof PopupRequestConfig>) {
    if (config[key] === undefined) delete config[key]
  }
  return config
}
