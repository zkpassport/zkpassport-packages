import type { KeyPair } from "@zkpassport/sdk"
import { hexToUint8Array, uint8ArrayToHex } from "@zkpassport/utils"

import type { PopupConfigureMessage, PopupSuccess } from "@zkpassport/sdk/popup"
import type { ScanProgress } from "./verify/waiting"

const STORAGE_PREFIX = "zkpassport:session:"
// Counted from the last change, so a scan that keeps moving is never cut off, while the bridge
// private key of one the user walked away from is gone soon after
const SESSION_IDLE_MS = 5 * 60 * 1000

export type SessionConfiguration = {
  request: PopupConfigureMessage["request"]
  query: PopupConfigureMessage["query"]
  credential: PopupConfigureMessage["credential"]
  report?: PopupConfigureMessage["report"]
  // Browser-attested origin of the page that opened this popup
  rpOrigin: string
}

/** A result the popup produced, kept until the page that asked for it has taken it. */
export type HeldResult = Omit<PopupSuccess, "zkpassport">

export type SessionState = {
  createdAt: number
  configuration?: SessionConfiguration
  keyPair?: KeyPair
  /** How far the phone had got, so a reloaded page reopens on the screen the user left. */
  stage?: ScanProgress["stage"]
  stalledAttempts?: number
  /** Whether the current code has been shown, so a reload still knows a restart replaces one. */
  codeOnScreen?: boolean
  result?: HeldResult
}

export type Session = {
  id: string
  /** True when this page is picking up a verification that was already running. */
  resumed: boolean
  fromUrl: boolean
}

type Hex = `0x${string}`

type StoredSession = Omit<SessionState, "keyPair"> & {
  keyPair?: { privateKey: Hex; publicKey: Hex }
  updatedAt?: number
}

function bytesToHex(bytes: Uint8Array): Hex {
  return `0x${uint8ArrayToHex(bytes)}`
}

function hexToBytes(hex: Hex): Uint8Array {
  return hexToUint8Array(hex.slice(2))
}

/**
 * The verification this page is for. The id travels in the page's own URL, because that is what the
 * browser rebuilds a discarded tab from; everything behind it lives in this origin's storage.
 */
export function openSession(): Session {
  sweepExpiredSessions()
  const fromUrl =
    new URLSearchParams(new URL(window.location.href).hash.slice(1)).get("s") ??
    new URLSearchParams(window.location.search).get("s")
  if (fromUrl) return { id: fromUrl, resumed: read(fromUrl) !== null, fromUrl: true }

  // Older callers open the popup without one, so it names itself
  const id = randomId()
  try {
    const url = new URL(window.location.href)
    url.searchParams.set("s", id)
    window.history.replaceState(null, "", url)
  } catch {
    // Without the id in the URL this page just cannot be recovered
  }
  return { id, resumed: false, fromUrl: false }
}

function randomId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
}

export function readSession(session: Session): SessionState | null {
  const stored = read(session.id)
  if (!stored) return null
  const { keyPair, ...rest } = stored
  return keyPair
    ? {
        ...rest,
        keyPair: {
          privateKey: hexToBytes(keyPair.privateKey),
          publicKey: hexToBytes(keyPair.publicKey),
        },
      }
    : rest
}

export function updateSession(session: Session, patch: Partial<SessionState>): void {
  const { keyPair, ...rest } = patch
  const next: StoredSession = { createdAt: Date.now(), ...read(session.id), ...rest }
  if (keyPair) {
    next.keyPair = {
      privateKey: bytesToHex(keyPair.privateKey),
      publicKey: bytesToHex(keyPair.publicKey),
    }
  }
  write(session.id, next)
}

/** The bridge has done its job, so only the result is worth keeping until it is handed over. */
export function finishSession(session: Session, result: HeldResult): void {
  const { keyPair: _droppedKey, ...rest } = read(session.id) ?? { createdAt: Date.now() }
  write(session.id, { ...rest, result })
}

/** The result has been handed over, so none of this verification is worth keeping. */
export function clearSession(session: Session): void {
  remove(session.id)
}

function read(id: string): StoredSession | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_PREFIX + id)
    return raw ? (JSON.parse(raw) as StoredSession) : null
  } catch {
    // Private mode or blocked site data: nothing to recover from
    return null
  }
}

function write(id: string, state: StoredSession): void {
  try {
    window.localStorage.setItem(
      STORAGE_PREFIX + id,
      JSON.stringify({ ...state, updatedAt: Date.now() }),
    )
  } catch (reason) {
    // Without storage the flow still runs, it just cannot survive a reload
    console.warn("[zkpassport] could not save the verification for recovery", reason)
  }
}

function remove(id: string): void {
  try {
    window.localStorage.removeItem(STORAGE_PREFIX + id)
  } catch {
    // Nothing is stored when the store is unreachable, so nothing is left behind
  }
}

// Dropped on load rather than on a timer, so the bridge private key of a verification the user
// walked away from does not sit here indefinitely
function sweepExpiredSessions(): void {
  try {
    const keys: string[] = []
    for (let index = 0; index < window.localStorage.length; index++) {
      const key = window.localStorage.key(index)
      if (key?.startsWith(STORAGE_PREFIX)) keys.push(key)
    }
    for (const key of keys) {
      const id = key.slice(STORAGE_PREFIX.length)
      if (hasExpired(id)) remove(id)
    }
  } catch {
    // Nothing to sweep if the store cannot be read
  }
}

function hasExpired(id: string): boolean {
  const stored = read(id)
  const lastChange = stored?.updatedAt ?? stored?.createdAt
  return !lastChange || Date.now() - lastChange >= SESSION_IDLE_MS
}
