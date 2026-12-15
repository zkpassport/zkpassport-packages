import type { QueryResultErrors } from "./types"

/**
 * Why `verify({ proof, ... })` did not return a result.
 *
 * One class with a `kind` rather than several: `instanceof` is unreliable when a package resolves
 * twice through dual ESM/CJS, and a string field always works.
 */
export type ZKPassportVerifyErrorKind =
  /** The arguments or the proof envelope are malformed. Nothing was verified. */
  | "invalid-request"
  /** The request is well-formed but names something this verifier cannot handle yet. */
  | "unsupported"
  /** The dashboard policy could not be fetched or does not exist for the domain. */
  | "policy-unavailable"
  /** The proofs were checked and did not satisfy the query. */
  | "not-verified"

export class ZKPassportVerifyError extends Error {
  readonly kind: ZKPassportVerifyErrorKind
  /** Which checks failed, for `not-verified`. Absent when the verifier gave no detail. */
  readonly queryResultErrors?: Partial<QueryResultErrors>

  constructor(
    kind: ZKPassportVerifyErrorKind,
    message: string,
    queryResultErrors?: Partial<QueryResultErrors>,
  ) {
    super(message)
    this.name = "ZKPassportVerifyError"
    this.kind = kind
    this.queryResultErrors = queryResultErrors
  }
}
