import type { QueryResultErrors } from "./types"

export type ZKPassportVerifyErrorKind = "invalid-request" | "unsupported" | "not-verified"

/** Thrown by `verify({ proof, ... })`. One class with a `kind`, as in `@zkpassport/ui`. */
export class ZKPassportVerifyError extends Error {
  readonly kind: ZKPassportVerifyErrorKind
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
