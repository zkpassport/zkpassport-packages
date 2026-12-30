import {
  type Coverage,
  decideVerificationPaths,
  getTierForVerificationMethod,
  isIssuerCode,
  listDocumentTypes,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"

/** A tier that proves an ID; a self-declared address proves none */
export type IdTier = Exclude<VerificationTier, VerificationTier.SELF_DECLARED>

export interface SupportedDocument {
  name: string
  tiers: IdTier[]
}

export interface CountryTierCoverage {
  tier: IdTier | null
  documents: SupportedDocument[]
}

const ALL_SCHEMES = Object.values(VerificationMethod).filter(
  (value): value is VerificationMethod => typeof value === "number",
)
const ID_TIERS: IdTier[] = [VerificationTier.GOVERNMENT_SIGNED, VerificationTier.DEVICE_ATTESTED]

/** The documents each accepted issuer has that some ZKPassport client can verify, by tier */
export function tierCoverage(coverage: Coverage): Record<string, CountryTierCoverage> {
  const result: Record<string, CountryTierCoverage> = {}
  for (const code of Object.keys(coverage.countries).filter(isIssuerCode)) {
    const documents = listDocumentTypes(coverage, code).flatMap((option) => {
      const decision = decideVerificationPaths(coverage, {
        country: code,
        documentType: option.type,
        supportedSchemes: ALL_SCHEMES,
        allowedVerificationMethods: ID_TIERS,
      })
      const tiers = ID_TIERS.filter((tier) =>
        decision.paths.some((path) => getTierForVerificationMethod(path.scheme) === tier),
      )
      return tiers.length > 0 ? [{ name: option.name, tiers }] : []
    })
    const best = Math.min(...documents.flatMap((document) => document.tiers))
    result[code] = { tier: Number.isFinite(best) ? best : null, documents }
  }
  return result
}

const TIER_LABELS: Record<IdTier, string> = {
  [VerificationTier.GOVERNMENT_SIGNED]: "Chip based",
  [VerificationTier.DEVICE_ATTESTED]: "Attested ID",
}

export function formatSupportedDocument(document: SupportedDocument): string {
  return `${document.name} (${document.tiers.map((tier) => TIER_LABELS[tier]).join(", ")})`
}
