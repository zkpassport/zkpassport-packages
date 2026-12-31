import {
  type Coverage,
  decideVerificationPaths,
  getTierForVerificationMethod,
  isIssuerCode,
  listDocumentTypes,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"

export interface SupportedDocument {
  name: string
  tiers: VerificationTier[]
}

export interface CountryTierCoverage {
  tier: VerificationTier | null
  documents: SupportedDocument[]
}

const ALL_SCHEMES = Object.values(VerificationMethod).filter(
  (value): value is VerificationMethod => typeof value === "number",
)
const ALL_TIERS = [VerificationTier.GOVERNMENT_SIGNED, VerificationTier.DEVICE_ATTESTED]

/** The documents each accepted issuer has that some ZKPassport client can verify, by tier */
export function tierCoverage(coverage: Coverage): Record<string, CountryTierCoverage> {
  const result: Record<string, CountryTierCoverage> = {}
  for (const code of Object.keys(coverage.countries).filter(isIssuerCode)) {
    const documents = listDocumentTypes(coverage, code).flatMap((option) => {
      const decision = decideVerificationPaths(coverage, {
        country: code,
        documentType: option.type,
        supportedSchemes: ALL_SCHEMES,
        allowedVerificationMethods: ALL_TIERS,
      })
      const tiers = [
        ...new Set(decision.paths.map((path) => getTierForVerificationMethod(path.scheme))),
      ].sort()
      return tiers.length > 0 ? [{ name: option.name, tiers }] : []
    })
    const best = Math.min(...documents.flatMap((document) => document.tiers))
    result[code] = { tier: Number.isFinite(best) ? best : null, documents }
  }
  return result
}

const TIER_LABELS: Record<VerificationTier, string> = {
  [VerificationTier.GOVERNMENT_SIGNED]: "Chip based",
  [VerificationTier.DEVICE_ATTESTED]: "Attested ID",
}

export function formatSupportedDocument(document: SupportedDocument): string {
  return `${document.name} (${document.tiers.map((tier) => TIER_LABELS[tier]).join(", ")})`
}
