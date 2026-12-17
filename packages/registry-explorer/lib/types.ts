import type { VerificationTier } from "@zkpassport/utils"
import type { SupportedDocument } from "./tierCoverage"

export type MapColorBy = "tier" | "certificates"

export interface CertificateFilterState {
  searchTerm: string
  selectedCountry: string
  selectedHashAlgorithm: string
  selectedSignatureType: string
  selectedRSAType: string
  selectedCurve: string
}

export interface CountryData {
  [countryCode: string]: {
    support: "full" | "partial" | "none"
    dateRange?: {
      from: string
      to: string
    }
    hasExtendedCoverage?: boolean
    certificateCount?: number
    privateKeyUsagePeriodCoverage?: {
      percentage: number
      coveredDays: number
      totalDaysInPeriod: number
      hasGaps: boolean
      hasPrivateKeyData: boolean
      certificatesWithoutPeriods: number
    }
    hasRecentUpdate?: boolean
    tier?: VerificationTier | null
    documents?: SupportedDocument[]
  }
}

export interface WorldMapProps {
  data?: CountryData
  recentlyUpdatedCountries?: Set<string>
  onCountryClick?: (countryCode: string, countryName: string) => void
  registryUpdateDate?: string
  onCountrySearch?: (countryCode: string) => void
  resetMapView?: boolean
  colorBy?: MapColorBy
}

export interface GeographyProperties {
  ISO_A3?: string
  NAME?: string
  name?: string
  [key: string]: unknown
}

export interface GeographyObject {
  rsmKey: string
  properties: GeographyProperties
  id?: string | number
  [key: string]: unknown
}
