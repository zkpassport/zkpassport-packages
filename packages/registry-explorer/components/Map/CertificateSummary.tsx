import { PackagedCertificate, VerificationTier } from "@zkpassport/utils"
import type { CountryData } from "@/lib/types"

const CertificateSummary = ({
  certificates,
  countryData,
}: {
  certificates: PackagedCertificate[]
  countryData: CountryData
}) => {
  const tiers = Object.values(countryData).map((country) => country.tier)
  const chipBased = tiers.filter((tier) => tier === VerificationTier.GOVERNMENT_SIGNED).length
  const attestedOnly = tiers.filter((tier) => tier === VerificationTier.DEVICE_ATTESTED).length
  const loaded = chipBased + attestedOnly > 0

  return (
    <div className="bg-blue-50 dark:bg-blue-950/50 rounded-lg p-4 mb-6">
      <div className="text-center">
        <p className="text-3xl font-bold text-blue-900 dark:text-blue-100">{certificates.length}</p>
        <p className="text-sm text-blue-700 dark:text-blue-300">Total Certificates</p>
      </div>
      <div className="mt-3 text-center">
        <p className="text-lg font-semibold text-blue-800 dark:text-blue-200">
          {loaded ? chipBased + attestedOnly : "…"}
        </p>
        <p className="text-xs text-blue-600 dark:text-blue-400">Countries and regions covered</p>
        {loaded && (
          <p className="mt-1 text-xs text-blue-600 dark:text-blue-400">
            {chipBased} chip based · {attestedOnly} attested ID only
          </p>
        )}
      </div>
    </div>
  )
}

export default CertificateSummary
