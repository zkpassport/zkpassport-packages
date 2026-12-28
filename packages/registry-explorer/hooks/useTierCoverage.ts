import { loadCoverage } from "@zkpassport/utils"
import { useEffect, useState } from "react"
import { type CountryTierCoverage, tierCoverage } from "@/lib/tierCoverage"

export const useTierCoverage = () => {
  const [coverage, setCoverage] = useState<Record<string, CountryTierCoverage>>({})

  useEffect(() => {
    loadCoverage().then(({ coverage }) => setCoverage(tierCoverage(coverage)))
  }, [])

  return coverage
}
