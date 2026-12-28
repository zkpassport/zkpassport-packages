import React from "react"
import LegendContainer from "./LegendContainer"
import LegendItem from "./LegendItem"
import { COVERAGE_LEGEND_ITEMS, TIER_LEGEND_ITEMS } from "@/lib/mapUtils"
import type { MapColorBy } from "@/lib/types"

const MapLegend: React.FC<{ colorBy: MapColorBy }> = ({ colorBy }) => {
  const items = colorBy === "tier" ? TIER_LEGEND_ITEMS : COVERAGE_LEGEND_ITEMS
  return (
    <LegendContainer title="Legend">
      {items.map((item, index) => (
        <LegendItem key={index} color={item.color} label={item.label} />
      ))}
    </LegendContainer>
  )
}

export default MapLegend
