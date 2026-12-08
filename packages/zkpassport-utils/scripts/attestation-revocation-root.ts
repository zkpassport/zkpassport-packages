/**
 * Prints the attestation revocation tree root for Google's current attestation status list: the
 * root the oracle publishes to the attestation revocation registry.
 *
 *   bun scripts/attestation-revocation-root.ts [status list json file]
 */
import { readFileSync } from "fs"
import {
  ANDROID_ATTESTATION_STATUS_URL,
  getAttestationRevocationRoot,
  getRevokedAttestationSerials,
  type AndroidAttestationStatusList,
} from "../src/circuits/attested-id"

async function loadStatusList(file?: string): Promise<AndroidAttestationStatusList> {
  if (file) return JSON.parse(readFileSync(file, "utf8"))
  const response = await fetch(ANDROID_ATTESTATION_STATUS_URL)
  if (!response.ok) throw new Error(`Status list request failed: ${response.status}`)
  return response.json()
}

async function main() {
  const statusList = await loadStatusList(process.argv[2])
  const serials = getRevokedAttestationSerials(statusList)
  console.log(
    JSON.stringify(
      {
        entries: Object.keys(statusList.entries).length,
        leaves: serials.length,
        root: await getAttestationRevocationRoot(serials),
      },
      null,
      2,
    ),
  )
}

main()
