/**
 * Builds the tree the oracle publishes to the attestation revocation registry: the serials of
 * Google's current attestation status list, the accepted verified boot keys and the accepted app
 * signing certificates. Prints its root, and writes its leaves when given a file to write to.
 *
 *   bun scripts/attestation-revocation-root.ts [--status-list file] [--leaves-out file]
 */
import { readFileSync, writeFileSync } from "fs"
import {
  ANDROID_ATTESTATION_STATUS_URL,
  getRevokedAttestationSerials,
  type AndroidAttestationStatusList,
} from "../src/circuits/attested-id"
import {
  buildAndroidAttestationTree,
  getAndroidAttestationLeaves,
  getAndroidAttestationList,
} from "../src/circuits/android-attestation"

const option = (name: string) => {
  const index = process.argv.indexOf(name)
  return index < 0 ? undefined : process.argv[index + 1]
}

async function loadStatusList(file?: string): Promise<AndroidAttestationStatusList> {
  if (file) return JSON.parse(readFileSync(file, "utf8"))
  const response = await fetch(ANDROID_ATTESTATION_STATUS_URL)
  if (!response.ok) throw new Error(`Status list request failed: ${response.status}`)
  return response.json()
}

async function main() {
  const statusList = await loadStatusList(option("--status-list"))
  const list = getAndroidAttestationList(getRevokedAttestationSerials(statusList))
  const leaves = await getAndroidAttestationLeaves(list)
  const { root } = await buildAndroidAttestationTree(leaves)
  const leavesOut = option("--leaves-out")
  if (leavesOut) {
    writeFileSync(
      leavesOut,
      JSON.stringify(leaves.map((leaf) => `0x${leaf.toString(16).padStart(64, "0")}`)),
    )
  }
  console.log(
    JSON.stringify(
      {
        entries: Object.keys(statusList.entries).length,
        revokedSerials: list.revokedSerials.length,
        verifiedBootKeys: list.verifiedBootKeys.length,
        appSigners: list.appSigners.production.length + list.appSigners.development.length,
        leaves: leaves.length,
        root,
      },
      null,
      2,
    ),
  )
}

main()
