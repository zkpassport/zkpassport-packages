import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { answerRequest } from "../src/headless-app"

/**
 * Stands in for the phone: answers a dev-mode request link with John's mock passport, proving
 * against the Sepolia registries. Paste the link a "Verify" page shows under its QR code.
 *
 *   bun scripts/answer-request.ts '<request url>'
 */
const url = process.argv[2]
if (!url) throw new Error("Usage: bun scripts/answer-request.ts '<request url>'")
const started = Date.now()
const { bridge } = await answerRequest({
  url,
  passport: createMockPassport(),
  circuitVersion: process.env.CIRCUIT_VERSION || "0.23.0",
})
console.log(`Proofs sent in ${Math.round((Date.now() - started) / 1000)} s`)
await new Promise((resolve) => setTimeout(resolve, 3000))
bridge.cleanup()
process.exit(0)
