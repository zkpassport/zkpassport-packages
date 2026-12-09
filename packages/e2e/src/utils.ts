import type { CircuitManifest, PassportViewModel, ProofResult } from "@zkpassport/utils"
import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { encodeAddress } from "@zkpassport/utils/proof-of-address"
import { calculateCircuitRoot } from "@zkpassport/utils/registry"

/** A copy of `proof` with one byte of its proof body flipped */
export function withFlippedProofByte(proof: ProofResult): ProofResult {
  const proofHex = proof.proof as string
  const offsetInProofBody = proofHex.length - 200
  const flippedByte = (
    (parseInt(proofHex.slice(offsetInProofBody, offsetInProofBody + 2), 16) ^ 0xff) &
    0xff
  )
    .toString(16)
    .padStart(2, "0")

  return {
    ...proof,
    proof:
      proofHex.slice(0, offsetInProofBody) + flippedByte + proofHex.slice(offsetInProofBody + 2),
  }
}

/**
 * A copy of `manifest` with one more circuit, named "fake", and a root recomputed over all its
 * circuit hashes. No circuit registry holds that root and no proof commits to it, so this can be used
 * to check whether the SDK rejects a manifest whose root is not accepted.
 */
export async function withFakeCircuit(manifest: CircuitManifest): Promise<CircuitManifest> {
  const circuits = { ...manifest.circuits, fake: { hash: `0x${"00".repeat(31)}01`, size: 1 } }
  const root = await calculateCircuitRoot({
    hashes: Object.values(circuits).map((circuit) => circuit.hash),
  })
  return { ...manifest, circuits, root }
}

/** The chip address circuit that proves createMockPassportWithAddress()'s address */
export const CHIP_ADDRESS_CIRCUIT = "address_chip_dg_sha256_sig_256"

// A DG11 with a tag list, a name and an address whose lines include an empty one, in a long-form
// length: a chip may sign these bytes, and parsing and encoding DG11 again changes them
const text = (value: string) => Array.from(new TextEncoder().encode(value))
const NAME = text("SMITH<<JOHN<MILLER")
const ADDRESS_LINES = text("HEIDESTRASSE 17<<51147 KÖLN")
const ELEMENTS = [
  ...[0x5c, 0x04, 0x5f, 0x0e, 0x5f, 0x42],
  ...[0x5f, 0x0e, NAME.length, ...NAME],
  ...[0x5f, 0x42, 0x81, ADDRESS_LINES.length, ...ADDRESS_LINES],
]
const DG11 = Uint8Array.from([0x6b, ELEMENTS.length, ...ELEMENTS])

/** A mock passport whose chip signs an address in DG11, "HEIDESTRASSE 17\n51147 KÖLN" */
export function createMockPassportWithAddress(): PassportViewModel {
  return {
    ...createMockPassport({ dg11: DG11 }),
    address: {
      address: encodeAddress({ source: "dg11", dg11: DG11 }),
      verificationMethod: 100, // VerificationMethod.ICAO_CHIP
      capturedAt: Math.floor(Date.now() / 1000),
    },
  }
}
