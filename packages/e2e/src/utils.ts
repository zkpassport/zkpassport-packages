import { createSign, generateKeyPairSync } from "node:crypto"
import {
  aadhaarToPassportViewModel,
  buildAadhaarSignedData,
  type CircuitManifest,
  type PackagedCertificate,
  type PassportViewModel,
  type ProofResult,
  VerificationMethod,
} from "@zkpassport/utils"
import { createMockPassport } from "@zkpassport/utils/mock-passports"
import { encodeAddress } from "@zkpassport/utils/proof-of-address"
import { calculateCircuitRoot, PACKAGED_CERT_TYPE_UIDAI } from "@zkpassport/utils/registry"
import { DEVICES, type Platform } from "./device-attestation"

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

/**
 * A mock ID read by camera, as the app stores one: no SOD, the DG1 its MRZ makes, the portrait
 * the face was matched against, and the address the scan read
 */
export function createMockCameraReadId({
  documentNumber = "ZP2222222",
  portrait = "e2e camera-read portrait",
  address = "HAUPTSTRASSE 5\n10115 BERLIN",
  platform = "ios",
}: {
  documentNumber?: string
  portrait?: string
  address?: string
  platform?: Platform
} = {}): PassportViewModel {
  const passport = createMockPassport({ documentNumber })
  return {
    ...passport,
    // The app stores a camera-read ID without a SOD, which is how the proving code tells it apart
    sod: undefined as unknown as PassportViewModel["sod"],
    dataGroups: passport.dataGroups.filter((dg) => dg.groupNumber === 1),
    originalPhoto: Buffer.from(portrait).toString("base64"),
    verificationMethod: DEVICES[platform].attestedMethod,
    address: {
      address: encodeAddress({ source: "printed", address }),
      verificationMethod: DEVICES[platform].attestedMethod,
      capturedAt: Math.floor(Date.now() / 1000),
    },
  }
}

/**
 * A mock Aadhaar: QR data with an address, signed by a fresh UIDAI test key, and the packaged
 * certificate of that key, which a certificate root must hold for the Aadhaar to prove
 */
export function createMockAadhaar(): {
  passport: PassportViewModel
  uidaiCertificate: PackagedCertificate
} {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 })
  const modulus = Buffer.from(publicKey.export({ format: "jwk" }).n!, "base64url").toString("hex")
  const signedData = buildAadhaarSignedData(
    {
      aadhaarLastDigits: "1234",
      signedAt: "20261201120000000",
      name: "Rahul Kumar Sharma",
      dateOfBirth: "15-08-1990",
      gender: "M",
      address: {
        careOf: "",
        district: "Bengaluru",
        landmark: "",
        house: "12",
        location: "Indiranagar",
        pinCode: "560038",
        postOffice: "",
        state: "Karnataka",
        street: "100 Feet Road",
        subDistrict: "",
        vtc: "",
      },
    },
    new Uint8Array([0xff, 0x4f, 0xff, 0x51]),
  )
  const signature = new Uint8Array(createSign("SHA256").update(signedData).sign(privateKey))
  const passport = aadhaarToPassportViewModel({ signedData, signature }, modulus)
  const now = Math.floor(Date.now() / 1000)
  return {
    passport: {
      ...passport,
      address: {
        address: encodeAddress({ source: "aadhaar", signedData }),
        verificationMethod: VerificationMethod.UIDAI_AADHAAR,
        capturedAt: now,
      },
    },
    uidaiCertificate: {
      country: "IND",
      signature_algorithm: "RSA",
      public_key: { type: "RSA", modulus: `0x${modulus}`, exponent: 65537, key_size: 2048 },
      validity: { not_before: now - 86400, not_after: now + 10 * 365 * 86400 },
      fingerprint: `0x${"11".repeat(31)}`,
      type: PACKAGED_CERT_TYPE_UIDAI,
      tags: ["IN"],
    },
  }
}
