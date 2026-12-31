/**
 * Writes the committed inputs of an address proof for each kind of evidence, as an outer proof
 * hands them to the contracts, into registry-contracts/test/fixtures/address/. The contract tests
 * read them, so the helper parses exactly what utils formats.
 *
 *   bun scripts/address-contract-fixtures.ts
 */
import { mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { AddressHolderLink, ProofType, VerificationMethod } from "../src"
import {
  type AddressParameters,
  encodeAddressCommittedInputs,
} from "../src/circuits/proof-of-address"
import { encodeAddress } from "../src/proof-of-address"

const APPLE_ROOT_KEY_HASH = 0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340bn
const IOS_APP_ID_HASH = 0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179bn
const GOOGLE_ECDSA_ROOT_KEY_HASH =
  0x0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0n
const ANDROID_APP_ID_HASH = 0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615dn
const ANDROID_INTEGRITY_PUBLIC_KEY_HASH =
  0x12e3dc7cc8fec0205b51ff21825630865028f3be5bc64a6eec9ee5e71221319fn
const PRODUCTION = 1n

// DG11: its tag list, a name and the address element, lines split at "<"
const text = (value: string) => Array.from(new TextEncoder().encode(value))
const name = text("SMITH<<JOHN")
const lines = text("HEIDESTRASSE 17<<51147 KÖLN")
const dg11Body = [0x5c, 0x04, 0x5f, 0x0e, 0x5f, 0x42, 0x5f, 0x0e, name.length, ...name]
const dg11Elements = [...dg11Body, 0x5f, 0x42, lines.length, ...lines]
const dg11 = Uint8Array.from([0x6b, dg11Elements.length, ...dg11Elements])

const fixtures: Record<string, AddressParameters> = {
  "chip": {
    verificationMethod: VerificationMethod.ICAO_CHIP,
    holderLink: AddressHolderLink.SAME_DOCUMENT,
    anchors: { kind: "chip" },
    disclosed: encodeAddress({ source: "dg11", dg11 }),
  },
  "aadhaar": {
    verificationMethod: VerificationMethod.UIDAI_AADHAAR,
    holderLink: AddressHolderLink.SAME_DOCUMENT,
    anchors: { kind: "aadhaar", certificateRegistryRoot: 0xa0a0n },
  },
  "attested-ios": {
    verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
    holderLink: AddressHolderLink.FACE_MATCH,
    anchors: {
      kind: "attested",
      attestationRootKeyLeaf: APPLE_ROOT_KEY_HASH,
      environment: PRODUCTION,
      appIdHash: IOS_APP_ID_HASH,
      androidPlayIntegrityAnchor: 0n,
      androidAttestationRevocationRoot: 0n,
    },
    disclosed: encodeAddress({ source: "printed", address: "Heidestraße 17\n51147 Köln" }),
  },
  "self-declared-android": {
    verificationMethod: VerificationMethod.SELF_DECLARED_ANDROID,
    holderLink: AddressHolderLink.SAME_DOCUMENT,
    anchors: {
      kind: "attested",
      attestationRootKeyLeaf: GOOGLE_ECDSA_ROOT_KEY_HASH,
      environment: PRODUCTION,
      appIdHash: ANDROID_APP_ID_HASH,
      androidPlayIntegrityAnchor: ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
      androidAttestationRevocationRoot: 0xb0b0n,
    },
    location: {
      latitude: 50.93753,
      longitude: -6.96028,
      accuracyMeters: 3932,
      timestamp: 1796256000,
    },
  },
}

const dir = join(import.meta.dir, "../../registry-contracts/test/fixtures/address")
mkdirSync(dir, { recursive: true })
for (const [file, params] of Object.entries(fixtures)) {
  const inputs = encodeAddressCommittedInputs(params)
  const entry = new Uint8Array([
    ProofType.ADDRESS,
    inputs.length >> 8,
    inputs.length & 0xff,
    ...inputs,
  ])
  writeFileSync(join(dir, `${file}.hex`), Buffer.from(entry).toString("hex"))
}
console.log(`Wrote ${Object.keys(fixtures).length} fixtures to ${dir}`)
