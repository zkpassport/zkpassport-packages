import { describe, expect, test } from "bun:test"
import {
  AddressHolderLink,
  type AddressParameters,
  type AllowedVerificationMethod,
  encodeAddressCommittedInputs,
  getAddressEvmParameterCommitment,
  getAddressParameterCommitment,
  getServiceScopeHash,
  getServiceSubscopeHash,
  GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH,
  type ProofResult,
  type Query,
  type QueryResult,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"
import { encodeAddress } from "@zkpassport/utils/proof-of-address"
import type { RegistryClient } from "@zkpassport/registry"
import {
  APPLE_APP_ATTEST_ROOT_KEY_HASH,
  GOOGLE_APP_ATTEST_RSA_ROOT_KEY_HASH,
  ZKPASSPORT_ANDROID_APP_ID_HASH,
  ZKPASSPORT_IOS_APP_ID_HASH,
} from "../src/constants"
import { PublicInputChecker } from "../src/public-input-checker"

// An attested ID proof made on a real device: its date, commitment out and parameter commitment,
// as in the credential policy tests
const ATTESTED_PUBLIC_INPUTS =
  "0a7d0237ba949f4239d663f66399a6cb7cace709f54385d3fb008ed5d22148c3278a2c9e6cce77d0b89a9e961c6b4f2d154155c78585dc951bd11c61abe674f3"
const ATTESTED_COMMITTED = {
  rootKeyLeaf: APPLE_APP_ATTEST_ROOT_KEY_HASH,
  environment: "production",
  appIdHash: ZKPASSPORT_IOS_APP_ID_HASH,
  integrityPubkeyHash: "0x0",
  mode: "strict",
}
const DOMAIN = "localhost"
const SCOPE = "address-check"
const ADDRESS = encodeAddress({ source: "printed", address: "655 WEST OLIVE AVE\nFRESNO CA 93728" })
const LOCATION = {
  latitude: 36.75,
  longitude: -119.79,
  accuracyMeters: 3000,
  timestamp: 1796206947,
}

const field = (x: bigint | number) => BigInt(x).toString(16).padStart(64, "0")
const body = "ab".repeat(32 * 20)

const iosAnchors = {
  kind: "attested" as const,
  attestationRootKeyLeaf: BigInt(APPLE_APP_ATTEST_ROOT_KEY_HASH),
  environment: 1n,
  appIdHash: BigInt(ZKPASSPORT_IOS_APP_ID_HASH),
  androidPlayIntegrityAnchor: 0n,
  androidAttestationRevocationRoot: 0n,
}

const documentAddress: AddressParameters = {
  verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
  holderLink: AddressHolderLink.SAME_DOCUMENT,
  anchors: iosAnchors,
  disclosed: ADDRESS,
}

const selfDeclaredAddress: AddressParameters = {
  ...documentAddress,
  verificationMethod: VerificationMethod.SELF_DECLARED_IOS,
  location: LOCATION,
}

const documentQuery: Query = { address: { disclose: true } }
const documentResult: QueryResult = {
  address: {
    disclose: { result: ADDRESS.text },
    verificationMethod: VerificationMethod.ATTESTED_CAPTURE_IOS,
    source: "document",
    holderLink: "same_document",
  },
}

const selfDeclaredQuery: Query = { address: { disclose: true } }
const selfDeclaredResult: QueryResult = {
  address: {
    disclose: { result: ADDRESS.text },
    verificationMethod: VerificationMethod.SELF_DECLARED_IOS,
    source: "self_declared",
    holderLink: "same_document",
    location: LOCATION,
  },
}

async function proofs(
  address: AddressParameters | undefined,
  committed: number[] | undefined = address && Array.from(encodeAddressCommittedInputs(address)),
  name = "address_attested_ios",
): Promise<ProofResult[]> {
  const comm = BigInt("0x" + ATTESTED_PUBLIC_INPUTS.slice(0, 64))
  const now = Math.floor(Date.now() / 1000)
  const attested = {
    name: "attested_id_ios",
    version: "0.23.0" as const,
    proof:
      field(now) + ATTESTED_PUBLIC_INPUTS + field(VerificationMethod.ATTESTED_CAPTURE_IOS) + body,
    committedInputs: { attested_id_ios: ATTESTED_COMMITTED },
  }
  if (!address) {
    return [attested] as ProofResult[]
  }
  const param = await getAddressParameterCommitment(address)
  const publicInputs = [
    comm,
    now,
    getServiceScopeHash(DOMAIN),
    getServiceSubscopeHash(SCOPE),
    param,
    4,
    0,
    0,
  ]
  return [
    attested,
    {
      name,
      version: "0.23.0" as const,
      proof: publicInputs.map(field).join("") + body,
      committedInputs: { address: { bytes: committed } },
    },
  ] as ProofResult[]
}

async function check(
  proofSet: ProofResult[],
  query: Query,
  result: QueryResult,
  allowedAddressVerificationMethods?: AllowedVerificationMethod[],
  registryClient?: RegistryClient,
) {
  return PublicInputChecker.checkPublicInputs(
    DOMAIN,
    proofSet,
    query,
    result,
    undefined,
    SCOPE,
    undefined,
    true,
    registryClient,
    [VerificationTier.DEVICE_ATTESTED],
    allowedAddressVerificationMethods,
  )
}

describe("an address proof", () => {
  test("verifies a document address under the ID's methods when the service sets none", async () => {
    const checked = await check(await proofs(documentAddress), documentQuery, documentResult)
    expect(checked.queryResultErrors).toEqual({})
    expect(checked.isCorrect).toBe(true)
    expect(checked.addressVerificationMethod).toBe(VerificationMethod.ATTESTED_CAPTURE_IOS)
  })

  test("verifies a self-declared address only where the address methods accept tier 3", async () => {
    const proofSet = await proofs(selfDeclaredAddress)
    const refused = await check(proofSet, selfDeclaredQuery, selfDeclaredResult)
    expect(refused.isCorrect).toBe(false)
    expect(refused.queryResultErrors.address?.eq?.message).toContain("does not accept")

    const accepted = await check(proofSet, selfDeclaredQuery, selfDeclaredResult, [
      VerificationTier.SELF_DECLARED,
    ])
    expect(accepted.queryResultErrors).toEqual({})
    expect(accepted.isCorrect).toBe(true)
  })

  test("refuses a result that reports another address, reading, source or holder link", async () => {
    const proofSet = await proofs(selfDeclaredAddress)
    const reported = selfDeclaredResult.address!
    const variants: QueryResult["address"][] = [
      { ...reported, disclose: { result: "1 OTHER STREET" } },
      { ...reported, location: { ...LOCATION, latitude: 36.8 } },
      { ...reported, location: undefined },
      { ...reported, source: "document" },
      { ...reported, holderLink: "face_match" },
    ]
    for (const address of variants) {
      const checked = await check(proofSet, selfDeclaredQuery, { ...selfDeclaredResult, address }, [
        VerificationTier.SELF_DECLARED,
      ])
      expect(checked.isCorrect).toBe(false)
    }

    const invalidReading = await check(
      proofSet,
      selfDeclaredQuery,
      {
        ...selfDeclaredResult,
        address: { ...reported, location: { ...LOCATION, latitude: Number.NaN } },
      },
      [VerificationTier.SELF_DECLARED],
    )
    expect(invalidReading.isCorrect).toBe(false)
    expect(invalidReading.queryResultErrors.address?.eq?.message).toBe(
      "The address result's location is not a valid reading",
    )

    const sameReading = await check(
      proofSet,
      selfDeclaredQuery,
      {
        ...selfDeclaredResult,
        address: { ...reported, location: { ...LOCATION, latitude: 36.750001 } },
      },
      [VerificationTier.SELF_DECLARED],
    )
    expect(sameReading.isCorrect).toBe(true)
  })

  test("refuses an undisclosed address the request asked to disclose", async () => {
    const undisclosed = { ...documentAddress, disclosed: undefined }
    const checked = await check(await proofs(undisclosed), documentQuery, {
      address: { ...documentResult.address!, disclose: undefined },
    })
    expect(checked.queryResultErrors.address?.disclose?.message).toContain("does not disclose")
  })

  test("refuses an attestation from another platform's root, another key or outside production", async () => {
    const variants: AddressParameters["anchors"][] = [
      { ...iosAnchors, attestationRootKeyLeaf: BigInt(GOOGLE_APP_ATTEST_RSA_ROOT_KEY_HASH) },
      { ...iosAnchors, appIdHash: BigInt(ZKPASSPORT_ANDROID_APP_ID_HASH) + 1n },
      { ...iosAnchors, androidPlayIntegrityAnchor: GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH },
      { ...iosAnchors, environment: 0n },
    ]
    for (const anchors of variants) {
      const checked = await check(
        await proofs({ ...documentAddress, anchors }),
        documentQuery,
        documentResult,
      )
      expect(checked.isCorrect).toBe(false)
      expect(checked.queryResultErrors.address?.eq).toBeDefined()
    }
  })

  test("refuses committed inputs that are malformed or not the ones the proof commits to", async () => {
    const tampered = Array.from(encodeAddressCommittedInputs(documentAddress))
    tampered[200] ^= 1
    const mismatched = await check(
      await proofs(documentAddress, tampered),
      documentQuery,
      documentResult,
    )
    expect(mismatched.isCorrect).toBe(false)
    expect(mismatched.queryResultErrors.address?.commitment?.message).toContain("does not match")

    const malformed = await check(
      await proofs(documentAddress, [1, 2, 3]),
      documentQuery,
      documentResult,
    )
    expect(malformed.isCorrect).toBe(false)
    expect(malformed.queryResultErrors.address?.commitment).toBeDefined()
  })

  test("verifies an address a chip signs, which rests on no anchor", async () => {
    const chip: AddressParameters = {
      ...documentAddress,
      verificationMethod: VerificationMethod.ICAO_CHIP,
      anchors: { kind: "chip" },
    }
    const checked = await check(
      await proofs(chip, undefined, "address_chip_dg_sha256_sig_256"),
      documentQuery,
      { address: { ...documentResult.address!, verificationMethod: VerificationMethod.ICAO_CHIP } },
      [VerificationTier.GOVERNMENT_SIGNED],
    )
    expect(checked.queryResultErrors).toEqual({})
    expect(checked.isCorrect).toBe(true)
    expect(checked.addressVerificationMethod).toBe(VerificationMethod.ICAO_CHIP)
  })

  test("verifies an Aadhaar address only under a certificate root the registry holds", async () => {
    const registryRoot = 0x1f2e3d4c5b6a7988n
    const registry = {
      isCertificateRootValid: async (root: string) => BigInt(`0x${root}`) === registryRoot,
      isCircuitRootValid: async () => true,
    } as unknown as RegistryClient
    const aadhaar = (certificateRegistryRoot: bigint): AddressParameters => ({
      ...documentAddress,
      verificationMethod: VerificationMethod.UIDAI_AADHAAR,
      anchors: { kind: "aadhaar", certificateRegistryRoot },
    })
    const result = {
      address: { ...documentResult.address!, verificationMethod: VerificationMethod.UIDAI_AADHAAR },
    }

    const accepted = await check(
      await proofs(aadhaar(registryRoot), undefined, "address_aadhaar"),
      documentQuery,
      result,
      [VerificationTier.GOVERNMENT_SIGNED],
      registry,
    )
    expect(accepted.queryResultErrors).toEqual({})
    expect(accepted.isCorrect).toBe(true)

    const refused = await check(
      await proofs(aadhaar(0x0badn), undefined, "address_aadhaar"),
      documentQuery,
      result,
      [VerificationTier.GOVERNMENT_SIGNED],
      registry,
    )
    expect(refused.isCorrect).toBe(false)
    expect(refused.queryResultErrors.address?.certificate?.message).toContain("unrecognized")
  })

  test("is required by a request about the address", async () => {
    const checked = await check(await proofs(undefined), documentQuery, documentResult)
    expect(checked.isCorrect).toBe(false)
    expect(checked.queryResultErrors.address?.commitment?.message).toContain(
      "does not verify the requested address",
    )
  })
})

describe("an outer proof with an address", () => {
  // outer_attested_id_count_3: [certificate registry root, circuit registry root, current date,
  // scope, subscope, 3 parameter commitments, nullifier type, nullifier, OPRF key hash, scheme]
  const today = new Date()
  today.setHours(0, 0, 0, 0)

  function outer(evm: boolean, commitments: bigint[], address = documentAddress): ProofResult {
    const publicInputs = [
      1n,
      2n,
      BigInt(today.getTime() / 1000),
      getServiceScopeHash(DOMAIN),
      getServiceSubscopeHash(SCOPE),
      ...commitments,
      0n,
      0n,
      0n,
      BigInt(VerificationMethod.ATTESTED_CAPTURE_IOS),
    ]
    return {
      name: evm ? "outer_evm_attested_id_count_3" : "outer_attested_id_count_3",
      version: "0.23.0",
      proof: publicInputs.map(field).join("") + body,
      committedInputs: {
        attested_id_ios: ATTESTED_COMMITTED,
        [evm ? "address_evm" : "address"]: {
          bytes: Array.from(encodeAddressCommittedInputs(address)),
        },
      },
    } as ProofResult
  }

  test("reads the address its parameter commitments include, standard or EVM", async () => {
    for (const evm of [false, true]) {
      const commitment = evm
        ? await getAddressEvmParameterCommitment(documentAddress)
        : await getAddressParameterCommitment(documentAddress)
      const checked = await check([outer(evm, [0n, commitment, 0n])], documentQuery, documentResult)
      expect(checked.addressVerificationMethod).toBe(VerificationMethod.ATTESTED_CAPTURE_IOS)
      expect(checked.queryResultErrors.address).toBeUndefined()
    }
  })

  test("refuses an address its parameter commitments leave out", async () => {
    const checked = await check([outer(false, [0n, 1n, 0n])], documentQuery, documentResult)
    expect(checked.isCorrect).toBe(false)
    expect(checked.queryResultErrors.address?.commitment?.message).toContain(
      "does not verify the address",
    )
  })

  test("refuses an address that only another committed key hides", async () => {
    const proof = outer(true, [0n, 1n, 0n])
    const hidden = {
      ...proof,
      committedInputs: { ...proof.committedInputs, address: false },
    } as unknown as ProofResult
    const checked = await check([hidden], documentQuery, documentResult)
    expect(checked.queryResultErrors.address?.commitment?.message).toContain(
      "does not verify the address",
    )
  })

  test("checks an Aadhaar certificate as of the proof's date and a device's list as of now", async () => {
    const androidAttestationRevocationRoot = 0x5e1fn
    const checkedAt: Record<string, number | undefined> = {}
    const registry = {
      isCertificateRootValid: async (root: string, timestamp?: number) => {
        checkedAt[root] = timestamp
        return true
      },
      isAttestationRevocationRootValid: async (root: string, timestamp?: number) => {
        checkedAt[BigInt(root).toString(16)] = timestamp
        return true
      },
      isCircuitRootValid: async () => true,
    } as unknown as RegistryClient
    const addresses: AddressParameters[] = [
      {
        ...documentAddress,
        verificationMethod: VerificationMethod.UIDAI_AADHAAR,
        anchors: { kind: "aadhaar", certificateRegistryRoot: 0xaadn },
      },
      {
        ...documentAddress,
        verificationMethod: VerificationMethod.ATTESTED_CAPTURE_ANDROID,
        anchors: {
          ...iosAnchors,
          attestationRootKeyLeaf: BigInt(GOOGLE_APP_ATTEST_RSA_ROOT_KEY_HASH),
          androidAttestationRevocationRoot,
        },
      },
    ]
    for (const address of addresses) {
      const commitment = await getAddressParameterCommitment(address)
      const proof = outer(false, [0n, commitment, 0n], address)
      await check([proof], documentQuery, documentResult, undefined, registry)
    }

    expect(checkedAt).toMatchObject({ aad: today.getTime() / 1000 })
    expect(Object.keys(checkedAt)).toContain("5e1f")
    expect(checkedAt["5e1f"]).toBeUndefined()
  })
})
