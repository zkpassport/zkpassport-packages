// Holds this package to conformance/vectors.json, the published reference vectors for the
// parameter-commitment scheme. Other implementations (the circuits repo's Noir libs and
// downstream verifiers) are expected to test against the same file, so a vector only changes
// when the scheme itself changes.
import vectors from "../conformance/vectors.json"
import { ProofType } from "../src/circuits"
import { getAgeParameterCommitment } from "../src/circuits/age"
import {
  type AddressParameters,
  getAddressParameterCommitment,
} from "../src/circuits/proof-of-address"
import { formatBoundData, getBindParameterCommitment } from "../src/circuits/bind"
import { getIdFromChain } from "../src/utils"
import { getCountryParameterCommitment } from "../src/circuits/country"
import { getDateParameterCommitment } from "../src/circuits/date"
import { getDiscloseParameterCommitment } from "../src/circuits/disclose"
import {
  getAttestedIdParameterCommitment,
  getFacematchParameterCommitment,
} from "../src/circuits/facematch"

type Vector = { name: string; proofType: string; params: Record<string, any>; commitment: string }
const byType = Object.fromEntries((vectors.vectors as Vector[]).map((v) => [v.proofType, v]))
const byName = Object.fromEntries((vectors.vectors as Vector[]).map((v) => [v.name, v]))
const hex = (b: bigint) => "0x" + b.toString(16).padStart(64, "0")

describe("Conformance vectors", () => {
  test("every vector is checked here", () => {
    expect(vectors.vectors.map((v) => v.proofType).sort()).toEqual([
      "address",
      "address",
      "age",
      "attested_id",
      "attested_id",
      ...Array<string>(11).fill("bind"),
      "birthdate",
      "disclose",
      "expiry_date",
      "facematch",
      "facematch",
      "facematch",
      "issuing_country_exclusion",
      "issuing_country_inclusion",
      "nationality_exclusion",
      "nationality_inclusion",
    ])
  })

  test("age", async () => {
    const { params, commitment } = byType.age
    const result = await getAgeParameterCommitment(params.minAge, params.maxAge)
    expect(hex(result)).toEqual(commitment)
  })

  test("disclose", async () => {
    const { params, commitment } = byType.disclose
    const mask = Array.from({ length: params.mrzLength }, () => 0)
    const disclosed = Array.from({ length: params.mrzLength }, () => 0)
    params.maskIndices.forEach((mrzIndex: number, i: number) => {
      mask[mrzIndex] = 1
      disclosed[mrzIndex] = params.disclosedText.charCodeAt(i)
    })
    const result = await getDiscloseParameterCommitment(mask, disclosed)
    expect(hex(result)).toEqual(commitment)
  })

  test("bind", async () => {
    const { params, commitment } = byName.bind_user_address
    const data = formatBoundData({ user_address: params.userAddress })
    const result = await getBindParameterCommitment(data, params.maxLength)
    expect(hex(result)).toEqual(commitment)
  })

  // Chain ids written in 1, 2, 3 and 4 bytes. An Aztec network's chain id is its rollup version.
  test.each([
    "bind_user_address_ethereum",
    "bind_user_address_base",
    "bind_user_address_ethereum_sepolia",
    "bind_user_address_aztec_testnet",
  ])("%s", async (name) => {
    const { params, commitment } = byName[name]
    expect(getIdFromChain(params.chain)).toEqual(params.chainId)

    const data = formatBoundData({ user_address: params.userAddress, chain: params.chain })
    const result = await getBindParameterCommitment(data, params.maxLength)
    expect(hex(result)).toEqual(commitment)
  })

  // Custom data after chain ids of each length, without an address, in UTF-8, and as long as fits
  test.each([
    "bind_user_address_custom_data_aztec_testnet",
    "bind_custom_data_aztec_testnet",
    "bind_user_address_custom_data_ethereum",
    "bind_user_address_custom_data_base",
    "bind_user_address_custom_data_ethereum_sepolia",
    "bind_user_address_longest_custom_data_aztec_testnet",
  ])("%s", async (name) => {
    const { params, commitment } = byName[name]
    expect(getIdFromChain(params.chain)).toEqual(params.chainId)

    const data = formatBoundData({
      user_address: params.userAddress,
      chain: params.chain,
      custom_data: params.customData,
    })
    const result = await getBindParameterCommitment(data, params.maxLength)
    expect(hex(result)).toEqual(commitment)
  })

  test("the longest custom data fills the bound data", () => {
    const { params } = byName.bind_user_address_longest_custom_data_aztec_testnet
    const data = formatBoundData({
      user_address: params.userAddress,
      chain: params.chain,
      custom_data: params.customData,
    })
    expect(data.length).toEqual(params.maxLength)
  })

  // Inclusion lists are committed in the given order, exclusion lists in ascending order.
  test.each([
    ["nationality_inclusion", ProofType.NATIONALITY_INCLUSION, false],
    ["nationality_exclusion", ProofType.NATIONALITY_EXCLUSION, true],
    ["issuing_country_inclusion", ProofType.ISSUING_COUNTRY_INCLUSION, false],
    ["issuing_country_exclusion", ProofType.ISSUING_COUNTRY_EXCLUSION, true],
  ] as const)("%s", async (name, proofType, sorted) => {
    const { params, commitment } = byType[name]
    const result = await getCountryParameterCommitment(proofType, params.countries, sorted)
    expect(hex(result)).toEqual(commitment)
  })

  // From ZKPassport's iOS app and its App Clip, which commit no integrity key or revocation root,
  // and from its Android app, under Google's RSA root key and the empty revocation tree
  test.each(["facematch_ios_strict", "facematch_ios_app_clip_regular", "facematch_android_strict"])(
    "%s",
    async (name) => {
      const { params, commitment } = byName[name]
      const result = await getFacematchParameterCommitment(
        BigInt(params.rootKeyLeaf),
        BigInt(params.environment),
        BigInt(params.appIdHash),
        BigInt(params.facematchMode),
        BigInt(params.integrityPublicKeyHash),
        BigInt(params.revocationRoot),
      )
      expect(hex(result)).toEqual(commitment)
    },
  )

  // A camera-read ID's device attestation from ZKPassport's iOS and Android apps: the strict face
  // match parameters, committed under the attested ID proof type
  test.each(["attested_id_ios", "attested_id_android"])("%s", async (name) => {
    const { params, commitment } = byName[name]
    const result = await getAttestedIdParameterCommitment(
      BigInt(params.rootKeyLeaf),
      BigInt(params.environment),
      BigInt(params.appIdHash),
      BigInt(params.facematchMode),
      BigInt(params.integrityPublicKeyHash),
      BigInt(params.revocationRoot),
    )
    expect(hex(result)).toEqual(commitment)
  })

  test.each([
    ["birthdate", ProofType.BIRTHDATE],
    ["expiry_date", ProofType.EXPIRY_DATE],
  ] as const)("%s", async (name, proofType) => {
    const { params, commitment } = byType[name]
    const result = await getDateParameterCommitment(proofType, params.minDate, params.maxDate)
    expect(hex(result)).toEqual(commitment)
  })

  // A chip's address, disclosed, and an address typed on the Android app with its location
  // reading. The vectors hold hashes and roots as hex, since JSON has no bigints.
  test.each(["address_chip_disclosed", "address_self_declared_android"])("%s", async (name) => {
    const { params, commitment } = byName[name]
    const anchors =
      params.anchors.kind === "attested"
        ? {
            kind: "attested" as const,
            attestationRootKeyLeaf: BigInt(params.anchors.attestationRootKeyLeaf),
            environment: BigInt(params.anchors.environment),
            appIdHash: BigInt(params.anchors.appIdHash),
            androidPlayIntegrityAnchor: BigInt(params.anchors.androidPlayIntegrityAnchor),
            androidAttestationRevocationRoot: BigInt(
              params.anchors.androidAttestationRevocationRoot,
            ),
          }
        : params.anchors
    const result = await getAddressParameterCommitment({ ...params, anchors } as AddressParameters)
    expect(hex(result)).toEqual(commitment)
  })
})
