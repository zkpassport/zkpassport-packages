// This test pins the fixtures we use to test the Noir libraries to their external references:
// - the commitment anchors in fixtures.nr to the SDK's conformance vectors,
// - FIXTURE_PUBLIC_INPUTS to the public inputs of the checked-in disclose proof fixture,
// - the proof fixtures themselves to the circuits submodule commit they were generated from,
// - app_attest.nr to what generate-app-attest.ts makes of the L1 verifier's AppAttest library,
//   and the registry's empty revocation root to the L1 verifier's.
// The sanctions anchors are checked by zkpassport-sdk's tests/aztec-query-conformance.test.ts,
// against the SDK's query builders.
//
// Run from the repo root: `bun test packages/aztec/test-harness/fixture-conformance.test.ts`
import { expect, test } from "bun:test"
import { execSync } from "child_process"
import { createHash } from "crypto"
import { readFileSync } from "fs"
import { fileURLToPath } from "url"
import vectors from "../../zkpassport-utils/conformance/vectors.json"
import ageFixture from "./fixtures/outer_count_5_age.json"
import discloseFixture from "./fixtures/outer_count_4_disclose.json"
import sanctionsFacematchFixture from "./fixtures/outer_count_7_sanctions_facematch.json"
import {
  APP_ATTEST_NR,
  CONSTANTS_SOL,
  renderAppAttestNr,
  solidityBytes32Constants,
} from "./generate-app-attest"
import { evaluateExpressions, parseNoirFile } from "./vendor/constants-generator"

const FIXTURES_NR = fileURLToPath(new URL("../noir/core/src/fixtures.nr", import.meta.url))
const REGISTRY_TYPES_NR = fileURLToPath(
  new URL("../noir/registry_contract/src/types.nr", import.meta.url),
)
// name => decimal string (or an array of them, for array globals)
const noirGlobals = (path: string) =>
  evaluateExpressions(parseNoirFile(readFileSync(path, "utf8")).constantsExpressions)
const anchors = noirGlobals(FIXTURES_NR)
const fieldHex = (value: string | bigint): string =>
  "0x" + BigInt(value).toString(16).padStart(64, "0")
const hex = (name: string): string => fieldHex(anchors[name] as string)
const proofFixtures = [discloseFixture, ageFixture, sanctionsFacematchFixture]
const vector = (proofType: string) => vectors.vectors.find((v) => v.proofType === proofType)!
const namedVector = (name: string) => vectors.vectors.find((v) => v.name === name)!

test("every constant in fixtures.nr is checked here", () => {
  expect(Object.keys(anchors).sort()).toEqual([
    "ADDRESS_CHIP_DISCLOSED_COMMITMENT",
    "ADDRESS_SELF_DECLARED_ANDROID_COMMITMENT",
    "AGE_18_COMMITMENT",
    "ATTESTED_ID_ANDROID_COMMITMENT",
    "ATTESTED_ID_IOS_COMMITMENT",
    "BIND_ACCOUNT",
    "BIND_BASE_COMMITMENT",
    "BIND_COMMITMENT",
    "BIND_CUSTOM_DATA_BASE_COMMITMENT",
    "BIND_CUSTOM_DATA_COMMITMENT",
    "BIND_CUSTOM_DATA_ETHEREUM_COMMITMENT",
    "BIND_CUSTOM_DATA_ETHEREUM_SEPOLIA_COMMITMENT",
    "BIND_CUSTOM_DATA_WITHOUT_ACCOUNT_COMMITMENT",
    "BIND_ETHEREUM_COMMITMENT",
    "BIND_ETHEREUM_SEPOLIA_COMMITMENT",
    "BIND_LONGEST_CUSTOM_DATA_COMMITMENT",
    "BIRTHDATE_COMMITMENT",
    "DISCLOSE_COMMITMENT",
    "EXPIRY_DATE_COMMITMENT",
    "FACE_MATCH_ANDROID_STRICT_COMMITMENT",
    "FACE_MATCH_IOS_APP_CLIP_REGULAR_COMMITMENT",
    "FACE_MATCH_IOS_STRICT_COMMITMENT",
    "FIXTURE_PUBLIC_INPUTS",
    "ISSUING_COUNTRY_EXCLUSION_COMMITMENT",
    "ISSUING_COUNTRY_INCLUSION_COMMITMENT",
    "NATIONALITY_EXCLUSION_COMMITMENT",
    "NATIONALITY_INCLUSION_COMMITMENT",
    "SANCTIONS_COMMITMENT",
    "SANCTIONS_ROOT",
  ])
})

test("AGE_18_COMMITMENT matches the published age vector", () => {
  expect(hex("AGE_18_COMMITMENT")).toBe(vector("age").commitment)
})

test.each([
  ["BIRTHDATE_COMMITMENT", "birthdate"],
  ["EXPIRY_DATE_COMMITMENT", "expiry_date"],
  ["NATIONALITY_INCLUSION_COMMITMENT", "nationality_inclusion"],
  ["NATIONALITY_EXCLUSION_COMMITMENT", "nationality_exclusion"],
  ["ISSUING_COUNTRY_INCLUSION_COMMITMENT", "issuing_country_inclusion"],
  ["ISSUING_COUNTRY_EXCLUSION_COMMITMENT", "issuing_country_exclusion"],
])("%s matches the published %s vector", (anchor, proofType) => {
  expect(hex(anchor)).toBe(vector(proofType).commitment)
})

test("DISCLOSE_COMMITMENT matches the published disclose vector", () => {
  expect(hex("DISCLOSE_COMMITMENT")).toBe(vector("disclose").commitment)
})

test.each([
  ["FACE_MATCH_IOS_STRICT_COMMITMENT", "facematch_ios_strict"],
  ["FACE_MATCH_IOS_APP_CLIP_REGULAR_COMMITMENT", "facematch_ios_app_clip_regular"],
  ["FACE_MATCH_ANDROID_STRICT_COMMITMENT", "facematch_android_strict"],
  ["ATTESTED_ID_IOS_COMMITMENT", "attested_id_ios"],
  ["ATTESTED_ID_ANDROID_COMMITMENT", "attested_id_android"],
  ["ADDRESS_CHIP_DISCLOSED_COMMITMENT", "address_chip_disclosed"],
  ["ADDRESS_SELF_DECLARED_ANDROID_COMMITMENT", "address_self_declared_android"],
])("%s matches the published %s vector", (anchor, name) => {
  expect(hex(anchor)).toBe(namedVector(name).commitment)
})

const constantsSol = readFileSync(CONSTANTS_SOL, "utf8")

const appAttest = Object.fromEntries(
  Object.entries(noirGlobals(APP_ATTEST_NR)).map(([name, value]) => [
    name,
    fieldHex(value as string),
  ]),
)

const l1AppAttest = Object.fromEntries(
  solidityBytes32Constants(constantsSol, "AppAttest").map(({ name, value }) => [
    name,
    fieldHex(value),
  ]),
)

// On failure, regenerate: `bun packages/aztec/test-harness/generate-app-attest.ts`
test("app_attest.nr is generated from the L1 verifier's AppAttest library", () => {
  expect(readFileSync(APP_ATTEST_NR, "utf8")).toBe(renderAppAttestNr(constantsSol))
})

test("the generator rejects an AppAttest declaration it cannot read", () => {
  const unreadable = constantsSol.replace(
    /bytes32 constant IOS_APP_ID_HASH = (0x[0-9a-f]{64});/,
    "bytes32 constant IOS_APP_ID_HASH = bytes32($1);",
  )
  expect(unreadable).not.toBe(constantsSol)
  expect(() => renderAppAttestNr(unreadable)).toThrow(/IOS_APP_ID_HASH/)
})

test("app_attest.nr holds the L1 verifier's AppAttest constants", () => {
  expect(Object.keys(l1AppAttest).length).toBeGreaterThan(0)
  expect(appAttest).toEqual(l1AppAttest)
})

test("the registry's EMPTY_REVOCATION_ROOT is the L1 verifier's", () => {
  const registry = readFileSync(REGISTRY_TYPES_NR, "utf8").match(
    /pub global EMPTY_REVOCATION_ROOT: Field =\s*(0x[0-9a-fA-F]{64});/,
  )?.[1]
  expect(registry).toBeDefined()
  expect(fieldHex(registry!)).toBe(l1AppAttest.EMPTY_REVOCATION_ROOT)
})

test.each([
  ["facematch_ios_strict", "IOS_APP_ID_HASH"],
  ["facematch_ios_app_clip_regular", "IOS_APP_CLIP_APP_ID_HASH"],
])("the %s vector is a face match from %s, under Apple's root key", (name, appId) => {
  const { params } = namedVector(name)
  expect(params.rootKeyLeaf).toBe(appAttest.APPLE_ROOT_KEY_HASH)
  expect(params.appIdHash).toBe(appAttest[appId])
})

test("the facematch_android_strict vector is a face match from the Android app, under the empty revocation tree", () => {
  const { params } = namedVector("facematch_android_strict")
  expect(params.rootKeyLeaf).toBe(appAttest.GOOGLE_RSA_ROOT_KEY_HASH)
  expect(params.appIdHash).toBe(appAttest.ANDROID_APP_ID_HASH)
  expect(params.integrityPublicKeyHash).toBe(appAttest.ANDROID_INTEGRITY_PUBLIC_KEY_HASH)
  expect(params.revocationRoot).toBe(appAttest.EMPTY_REVOCATION_ROOT)
})

test("BIND_ACCOUNT matches the published Aztec testnet bind vector's user address", () => {
  expect(hex("BIND_ACCOUNT")).toBe(
    namedVector("bind_user_address_aztec_testnet").params.userAddress,
  )
})

test("BIND_COMMITMENT matches the published Aztec testnet bind vector", () => {
  expect(hex("BIND_COMMITMENT")).toBe(namedVector("bind_user_address_aztec_testnet").commitment)
})

// Chain ids of 1, 2 and 3 bytes, bound to the same account
test.each([
  ["BIND_ETHEREUM_COMMITMENT", "bind_user_address_ethereum"],
  ["BIND_BASE_COMMITMENT", "bind_user_address_base"],
  ["BIND_ETHEREUM_SEPOLIA_COMMITMENT", "bind_user_address_ethereum_sepolia"],
])("%s matches the published %s vector", (anchor, name) => {
  expect(namedVector(name).params.userAddress).toBe(hex("BIND_ACCOUNT"))
  expect(hex(anchor)).toBe(namedVector(name).commitment)
})

// Custom data, after chain ids of each length and without an account
test.each([
  ["BIND_CUSTOM_DATA_COMMITMENT", "bind_user_address_custom_data_aztec_testnet"],
  ["BIND_CUSTOM_DATA_ETHEREUM_COMMITMENT", "bind_user_address_custom_data_ethereum"],
  ["BIND_CUSTOM_DATA_BASE_COMMITMENT", "bind_user_address_custom_data_base"],
  [
    "BIND_CUSTOM_DATA_ETHEREUM_SEPOLIA_COMMITMENT",
    "bind_user_address_custom_data_ethereum_sepolia",
  ],
  ["BIND_LONGEST_CUSTOM_DATA_COMMITMENT", "bind_user_address_longest_custom_data_aztec_testnet"],
])("%s matches the published %s vector", (anchor, name) => {
  expect(namedVector(name).params.userAddress).toBe(hex("BIND_ACCOUNT"))
  expect(hex(anchor)).toBe(namedVector(name).commitment)
})

test("BIND_CUSTOM_DATA_WITHOUT_ACCOUNT_COMMITMENT matches the published vector without an address", () => {
  const { params, commitment } = namedVector("bind_custom_data_aztec_testnet")
  expect("userAddress" in params).toBe(false)
  expect(hex("BIND_CUSTOM_DATA_WITHOUT_ACCOUNT_COMMITMENT")).toBe(commitment)
})

test("FIXTURE_PUBLIC_INPUTS matches the disclose fixture's public inputs", () => {
  const pis = anchors.FIXTURE_PUBLIC_INPUTS
  expect(Array.isArray(pis)).toBe(true)
  expect(pis).toHaveLength(10)
  expect((pis as string[]).map(BigInt)).toEqual(
    discloseFixture.publicInputs.map((pi: string) => BigInt(pi)),
  )
})

// The age fixture is an outer_count_5 proof (age + bind subproofs): slots 5 and 6 are its two
// param commitments, in prover-chosen order: the age anchor and the bind subproof's commitment,
// over the address and the chain the fixture is bound to. core's txe.nr test recomputes the
// latter from proof.nr's bound address and chain id.
test("the age fixture's param commitments are the age anchor and its bind commitment", () => {
  expect(ageFixture.publicInputs).toHaveLength(11)
  const params = ageFixture.publicInputs.slice(5, 7).map((pi: string) => BigInt(pi))
  const expected = [
    BigInt(anchors.AGE_18_COMMITMENT as string),
    BigInt(ageFixture.bindParamCommitment),
  ]
  expect(params.toSorted()).toEqual(expected.toSorted())
})

// An Aztec address is the x coordinate of a Grumpkin point (y^2 = x^3 - 17), and a note can only be
// encrypted to an address that is one
test.each([
  ["age", ageFixture],
  ["sanctions_facematch", sanctionsFacematchFixture],
])("the %s fixture is bound to a valid Aztec address", (_, fixture) => {
  const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
  const pow = (base: bigint, exponent: bigint): bigint => {
    let result = 1n
    for (let b = base % p, e = exponent; e > 0n; e >>= 1n, b = (b * b) % p) {
      if (e & 1n) {
        result = (result * b) % p
      }
    }
    return result
  }

  const x = BigInt(fixture.bindAddress)
  const ySquared = (((x * x) % p) * x - 17n + p) % p
  expect(pow(ySquared, (p - 1n) / 2n)).toBe(1n)
})

test("proof fixtures were generated from the pinned circuits commit", () => {
  // The gitlink recorded in the tree ("160000 commit <sha>\tpath"), not the submodule
  // checkout, so this works without `git submodule update`.
  const pinnedCommit = execSync("git ls-tree HEAD packages/aztec/test-harness/circuits", {
    cwd: new URL("../../..", import.meta.url).pathname,
  })
    .toString()
    .split(/\s+/)[2]
  expect(pinnedCommit).toMatch(/^[0-9a-f]{40}$/)
  for (const fixture of proofFixtures) {
    expect(fixture.circuitsCommit).toBe(pinnedCommit)
  }
})

test("each proof fixture records its own outer circuit", () => {
  expect(proofFixtures.map((fixture) => fixture.circuit)).toEqual([
    "outer_count_4",
    "outer_count_5",
    "outer_count_7",
  ])
  expect(new Set(proofFixtures.map((fixture) => fixture.vkeyHashBB)).size).toBe(3)
})

test("every proof fixture was proved with the same circuits release", () => {
  expect(ageFixture.circuitVersion).toMatch(/^\d+\.\d+\.\d+$/)
  for (const fixture of proofFixtures) {
    expect(fixture.circuitVersion).toBe(ageFixture.circuitVersion)
    expect(fixture.circuitRegistryRoot).toBe(ageFixture.circuitRegistryRoot)
  }
})

// fixtures/proof.nr is regenerated by generate-proof-fixtures.sh when a new proof is captured;
// the JSON must stay in step with it.
test("the proof-fixture globals match the age proof fixture", () => {
  const PROOF_NR = fileURLToPath(new URL("../noir/core/src/fixtures/proof.nr", import.meta.url))

  const gen = evaluateExpressions(
    parseNoirFile(readFileSync(PROOF_NR, "utf8")).constantsExpressions,
  )

  const expectedBlob = [
    ...ageFixture.vkeyFields,
    ...ageFixture.proof,
    ...ageFixture.publicInputs,
    ageFixture.circuitVersionPacked,
  ].map((x: string) => BigInt(x).toString())

  expect(gen.AGE_FIXTURE_BLOB).toEqual(expectedBlob)

  expect(BigInt(gen.AGE_FIXTURE_CERT_ROOT as string)).toBe(
    BigInt(ageFixture.certificateRegistryRoot),
  )

  expect(BigInt(gen.AGE_FIXTURE_CIRCUIT_ROOT as string)).toBe(
    BigInt(ageFixture.circuitRegistryRoot),
  )

  expect(BigInt(gen.AGE_FIXTURE_VK_HASH as string)).toBe(BigInt(ageFixture.vkeyHashBB))
  expect(BigInt(gen.AGE_FIXTURE_CURRENT_DATE as string)).toBe(BigInt(ageFixture.nowTimestamp))
  expect(BigInt(gen.AGE_FIXTURE_BIND_ADDRESS as string)).toBe(BigInt(ageFixture.bindAddress))
  expect(BigInt(gen.AGE_FIXTURE_BIND_CHAIN_ID as string)).toBe(BigInt(ageFixture.bindChainId))
  expect(BigInt(gen.AGE_FIXTURE_CIRCUIT_VERSION as string)).toBe(
    BigInt(ageFixture.circuitVersionPacked),
  )
})

// The registry keys vks by the packed version and the proof capsule carries it: every fixture packs
// its release the way the SDK does (2-byte big-endian major, minor, patch, left-aligned).
test("every proof fixture packs its circuits release like the SDK", () => {
  for (const fixture of proofFixtures) {
    const [major, minor, patch] = fixture.circuitVersion.split(".").map(BigInt)
    expect(BigInt(fixture.circuitVersionPacked)).toBe(
      (major << 240n) | (minor << 224n) | (patch << 208n),
    )
  }
})

// The outer proof's last public input is the verification method, and the library only accepts
// an ICAO chip read (100)
test("every proof fixture is an ICAO chip proof", () => {
  for (const fixture of proofFixtures) {
    expect(BigInt(fixture.publicInputs.at(-1)!)).toBe(100n)
  }
})

// A domain or scope as the SDK and ServiceConfig hash it: SHA-256 truncated to its first 31 bytes
const scopeHash = (value: string) =>
  BigInt(`0x${createHash("sha256").update(value).digest("hex").slice(0, 62)}`)

// The proof a credentials contract verifies under
// ServiceConfig::new("zk.money").scope("verified-portal") with a salted unique identifier
test("the sanctions_facematch fixture is a salted proof for zk.money's verified-portal scope", () => {
  const publicInputs = sanctionsFacematchFixture.publicInputs.map((pi: string) => BigInt(pi))
  expect(publicInputs).toHaveLength(13)
  expect(publicInputs[3]).toBe(scopeHash("zk.money"))
  expect(publicInputs[4]).toBe(scopeHash("verified-portal"))
  expect(publicInputs[9]).toBe(1n) // NULLIFIER_TYPE_SALTED
})

// The harness recomputes the commitment from the fixture's face match parameters; this holds them
// to the strict iOS face match the library accepts
test("the sanctions_facematch fixture's face match is FACE_MATCH_IOS_STRICT_COMMITMENT's", () => {
  expect(sanctionsFacematchFixture.faceMatchParamCommitment).toBe(
    hex("FACE_MATCH_IOS_STRICT_COMMITMENT"),
  )
})
