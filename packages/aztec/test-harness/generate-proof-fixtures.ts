/**
 * zkpassport-aztec harness: generate a real ZKPassport outer proof fixture.
 *
 * Imports resolve against the `circuits/` submodule (its sources and its node_modules, so
 * the circuits repo's own pinned dep versions are used). The circuits it proves are the release of
 * the submodule's version, as published on the circuits CDN, so the outer proof commits to that
 * release's circuit registry root. Run via generate-proof-fixtures.sh.
 */
import { execSync } from "child_process"
import * as fs from "fs"
import * as os from "os"
import * as path from "path"
import { poseidon2HashAsync } from "./circuits/node_modules/@zkpassport/poseidon2"
import { Fr as OPRF_SCALAR_FIELD } from "./circuits/node_modules/@taceo/oprf-core"
import type { CompiledCircuit } from "./circuits/node_modules/@noir-lang/noir_js"
import type {
  Alpha3Code,
  CircuitManifest,
  IntegrityToDisclosureSalts,
  OPRFProof,
  PackagedCertificatesFile,
  Query,
} from "./circuits/node_modules/@zkpassport/utils"
import {
  Binary,
  calculatePackagedCertificatesRoot,
  calculatePrivateNullifier,
  circuitVersionToBytes32,
  DG1_INPUT_SIZE,
  E_CONTENT_INPUT_SIZE,
  evaluateOPRF,
  formatBoundData,
  getAgeCircuitInputs,
  getBindCircuitInputs,
  getBindParameterCommitment,
  getCircuitMerkleProof,
  getCommitmentFromDSCProof,
  getCommitmentInFromDisclosureProof,
  getCommitmentInFromIDDataProof,
  getCommitmentOutFromIDDataProof,
  getCountryParameterCommitment,
  getDiscloseCircuitInputs,
  getDiscloseParameterCommitment,
  getDisclosedBytesFromMrzAndMask,
  getAgeParameterCommitment,
  getFacematchCircuitInputs,
  getMerkleRootFromDSCProof,
  getNationalityExclusionCircuitInputs,
  getOuterCircuitInputs,
  getParameterCommitmentFromDisclosureProof,
  getSanctionsExclusionCheckCircuitInputs,
  getSanctionsParameterCommitment,
  getServiceScopeHash,
  getServiceSubscopeHash,
  hashOprfPublicKey,
  packLeBytesAndHashPoseidon2,
  processSodSignature,
  ProofType,
  rightPadArrayWithZeros,
} from "./circuits/node_modules/@zkpassport/utils"
import { AlgorithmIdentifier } from "./circuits/node_modules/@peculiar/asn1-x509"
import { id_sha256WithRSAEncryption } from "./circuits/node_modules/@peculiar/asn1-rsa"
import { Circuit } from "./circuits/src/ts/circuits"
import {
  generateSigningCertificates,
  generateSod,
  loadKeypairFromFile,
  signSod,
  wrapSodInContentInfo,
} from "./circuits/node_modules/@zkpassport/utils/dist/esm/passport-generator"
import { TestHelper, convertPemToPackagedCertificateV1 } from "./circuits/src/ts/test-helper"
import { calculateFacematchParamCommitment } from "./circuits/src/ts/tests/attested-id"
import FACEMATCH_FIXTURES from "./circuits/src/ts/tests/fixtures/facematch"
import { serializeAsn } from "./circuits/src/ts/utils"

function assert(cond: boolean, msg: string) {
  if (!cond) throw new Error(`ASSERT FAILED: ${msg}`)
}
const log = (...args: unknown[]) => console.log(new Date().toISOString(), ...args)
const hex = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`

const FIXTURE_OUT = process.env.FIXTURE_OUT as string
if (!FIXTURE_OUT) throw new Error("Set FIXTURE_OUT to the output JSON path")

// disclose: outer_count_4, a disclosure of every MRZ field. age: outer_count_5, an 18+ check and a
// bind. sanctions_facematch: outer_count_7, what a credentials contract asks for, strict sanctions,
// a strict face match, a nationality exclusion and a bind, with a salted unique identifier.
const FIXTURE_KINDS = ["disclose", "age", "sanctions_facematch"] as const
const FIXTURE_KIND = (process.env.FIXTURE_KIND ?? "disclose") as (typeof FIXTURE_KINDS)[number]
if (!FIXTURE_KINDS.includes(FIXTURE_KIND)) {
  throw new Error(`FIXTURE_KIND must be one of ${FIXTURE_KINDS.join(", ")}, got '${FIXTURE_KIND}'`)
}
const SALTED = FIXTURE_KIND === "sanctions_facematch"

const AGE_MIN = 18
const AGE_MAX = 0 // 0 == "no upper bound" per the compare_age circuit

// The address the proof is bound to (the bind subproof's user_address): the third initial test\n// account of Aztec 6.1.0's local network, so a contract can send a note to it there.\nconst BIND_ADDRESS =\n  process.env.BIND_ADDRESS ?? "0x2cee46865852292c6e664f1ee81a6969abc7ac8792c12a32df9f339762d8107b"\nassert(/^0x[0-9a-fA-F]{64}$/.test(BIND_ADDRESS), `BIND_ADDRESS is 32 bytes of 0x hex (got ${BIND_ADDRESS})`)\n\n// The chain the proof is bound to: a local network started with Aztec 6.1.0.\nconst BIND_CHAIN_ID = Number(process.env.BIND_CHAIN_ID ?? 2941362139)\nassert(\n  Number.isSafeInteger(BIND_CHAIN_ID) && BIND_CHAIN_ID >= 0 && BIND_CHAIN_ID < 2 ** 32,\n  `BIND_CHAIN_ID is a chain id of at most 4 bytes (got ${process.env.BIND_CHAIN_ID})`,\n)\n
// The domain and the scope within it the proof is made for, as a ServiceConfig names them. The
// disclose fixture has neither (0), the scope the core tests and the bb harness verify it with.
const SERVICE_DOMAIN = process.env.SERVICE_DOMAIN ?? (SALTED ? "zk.money" : "example.com")
const SERVICE_SCOPE = process.env.SERVICE_SCOPE ?? (SALTED ? "verified-portal" : "")
const SERVICE_SCOPE_HASH = getServiceScopeHash(SERVICE_DOMAIN)
const SERVICE_SUBSCOPE_HASH = getServiceSubscopeHash(SERVICE_SCOPE)

// The sanctions_facematch kind's nationality exclusion
const EXCLUDED_NATIONALITIES: Alpha3Code[] = ["PRK"]

// The OPRF service secret the circuits repo's own fixture script mocks a salted unique identifier
// with. It is above the order of the BabyJubJub subgroup the OPRF works in, which the pinned
// @noble/curves rejects, so it is reduced: the same key, since the generator has that order.
const OPRF_TEST_SECRET_KEY =
  0xb15ec0deb15ec0deb15ec0deb15ec0deb15ec0deb15ec0deb15ec0deb15ec0den % OPRF_SCALAR_FIELD.ORDER

// A strict face match by ZKPassport's iOS app in production, from the circuits repo's tests. Its
// attestation's client data carries the DG2 hash of the synthetic passport below.
const FACE_MATCH_ATTESTATION = FACEMATCH_FIXTURES.ios_strict_mode_prod
const ATTESTATION_KEY_TYPE_APPLE = 1

// The outer proof's nullifier types, as utils/constants.nr in the circuits repo numbers them
const NULLIFIER_TYPE_SALTED = 1n
const NULLIFIER_TYPE_NONE = 4n

// Sepolia's circuits CDN, which gets each circuits release first
const CIRCUITS_CDN_URL = "https://circuits2.zkpassport.id/testnet"

const CIRCUIT_VERSION: string = JSON.parse(
  fs.readFileSync(path.join(__dirname, "circuits/package.json"), "utf8"),
).version

const FIXTURES_PATH = path.join(__dirname, "circuits/src/ts/tests/fixtures")
const DSC_KEYPAIR_PATH = path.join(FIXTURES_PATH, "dsc-keypair-rsa.json")

// Max padded byte length of the certificate TBS ("to be signed", RFC 5280 s4.1.2) section the
// sig-check circuits accept. Selects the circuit size variant (the submodule ships tbs_700 /
// 1000 / 1200 / 1600 under circuits/src/noir/bin/sig-check/); 700 fits the synthetic test
// certs, same as the circuits repo's own suite.
const MAX_TBS_LENGTH = 700

// The proof's embedded "now" (its `current_date` public input).
// At the moment TXE can't timewarp into the past, only into the future. So this timestamp is
// deliberately future-dated (2050-01-01). That way downstream consumers that enforce freshness
// can be tested.
const nowTimestamp = Number(process.env.FIXTURE_NOW ?? 2524608000) // 2050-01-01T00:00:00Z

// VERIFICATION_METHOD_ICAO_CHIP in the circuits repo's utils lib, the only method the Aztec library
// accepts
const VERIFICATION_METHOD_ICAO_CHIP = 100n

// Blinding salts for the integrity -> disclosure commitment chain: both stages must hash the
// carried passport data with the same salts. Any fixed value works for a deterministic
// capture; 3n matches the circuits repo's own test suite.
const INTEGRITY_TO_DISCLOSURE_SALTS: IntegrityToDisclosureSalts = {
  dg1Salt: 3n,
  expiryDateSalt: 3n,
  dg2HashSalt: 3n,
  privateNullifierSalt: 3n,
}

type Subproof = {
  proof: string[]
  publicInputs: string[]
  vkey: string[]
  vkeyHash: string
  paramCommitment?: bigint
}

type PackagedCircuit = CompiledCircuit & { name: string }

async function fetchJson<T>(url: string): Promise<T> {
  const response = await fetch(url)
  if (!response.ok) throw new Error(`GET ${url}: ${response.status} ${response.statusText}`)
  return (await response.json()) as T
}

async function fetchCircuitManifest(): Promise<CircuitManifest> {
  const manifest = await fetchJson<CircuitManifest>(
    `${CIRCUITS_CDN_URL}/by-version/${CIRCUIT_VERSION}/manifest.json`,
  )
  assert(manifest.version === CIRCUIT_VERSION, `manifest version == ${CIRCUIT_VERSION} (got ${manifest.version})`)
  return manifest
}

async function fetchPackagedCircuit(circuitName: string, manifest: CircuitManifest): Promise<PackagedCircuit> {
  const hash = manifest.circuits[circuitName]?.hash
  assert(!!hash, `${circuitName} is in the ${manifest.version} manifest`)

  log(`fetching ${circuitName} ${hash} ...`)
  const packaged = await fetchJson<PackagedCircuit>(`${CIRCUITS_CDN_URL}/by-hash/${hash}.json`)
  assert(packaged.name === circuitName, `packaged circuit ${hash} is ${circuitName} (got ${packaged.name})`)
  return packaged
}

async function proveSubproof(
  circuitName: string,
  inputs: unknown,
  manifest: CircuitManifest,
): Promise<{ circuit: Circuit; proof: { proof: string[]; publicInputs: string[] }; vkey: string[]; vkeyHash: string }> {
  const circuit = new Circuit(await fetchPackagedCircuit(circuitName, manifest), circuitName)

  log(`proving ${circuitName} ...`)
  const proof = await circuit.prove(inputs as any, {
    recursive: true,
    useCli: true,
    circuitName,
  })

  assert(!!proof, `${circuitName} proof defined`)

  const vkey = (await circuit.getVerificationKey({ evm: false })).vkeyFields
  const vkeyHash = `0x${(await poseidon2HashAsync(vkey.map((x) => BigInt(x)))).toString(16).padStart(64, "0")}`

  log(`${circuitName}: proof=${proof.proof.length} fields, publicInputs=${proof.publicInputs.length}, vk=${vkey.length} fields, vkHash=${vkeyHash}`)
  assert(vkeyHash === manifest.circuits[circuitName].hash, `${circuitName} vk hash == the manifest's`)
  return { circuit, proof, vkey, vkeyHash }
}

type DisclosureStage = {
  name: string
  subproof: Subproof
  extras: Record<string, unknown>
}

// 4th subproof: the parameterised disclosure stage.
async function proveDisclosureStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
): Promise<DisclosureStage> {
  const name = "disclose_bytes"

  const discloseQuery: Query = {
    issuing_country: { disclose: true },
    nationality: { disclose: true },
    document_type: { disclose: true },
    document_number: { disclose: true },
    fullname: { disclose: true },
    birthdate: { disclose: true },
    expiry_date: { disclose: true },
    gender: { disclose: true },
  }

  const discloseInputs = await getDiscloseCircuitInputs(
    helper.passport as any,
    discloseQuery,
    INTEGRITY_TO_DISCLOSURE_SALTS,
    0n,
    0n,
    0n,
    nowTimestamp,
  )
  assert(!!discloseInputs, "disclose inputs generated")

  const discloseMask: number[] = discloseInputs!.disclose_mask
  const disclosedBytes: number[] = getDisclosedBytesFromMrzAndMask(
    (helper.passport as any).mrz,
    discloseMask,
  )
  assert(discloseMask.length === 90, `disclose_mask length == 90 (got ${discloseMask.length})`)
  assert(disclosedBytes.length === 90, `disclosedBytes length == 90 (got ${disclosedBytes.length})`)

  const discloseR = await proveSubproof(name, discloseInputs, manifest)
  const paramCommitment = getParameterCommitmentFromDisclosureProof(discloseR.proof)

  // Cross-stack check: the mask/bytes we emit must reproduce the proof's commitment.
  const recomputed = await getDiscloseParameterCommitment(discloseMask, disclosedBytes)
  assert(recomputed === paramCommitment, "emitted mask/bytes reproduce the disclose param commitment")

  const commitmentIn = getCommitmentInFromDisclosureProof(discloseR.proof)
  assert(commitmentIn === integrityToDisclosureCommitment, "disclose commitment_in == integrity commitment_out")

  await discloseR.circuit.destroy()

  return {
    name,
    subproof: {
      proof: discloseR.proof.proof,
      publicInputs: discloseR.proof.publicInputs,
      vkey: discloseR.vkey,
      vkeyHash: discloseR.vkeyHash,
      paramCommitment,
    },
    extras: {
      discloseParamCommitment: hex(paramCommitment),
      discloseMask,
      disclosedBytes,
    },
  }
}

// 4th subproof, age variant: an 18+ compare_age check instead of a byte disclosure.
async function proveAgeStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
): Promise<DisclosureStage> {
  const name = "compare_age"

  const ageQuery: Query = { age: { gte: AGE_MIN } }
  const ageInputs = await getAgeCircuitInputs(
    helper.passport as any,
    ageQuery,
    INTEGRITY_TO_DISCLOSURE_SALTS,
    0n,
    SERVICE_SCOPE_HASH,
    SERVICE_SUBSCOPE_HASH,
    nowTimestamp,
  )
  assert(!!ageInputs, "age inputs generated")

  const minAge = Number(ageInputs.min_age_required)
  const maxAge = Number(ageInputs.max_age_required)
  assert(minAge === AGE_MIN, `min_age_required == ${AGE_MIN} (got ${minAge})`)
  assert(maxAge === AGE_MAX, `max_age_required == ${AGE_MAX} (got ${maxAge})`)

  const ageR = await proveSubproof(name, ageInputs, manifest)
  const paramCommitment = getParameterCommitmentFromDisclosureProof(ageR.proof)

  const recomputed = await getAgeParameterCommitment(minAge, maxAge)
  assert(recomputed === paramCommitment, "emitted min/max age reproduce the age param commitment")

  const commitmentIn = getCommitmentInFromDisclosureProof(ageR.proof)
  assert(commitmentIn === integrityToDisclosureCommitment, "age commitment_in == integrity commitment_out")

  await ageR.circuit.destroy()

  return {
    name,
    subproof: {
      proof: ageR.proof.proof,
      publicInputs: ageR.proof.publicInputs,
      vkey: ageR.vkey,
      vkeyHash: ageR.vkeyHash,
      paramCommitment,
    },
    extras: {
      ageParamCommitment: hex(paramCommitment),
      ageMinAge: minAge,
      ageMaxAge: maxAge,
    },
  }
}

// Binds the proof to BIND_ADDRESS on the chain BIND_CHAIN_ID, so an app's
// bind_user_address(user) accepts it there instead of trusting the capsule bearer.
async function proveBindStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
  salting?: Salting,
): Promise<DisclosureStage> {
  const name = "bind"

  const bindQuery: Query = { bind: { user_address: BIND_ADDRESS } }
  const bindInputs = await getBindCircuitInputs(
    helper.passport as any,
    bindQuery,
    INTEGRITY_TO_DISCLOSURE_SALTS,
    salting?.nullifierSecret ?? 0n,
    SERVICE_SCOPE_HASH,
    SERVICE_SUBSCOPE_HASH,
    nowTimestamp,
    salting?.oprfProof,
  )
  assert(!!bindInputs, "bind inputs generated")

  // The circuits submodule's @zkpassport/utils has no name for a local Aztec network, so the
  // chain id entry is written here, as formatBoundData writes one for a named chain.
  const chainIdBytes = minimalBytesBE(BIND_CHAIN_ID)
  const boundData = [
    ...formatBoundData({ user_address: BIND_ADDRESS }),
    2, // CHAIN_ID
    0,
    chainIdBytes.length,
    ...chainIdBytes,
  ]
  bindInputs.data = [...boundData, ...Array(509 - boundData.length).fill(0)]

  const bindR = await proveSubproof(name, bindInputs, manifest)
  const paramCommitment = getParameterCommitmentFromDisclosureProof(bindR.proof)

  const recomputed = await getBindParameterCommitment(boundData)
  assert(recomputed === paramCommitment, "the bound data reproduces the bind param commitment")

  const commitmentIn = getCommitmentInFromDisclosureProof(bindR.proof)
  assert(commitmentIn === integrityToDisclosureCommitment, "bind commitment_in == integrity commitment_out")

  await bindR.circuit.destroy()

  return {
    name,
    subproof: {
      proof: bindR.proof.proof,
      publicInputs: bindR.proof.publicInputs,
      vkey: bindR.vkey,
      vkeyHash: bindR.vkeyHash,
      paramCommitment,
    },
    extras: {
      bindParamCommitment: hex(paramCommitment),
      bindAddress: BIND_ADDRESS,
      bindChainId: BIND_CHAIN_ID,
    },
  }
}

// The bytes of a number, big-endian, with no leading zero bytes, as formatBoundData writes a chain id
function minimalBytesBE(value: number): number[] {
  const digits = value.toString(16)
  return Array.from(Buffer.from(digits.length % 2 ? "0" + digits : digits, "hex"))
}

// What a subproof needs to carry a salted unique identifier: the OPRF output, which salts it, the
// proof of that output, and the hash of the OPRF key it was made under
type Salting = { nullifierSecret: bigint; oprfProof: OPRFProof; oprfPkHash: bigint }

// Evaluates the passport's private nullifier under the test OPRF key, as the circuits repo's own
// fixture script does
async function computeOprfProof(helper: TestHelper): Promise<Salting> {
  const passport: any = helper.passport
  // The ID data as getIDDataInputs in @zkpassport/utils reads it
  const dg1 = passport.dataGroups.find((dg: any) => dg.groupNumber === 1)
  const eContent = passport.sod.encapContentInfo.eContent.bytes.toNumberArray()
  const privateNullifier = await calculatePrivateNullifier(
    Binary.from(rightPadArrayWithZeros(dg1?.value ?? [], DG1_INPUT_SIZE)),
    Binary.from(rightPadArrayWithZeros(eContent, E_CONTENT_INPUT_SIZE)),
    Binary.from(processSodSignature(passport.sod.signerInfo.signature.toNumberArray(), passport)),
  )

  // The circuits check that the OPRF output is the nullifier secret
  const { oprfProof, oprfOutput, publicKey } = await evaluateOPRF(
    privateNullifier.toBigInt(),
    0n,
    {} as any,
    { mock: { secretKey: OPRF_TEST_SECRET_KEY } },
  )
  return { nullifierSecret: oprfOutput, oprfProof, oprfPkHash: await hashOprfPublicKey(publicKey) }
}

// Proves a disclosure subproof that continues the integrity proof's commitment chain and commits to
// `expectedCommitment`
async function proveCommittedSubproof(
  name: string,
  inputs: unknown,
  expectedCommitment: bigint,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
): Promise<Subproof> {
  const r = await proveSubproof(name, inputs, manifest)
  await r.circuit.destroy()

  const paramCommitment = getParameterCommitmentFromDisclosureProof(r.proof)
  assert(paramCommitment === expectedCommitment, `${name} param commitment == the one its parameters give`)
  assert(
    getCommitmentInFromDisclosureProof(r.proof) === integrityToDisclosureCommitment,
    `${name} commitment_in == integrity commitment_out`,
  )
  return {
    proof: r.proof.proof,
    publicInputs: r.proof.publicInputs,
    vkey: r.vkey,
    vkeyHash: r.vkeyHash,
    paramCommitment,
  }
}

// A disclosure subproof's unique identifier outputs: [nullifier type, scoped nullifier, OPRF key
// hash], the 6th to 8th of its public inputs
const uniqueIdentifierOutputs = (subproof: Subproof) =>
  subproof.publicInputs.slice(5, 8).map(BigInt)

// The face match carries no unique identifier, since its circuit takes no OPRF proof and so can't
// salt one: it is proved with the private nullifier hidden, and the outer proof accepts it beside
// the subproofs that carry the salted one.
async function proveFaceMatchStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
): Promise<DisclosureStage> {
  const name = "facematch_ios"

  const inputs = await getFacematchCircuitInputs(
    helper.passport as any,
    { facematch: { mode: "strict" } },
    INTEGRITY_TO_DISCLOSURE_SALTS,
    0n,
    SERVICE_SCOPE_HASH,
    SERVICE_SUBSCOPE_HASH,
    nowTimestamp,
    true, // hides the private nullifier
  )
  assert(!!inputs, "face match inputs generated")

  const appId = FACE_MATCH_ATTESTATION.app_id
  assert(appId.indexOf(0) > 0, "the attestation's app id is zero-padded")
  const params = {
    rootKeyLeaf: await packLeBytesAndHashPoseidon2(
      Uint8Array.from([ATTESTATION_KEY_TYPE_APPLE, ...FACE_MATCH_ATTESTATION.root_key]),
    ),
    environment: BigInt(FACE_MATCH_ATTESTATION.environment),
    appIdHash: await packLeBytesAndHashPoseidon2(Uint8Array.from(appId.slice(0, appId.indexOf(0)))),
    // An iOS face match has no integrity key and no revocation root
    integrityAnchor: 0n,
    mode: BigInt(FACE_MATCH_ATTESTATION.facematch_mode),
    revocationRoot: 0n,
  }
  assert(params.environment === 1n && params.mode === 2n, "the face match is strict, made in production")

  const subproof = await proveCommittedSubproof(
    name,
    { ...inputs, ...FACE_MATCH_ATTESTATION },
    await calculateFacematchParamCommitment(params),
    integrityToDisclosureCommitment,
    manifest,
  )
  const [nullifierType, scopedNullifier, oprfPkHash] = uniqueIdentifierOutputs(subproof)
  log(`${name}: nullifier type ${nullifierType}, scoped nullifier ${scopedNullifier}, OPRF key hash ${oprfPkHash}`)
  assert(
    nullifierType === NULLIFIER_TYPE_NONE && scopedNullifier === 0n && oprfPkHash === 0n,
    "the face match carries no unique identifier",
  )

  return {
    name,
    subproof,
    extras: {
      faceMatchParamCommitment: hex(subproof.paramCommitment!),
      // The SDK's FacematchCommittedInputs, which assembleFacematchCapsule takes
      faceMatch: {
        rootKeyLeaf: hex(params.rootKeyLeaf),
        environment: "production",
        appIdHash: hex(params.appIdHash),
        integrityPubkeyHash: hex(params.integrityAnchor),
        mode: "strict",
        revocationRoot: hex(params.revocationRoot),
      },
    },
  }
}

async function proveSanctionsStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
  salting: Salting,
): Promise<DisclosureStage> {
  const name = "exclusion_check_sanctions"

  // Builds the sanctions tree from the list sanctions.zkpassport.id publishes now
  const inputs = await getSanctionsExclusionCheckCircuitInputs(
    helper.passport as any,
    true, // strict
    INTEGRITY_TO_DISCLOSURE_SALTS,
    salting.nullifierSecret,
    SERVICE_SCOPE_HASH,
    SERVICE_SUBSCOPE_HASH,
    nowTimestamp,
    salting.oprfProof,
  )
  assert(!!inputs, "sanctions inputs generated")
  const root = hex(BigInt(inputs.root))

  const subproof = await proveCommittedSubproof(
    name,
    inputs,
    await getSanctionsParameterCommitment(root, true),
    integrityToDisclosureCommitment,
    manifest,
  )
  return {
    name,
    subproof,
    extras: {
      sanctionsParamCommitment: hex(subproof.paramCommitment!),
      sanctionsRoot: root,
      sanctionsStrict: true,
    },
  }
}

async function proveNationalityExclusionStage(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
  salting: Salting,
): Promise<DisclosureStage> {
  const name = "exclusion_check_nationality"

  const inputs = await getNationalityExclusionCircuitInputs(
    helper.passport as any,
    { nationality: { out: EXCLUDED_NATIONALITIES } },
    INTEGRITY_TO_DISCLOSURE_SALTS,
    salting.nullifierSecret,
    SERVICE_SCOPE_HASH,
    SERVICE_SUBSCOPE_HASH,
    nowTimestamp,
    salting.oprfProof,
  )
  assert(!!inputs, "nationality exclusion inputs generated")

  const subproof = await proveCommittedSubproof(
    name,
    inputs,
    await getCountryParameterCommitment(ProofType.NATIONALITY_EXCLUSION, EXCLUDED_NATIONALITIES, true),
    integrityToDisclosureCommitment,
    manifest,
  )
  return {
    name,
    subproof,
    extras: {
      nationalityExclusionParamCommitment: hex(subproof.paramCommitment!),
      excludedNationalities: EXCLUDED_NATIONALITIES,
    },
  }
}

// The sanctions_facematch kind's subproofs: the face match, then those that carry the salted unique
// identifier
async function proveSanctionsFacematchStages(
  helper: TestHelper,
  integrityToDisclosureCommitment: bigint,
  manifest: CircuitManifest,
  salting: Salting,
): Promise<DisclosureStage[]> {
  const faceMatch = await proveFaceMatchStage(helper, integrityToDisclosureCommitment, manifest)
  const salted = [
    await proveSanctionsStage(helper, integrityToDisclosureCommitment, manifest, salting),
    await proveNationalityExclusionStage(helper, integrityToDisclosureCommitment, manifest, salting),
    await proveBindStage(helper, integrityToDisclosureCommitment, manifest, salting),
  ]

  const [, scopedNullifier] = uniqueIdentifierOutputs(salted[0].subproof)
  assert(scopedNullifier !== 0n, "the salted subproofs carry a unique identifier")
  for (const stage of salted) {
    assert(
      uniqueIdentifierOutputs(stage.subproof).join() ===
        [NULLIFIER_TYPE_SALTED, scopedNullifier, salting.oprfPkHash].join(),
      `${stage.name} carries the salted unique identifier under the test OPRF key`,
    )
  }
  return [faceMatch, ...salted]
}

async function main() {
  const bbVersion = execSync("bb --version").toString().trim().split("\n").pop()
  log(`bb on PATH: ${bbVersion}, FIXTURE_KIND=${FIXTURE_KIND}, circuits ${CIRCUIT_VERSION}`)

  const manifest = await fetchCircuitManifest()

  // ---- Passport + certificate setup (verbatim from outer.test.ts beforeEach) ----
  const helper = new TestHelper()
  const packagedCerts: PackagedCertificatesFile = {
    version: 1,
    timestamp: 0,
    root: "",
    certificates: [],
    masterlists: [],
    revocations: [],
  }

  // Johnny Silverhand's MRZ
  const mrz =
    "P<AUSSILVERHAND<<JOHNNY<<<<<<<<<<<<<<<<<<<<<PA1234567_AUS881112_M600101_<CYBERCITY<<<<\0\0"
  const dg1 = Binary.fromHex("615B5F1F58").concat(Binary.from(mrz))
  const dscKeypair = await loadKeypairFromFile(DSC_KEYPAIR_PATH)
  const { cscPem, dsc, dscKeys } = await generateSigningCertificates({
    cscSigningHashAlgorithm: "SHA-512",
    cscKeyType: "RSA",
    cscKeySize: 4096,
    dscSigningHashAlgorithm: "SHA-256",
    dscKeyType: "RSA",
    dscKeySize: 2048,
    dscKeypair,
  })

  const { sod } = await generateSod(dg1, [dsc], "SHA-256", new AlgorithmIdentifier({
    algorithm: id_sha256WithRSAEncryption,
  }))

  const { sod: signedSod } = await signSod(sod, dscKeys, "SHA-256")

  packagedCerts.certificates.push(await convertPemToPackagedCertificateV1(cscPem))
  packagedCerts.timestamp = Math.floor(Date.UTC(2026, 0, 1) / 1000)
  packagedCerts.root = await calculatePackagedCertificatesRoot(packagedCerts)

  const contentInfoWrappedSod = serializeAsn(wrapSodInContentInfo(signedSod))

  await helper.loadPassport(dg1, Binary.from(contentInfoWrappedSod))
  helper.setCertificates(packagedCerts)

  // ---- Subproof chain: DSC -> ID data -> integrity -> <disclosure> ----
  const subproofs: Map<number, Subproof> = new Map()

  const dscName = `sig_check_dsc_tbs_${MAX_TBS_LENGTH}_rsa_pkcs_4096_sha512`
  const dscInputs = await helper.generateCircuitInputs("dsc")
  const dscR = await proveSubproof(dscName, dscInputs, manifest)
  assert(dscR.proof.publicInputs.length === 2, "dsc publicInputs length == 2")

  const certificateRegistryRoot = getMerkleRootFromDSCProof(dscR.proof)
  const cscToDscCommitment = getCommitmentFromDSCProof(dscR.proof)
  subproofs.set(0, { proof: dscR.proof.proof, publicInputs: dscR.proof.publicInputs, vkey: dscR.vkey, vkeyHash: dscR.vkeyHash })
  await dscR.circuit.destroy()

  const idName = `sig_check_id_data_tbs_${MAX_TBS_LENGTH}_rsa_pkcs_2048_sha256`
  const idInputs = await helper.generateCircuitInputs("id")
  const idR = await proveSubproof(idName, idInputs, manifest)
  const idDataCommitmentIn = getCommitmentInFromIDDataProof(idR.proof)
  const dscToIdDataCommitment = getCommitmentOutFromIDDataProof(idR.proof)
  assert(idDataCommitmentIn === cscToDscCommitment, "id commitment_in == dsc commitment_out")
  subproofs.set(1, { proof: idR.proof.proof, publicInputs: idR.proof.publicInputs, vkey: idR.vkey, vkeyHash: idR.vkeyHash })
  await idR.circuit.destroy()

  const integrityName = "data_check_integrity_sa_sha256_dg_sha256"
  const integrityInputs = await helper.generateCircuitInputs("integrity", nowTimestamp)
  const integrityR = await proveSubproof(integrityName, integrityInputs, manifest)
  // [comm_in, comm_out, verification_method]. The utils the submodule pins predate the
  // verification method and read comm_in and comm_out from the end, so they're read directly.
  assert(integrityR.proof.publicInputs.length === 3, "integrity publicInputs length == 3")
  const [integrityCommitmentIn, integrityToDisclosureCommitment, verificationMethod] =
    integrityR.proof.publicInputs.map(BigInt)
  assert(integrityCommitmentIn === dscToIdDataCommitment, "integrity commitment_in == id commitment_out")
  assert(
    verificationMethod === VERIFICATION_METHOD_ICAO_CHIP,
    `integrity verification_method == ${VERIFICATION_METHOD_ICAO_CHIP} (got ${verificationMethod})`,
  )
  subproofs.set(2, { proof: integrityR.proof.proof, publicInputs: integrityR.proof.publicInputs, vkey: integrityR.vkey, vkeyHash: integrityR.vkeyHash })
  await integrityR.circuit.destroy()

  const salting = SALTED ? await computeOprfProof(helper) : undefined
  const stages: DisclosureStage[] =
    FIXTURE_KIND === "sanctions_facematch"
      ? await proveSanctionsFacematchStages(helper, integrityToDisclosureCommitment, manifest, salting!)
      : FIXTURE_KIND === "age"
        ? [
            await proveAgeStage(helper, integrityToDisclosureCommitment, manifest),
            await proveBindStage(helper, integrityToDisclosureCommitment, manifest),
          ]
        : [await proveDisclosureStage(helper, integrityToDisclosureCommitment, manifest)]
  stages.forEach((stage, i) => subproofs.set(3 + i, stage.subproof))

  const outerCount = subproofs.size
  const outerName = `outer_count_${outerCount}`

  // ---- Membership proofs in the release's circuit registry tree ----
  const mps: { root: string; index: number; path: string[] }[] = []
  for (const subproof of subproofs.values()) {
    mps.push(await getCircuitMerkleProof(subproof.vkeyHash, manifest))
  }
  assert(BigInt(mps[0].root) === BigInt(manifest.root), `the manifest's circuits hash to its root ${manifest.root} (got ${mps[0].root})`)
  log(`circuit registry root of ${CIRCUIT_VERSION}: ${manifest.root}`)

  // ---- Outer proof ----
  const outerCircuitInputs = await getOuterCircuitInputs(
    { ...toSubproofInput(subproofs.get(0)!, mps[0]) },
    { ...toSubproofInput(subproofs.get(1)!, mps[1]) },
    { ...toSubproofInput(subproofs.get(2)!, mps[2]) },
    stages.map((stage, i) => ({ ...toSubproofInput(stage.subproof, mps[3 + i]) })),
    manifest.root,
  )
  // The outer circuit also takes the integrity proof's verification method, which these utils
  // don't fill in, and the hash of the OPRF key a salted unique identifier was made under, set as
  // the circuits repo's own fixture script sets it
  const outerInputs = {
    ...outerCircuitInputs,
    ...(salting ? { oprf_pk_hash: hex(salting.oprfPkHash) } : {}),
    verification_method: integrityR.proof.publicInputs[2],
  }

  const outerPackaged = await fetchPackagedCircuit(outerName, manifest)
  const outerCircuit = new Circuit(outerPackaged, outerName)
  log(`proving ${outerName} ...`)

  const outerProof = await outerCircuit.prove(outerInputs, {
    useCli: true,
    circuitName: outerName,
    recursive: true,
  })
  const outerVkey = (await outerCircuit.getVerificationKey({ evm: false })).vkeyFields
  const outerVkeyHashPoseidon = `0x${(await poseidon2HashAsync(outerVkey.map((x) => BigInt(x)))).toString(16).padStart(64, "0")}`
  await outerCircuit.destroy()

  // bb's own vk_hash for the outer circuit (this is what verify_proof_with_type checks against)
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "outer-vk-"))
  fs.writeFileSync(path.join(tmp, "circuit.json"), JSON.stringify(outerPackaged))
  execSync(`bb write_vk -t noir-recursive -b ${path.join(tmp, "circuit.json")} -o ${tmp}`)
  const outerVkeyHashBB = `0x${fs.readFileSync(path.join(tmp, "vk_hash")).toString("hex")}`
  fs.rmSync(tmp, { recursive: true, force: true })

  log(`outer proof: ${outerProof.proof.length} fields, publicInputs: ${outerProof.publicInputs.length}`)
  log(`outer vk: ${outerVkey.length} fields, poseidon2(vk)=${outerVkeyHashPoseidon}, bb vk_hash=${outerVkeyHashBB}`)
  assert(outerVkeyHashPoseidon === manifest.circuits[outerName].hash, `${outerName} vk hash == the manifest's`)

  // The outer proof's public inputs are [certRoot, circuitRoot, currentDate, scope, subscope,
  // paramCommitments..., nullifierType, scopedNullifier, oprfPkHash, verificationMethod] -- one
  // commitment slot per disclosure subproof, starting at slot 5. The prover does not fix the slot
  // order, so compare as a set.
  const outerPublicInputs = outerProof.publicInputs.map(BigInt)
  const expectedParams = new Set(stages.map((stage) => stage.subproof.paramCommitment!))
  const proofParams = new Set(outerPublicInputs.slice(5, 5 + expectedParams.size))
  assert(
    expectedParams.size === stages.length &&
      proofParams.size === expectedParams.size &&
      [...expectedParams].every((c) => proofParams.has(c)),
    "outer param commitment slots == the disclosure subproofs' param commitments",
  )
  assert(
    outerPublicInputs.length === outerCount + 6,
    `outer publicInputs length == ${outerCount + 6} (got ${outerPublicInputs.length})`,
  )
  assert(
    outerPublicInputs[outerCount + 5] === VERIFICATION_METHOD_ICAO_CHIP,
    "the outer proof's last public input is the ICAO chip verification method",
  )
  const [nullifierType, scopedNullifier, oprfPkHash] = outerPublicInputs.slice(outerCount + 2, outerCount + 5)
  if (salting) {
    assert(
      outerPublicInputs[3] === SERVICE_SCOPE_HASH && outerPublicInputs[4] === SERVICE_SUBSCOPE_HASH,
      `the outer proof is made for ${SERVICE_DOMAIN} and the scope ${SERVICE_SCOPE}`,
    )
    assert(nullifierType === NULLIFIER_TYPE_SALTED, `the outer nullifier type is salted (got ${nullifierType})`)
    assert(scopedNullifier !== 0n, "the outer proof carries a unique identifier")
    assert(oprfPkHash === salting.oprfPkHash, "the outer OPRF key hash is the test key's")
  }

  const fixture = {
    generator: "test-harness/generate-proof-fixtures.ts (zkpassport-aztec)",
    kind: FIXTURE_KIND,
    ...(SALTED
      ? { disclosureCircuits: stages.map((stage) => stage.name) }
      : { disclosureCircuit: stages[0].name }),
    bbVersion,
    // cwd is the circuits submodule (set by generate-proof-fixtures.sh), so this records the
    // circuits commit the proof was built from; fixture-conformance.test.ts holds it to the pin.
    circuitsCommit: execSync("git rev-parse HEAD").toString().trim(),
    circuitVersion: CIRCUIT_VERSION,
    // The version as the registry keys vks and the proof capsule carries it
    circuitVersionPacked: circuitVersionToBytes32(CIRCUIT_VERSION),
    circuit: outerName,
    nowTimestamp,
    certificateRegistryRoot: hex(certificateRegistryRoot),
    circuitRegistryRoot: manifest.root,
    ...(SALTED
      ? {
          serviceDomain: SERVICE_DOMAIN,
          serviceScope: SERVICE_SCOPE,
          oprfPkHash: hex(oprfPkHash),
          scopedNullifier: hex(scopedNullifier),
        }
      : { paramCommitment: hex(stages[0].subproof.paramCommitment!) }),
    ...Object.assign({}, ...stages.map((stage) => stage.extras)),
    vkeyFields: outerVkey,
    vkeyHashPoseidon2: outerVkeyHashPoseidon,
    vkeyHashBB: outerVkeyHashBB,
    proof: outerProof.proof,
    publicInputs: outerProof.publicInputs,
  }
  fs.mkdirSync(path.dirname(FIXTURE_OUT), { recursive: true })
  fs.writeFileSync(FIXTURE_OUT, JSON.stringify(fixture, null, 2))
  log(`fixture written to ${FIXTURE_OUT}`)

  // The age fixture also becomes the Noir-side source of truth for consumers' TXE tests
  // (the disclose fixture is consumed by test-recursive-verification.sh straight from the JSON).
  if (FIXTURE_KIND === "age") {
    const proofNr = new URL(
      "../noir/core/src/fixtures/proof.nr",
      import.meta.url,
    ).pathname
    emitProofGlobals(fixture, proofNr)
    log(`proof globals written to ${proofNr} -- run aztec-nargo fmt over noir/`)
  }
}

function toSubproofInput(
  s: Subproof,
  mp: { root: string; index: number; path: string[] },
) {
  return {
    proof: s.proof,
    publicInputs: s.publicInputs,
    vkey: s.vkey,
    keyHash: s.vkeyHash,
    treeHashPath: mp.path,
    treeIndex: mp.index.toString(),
  }
}

// Emits core/src/fixtures/proof.nr, replacing it wholesale.
function emitProofGlobals(
  fx: {
    circuit: string
    circuitVersion: string
    circuitVersionPacked: string
    vkeyFields: string[]
    proof: string[]
    publicInputs: string[]
    certificateRegistryRoot: string
    circuitRegistryRoot: string
    vkeyHashBB: string
    nowTimestamp: number
    bindAddress?: string
    bindChainId?: number
  },
  outPath: string,
) {
  // The proof capsule's layout: vk ‖ proof ‖ public inputs ‖ circuit version
  const blob = [...fx.vkeyFields, ...fx.proof, ...fx.publicInputs, fx.circuitVersionPacked]

  const arr = (name: string, values: string[]) =>
    `pub global ${name}: [Field; ${values.length}] = [\n    ${values.join(",\n    ")},\n];\n`

  fs.writeFileSync(
    outPath,
    `//! Proof-fixture globals: a real ${fx.circuit} proof capsule (vk ‖ proof ‖ public inputs ‖\n` +
      `//! circuit version, circuits ${fx.circuitVersion}) plus the registry roots, vk hash,\n` +
      "//! timestamp, and bound address and chain it was produced under, for\n" +
      "//! consumers' TXE tests. Source of truth on the Noir side; fixture-conformance.test.ts\n" +
      "//! checks the checked-in age fixture JSON agrees. Regenerated by\n" +
      "//! test-harness/generate-proof-fixtures.sh on a capture.\n" +
      arr("AGE_FIXTURE_BLOB", blob) +
      `pub global AGE_FIXTURE_CERT_ROOT: Field = ${fx.certificateRegistryRoot};\n` +
      `pub global AGE_FIXTURE_CIRCUIT_ROOT: Field = ${fx.circuitRegistryRoot};\n` +
      `pub global AGE_FIXTURE_VK_HASH: Field = ${fx.vkeyHashBB};\n` +
      `pub global AGE_FIXTURE_CIRCUIT_VERSION: Field = ${fx.circuitVersionPacked};\n` +
      `pub global AGE_FIXTURE_CURRENT_DATE: u64 = ${fx.nowTimestamp};\n` +
      `pub global AGE_FIXTURE_BIND_ADDRESS: Field = ${fx.bindAddress};\n` +
      `pub global AGE_FIXTURE_BIND_CHAIN_ID: Field = ${fx.bindChainId};\n`,
  )
}

main().then(
  () => process.exit(0),
  (err) => {
    console.error(err)
    process.exit(1)
  },
)
