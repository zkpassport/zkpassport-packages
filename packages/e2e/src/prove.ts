import { createHash } from "node:crypto"
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js"
import type { RegistryClient } from "@zkpassport/registry"
import {
  AsyncOrderedMT,
  extractTBS,
  formatAddressCommittedInputs,
  getAadhaarAddressCircuitInputs,
  getAadhaarCircuitInputs,
  getAadhaarOuterCircuitInputs,
  getAadhaarOuterCircuitName,
  getAgeCircuitInputs,
  getAttestedOuterCircuitInputs,
  getAttestedOuterCircuitName,
  getBindCircuitInputs,
  getBitSize,
  getChipAddressCircuitInputs,
  getCscaForPassportAsync,
  getDiscloseCircuitInputs,
  getDSCCircuitInputs,
  getDisclosureCircuitName,
  getDSCSignatureAlgorithmHashAlgorithm,
  getECDSAInfo,
  getFacematchCircuitInputs,
  getIDDataCircuitInputs,
  getIntegrityCheckCircuitInputs,
  getNumberOfPublicInputs,
  getOprfAuthCircuitInputs,
  getOuterCircuitInputs,
  getOuterCircuitName,
  getOuterCircuitProof,
  getProofData,
  getRSAInfo,
  getSanctionsExclusionCheckCircuitInputs,
  getServiceScopeHash,
  getSignedAddressParameters,
  getServiceSubscopeHash,
  getSodSignatureAlgorithmHashAlgorithm,
  getSodSignatureAlgorithmType,
  getTBSMaxLen,
  isAadhaarPassport,
  isChiplessPassport,
  poseidon2,
  randomBlindingFactor,
  SanctionsBuilder,
  TargetExistsError,
  type OuterCircuitProof,
  type PackagedCertificate,
  type PackagedCertificatesFile,
  type PackagedCircuit,
  type PassportViewModel,
  type ProofResult,
  type Query,
  type QueryResult,
  parseDocumentType,
  processSodSignature,
  VerificationMethod,
} from "@zkpassport/utils"
import {
  getAttestedAddressStep,
  getAttestedIdStep,
  getFacematchStep,
  DEVICES,
  type Platform,
  type SelfDeclaredAddress,
} from "./device-attestation"

const SALT = BigInt("0x" + "11".repeat(31))

/**
 * Proofs by circuit and inputs. Test files run in one process, so a subproof whose inputs repeat
 * across files, like a passport's DSC proof, is proved once.
 */
const PROOFS = new Map<string, string>()

// Copied from zkpassport-mobile-app src/lib/circuit-matcher.ts
const APPLE_APP_ATTEST_ROOT_KEY_LEAF =
  "0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b"
const ZKPASSPORT_IOS_APP_ID_HASH =
  "0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b"

type ProofStep = {
  name: string
  inputs: object
  committedInputs?: unknown
  /** The key the app records the committed inputs under, when not the circuit's name */
  committedInputsKey?: string
}

type Prover = {
  prove: (
    bytecode: string,
    witness: Uint8Array,
    options?: { evm?: boolean },
  ) => Promise<{ proof: Uint8Array; publicInputs: string[] }>
  destroy: () => Promise<void>
}

export type ProvingOverrides = {
  /** Packaged certificates to prove against instead of those for the registry's latest root */
  certificates?: PackagedCertificatesFile
  /** The circuits release to prove with instead of the test env's */
  circuitVersion?: string
  /** An address the user typed, which the app proves instead of the ID's own */
  selfDeclaredAddress?: SelfDeclaredAddress
  /** A second ID whose address the app proves, matched to the face on both portraits */
  addressDocument?: PassportViewModel
  /** The phone that attests camera reads, face matches and addresses, an iPhone by default */
  platform?: Platform
}

/** An App Attest attestation of a face match, as the facematch_ios circuit takes it */
export type FacematchAttestation = {
  root_key: number[]
  intermediate_key: number[]
  intermediate_tbs: number[]
  intermediate_sig: number[]
  credential_tbs: number[]
  credential_sig: number[]
  auth_data: number[]
  client_data: number[]
  app_id: number[]
  /** 0 for App Attest's development environment, 1 for production */
  environment: number
  /** 1 for regular, 2 for strict */
  facematch_mode: number
}

/**
 * Prove the DSC, ID data and integrity subproofs, then the disclosure proofs of `query`, which every
 * proof mode starts from
 */
export async function proveSubproofs({
  passport,
  query,
  domain,
  scope,
  circuitVersion,
  registry,
  evm = false,
  overrides = {},
}: {
  passport: PassportViewModel
  query: Query
  domain: string
  scope?: string
  circuitVersion: string
  registry: RegistryClient
  /** Prove the disclosure circuits' EVM variants, as the app does in compressed-evm mode */
  evm?: boolean
  overrides?: ProvingOverrides
}): Promise<{ subproofs: ProofResult[]; queryResult: QueryResult }> {
  const unhandled = Object.keys(query).filter(
    (field) =>
      ![
        "age",
        "nationality",
        "document_type",
        "sanctions",
        "bind",
        "facematch",
        "address",
      ].includes(field),
  )
  if (
    unhandled.length > 0 ||
    (query.age && !query.age.gte) ||
    (query.nationality && !query.nationality.disclose) ||
    (query.document_type && !query.document_type.disclose)
  ) {
    throw new Error(
      `Only age.gte, nationality.disclose, document_type.disclose, sanctions, bind, facematch and address are handled, got ${JSON.stringify(query)}`,
    )
  }

  const manifest = await registry.getCircuitManifest(undefined, { version: circuitVersion })
  const salts = getIntegrityToDisclosureSalts(SALT)
  const disclosureArgs = [
    salts,
    0n,
    getServiceScopeHash(domain),
    getServiceSubscopeHash(scope as string),
    Math.floor(Date.now() / 1000),
  ] as const

  // A camera-read ID's attested ID proof stands in for a chip's DSC, ID data and integrity proofs
  const platform = overrides.platform ?? "ios"
  const getCertificates = async () => overrides.certificates ?? (await registry.getCertificates())
  const steps: ProofStep[] = isAadhaarPassport(passport)
    ? [
        {
          name: "aadhaar_id",
          inputs: await getAadhaarCircuitInputs(passport, salts, await getCertificates()),
        },
      ]
    : isChiplessPassport(passport)
      ? [await getAttestedIdStep(passport, salts, platform)]
      : await getChipBaseSteps(passport, salts, await getCertificates())
  const baseStepCount = steps.length

  // Committed inputs as the app's DisclosureProofService records them
  if (query.age) {
    const inputs = required(
      await getAgeCircuitInputs(passport, query, ...disclosureArgs),
      "compare_age",
    )
    steps.push({
      name: getDisclosureCircuitName("compare_age", { evm }),
      inputs,
      committedInputs: { minAge: inputs.min_age_required, maxAge: inputs.max_age_required },
    })
  }
  if (query.nationality) {
    const inputs = required(
      await getDiscloseCircuitInputs(passport, query, ...disclosureArgs),
      "disclose_bytes",
    )
    const dg1 = inputs.salted_dg1.value as number[]
    steps.push({
      name: getDisclosureCircuitName("disclose_bytes", { evm }),
      inputs,
      committedInputs: {
        disclosedBytes: dg1.slice(5).map((byte, index) => byte * inputs.disclose_mask[index]),
        discloseMask: inputs.disclose_mask,
      },
    })
  }
  if (query.sanctions) {
    const inputs = required(
      await getSanctionsExclusionCheckCircuitInputs(
        passport,
        query.sanctions.strict ?? false,
        ...disclosureArgs,
        undefined,
        await getSanctionsBuilder(registry),
      ).catch(toSanctionsCheckFailed),
      "exclusion_check_sanctions",
    )
    steps.push({
      name: getDisclosureCircuitName("exclusion_check_sanctions", { evm }),
      inputs,
      committedInputs: { rootHash: inputs.root, isStrict: !!inputs.is_strict },
    })
  }
  if (query.bind) {
    steps.push({
      name: getDisclosureCircuitName("bind", { evm }),
      inputs: required(await getBindCircuitInputs(passport, query, ...disclosureArgs), "bind"),
      committedInputs: { data: query.bind },
    })
  }
  const answersWithoutNullifier = steps.length === baseStepCount
  // Anyone with a copy of an Aadhaar QR code could prove with it, so the app always adds a strict
  // face match to an Aadhaar's proofs
  if (query.facematch || isAadhaarPassport(passport)) {
    const facematchQuery = query.facematch
      ? query
      : { ...query, facematch: { mode: "strict" as const } }
    steps.push(await getFacematchStep(passport, facematchQuery, platform, ...disclosureArgs))
  }
  const [, , scopeHash, subscopeHash, currentDate] = disclosureArgs
  if (query.address && (overrides.selfDeclaredAddress || overrides.addressDocument)) {
    steps.push(
      await getAttestedAddressStep(
        passport,
        query,
        platform,
        { selfDeclared: overrides.selfDeclaredAddress, addressDocument: overrides.addressDocument },
        salts,
        scopeHash,
        subscopeHash,
        currentDate,
      ),
    )
  } else if (
    query.address &&
    passport.address?.verificationMethod === VerificationMethod.ICAO_CHIP
  ) {
    const inputs = await getChipAddressCircuitInputs(
      passport,
      query,
      salts,
      scopeHash,
      subscopeHash,
      currentDate,
    )
    steps.push({
      name: getChipAddressCircuitName(passport, { evm }),
      inputs,
      committedInputs: {
        bytes: Array.from(formatAddressCommittedInputs(getSignedAddressParameters(inputs))),
      },
      committedInputsKey: evm ? "address_evm" : "address",
    })
  } else if (
    query.address &&
    passport.address?.verificationMethod === VerificationMethod.UIDAI_AADHAAR
  ) {
    const inputs = await getAadhaarAddressCircuitInputs(
      passport,
      query,
      salts,
      await getCertificates(),
      scopeHash,
      subscopeHash,
      currentDate,
    )
    steps.push({
      name: evm ? "address_aadhaar_evm" : "address_aadhaar",
      inputs,
      committedInputs: {
        bytes: Array.from(formatAddressCommittedInputs(getSignedAddressParameters(inputs))),
      },
      committedInputsKey: evm ? "address_evm" : "address",
    })
  } else if (query.address) {
    steps.push(
      await getAttestedAddressStep(
        passport,
        query,
        platform,
        {},
        salts,
        scopeHash,
        subscopeHash,
        currentDate,
      ),
    )
  }
  // Face match and address proofs carry no nullifier, so a disclosure proof carries the
  // bundle's, as the app adds one when only those answer the request
  if (answersWithoutNullifier && (query.facematch || query.address)) {
    const discloseInputs = required(
      await getDiscloseCircuitInputs(passport, query, ...disclosureArgs),
      "disclose_bytes",
    )
    const dg1 = discloseInputs.salted_dg1.value as number[]
    steps.push({
      name: getDisclosureCircuitName("disclose_bytes", { evm }),
      inputs: discloseInputs,
      committedInputs: {
        disclosedBytes: dg1
          .slice(5)
          .map((byte, index) => byte * discloseInputs.disclose_mask[index]),
        discloseMask: discloseInputs.disclose_mask,
      },
    })
  }

  let prover: Prover | undefined
  const subproofs: ProofResult[] = []
  try {
    for (const [index, step] of steps.entries()) {
      const circuit = await registry.getPackagedCircuit(step.name, manifest)
      prover ??= await startProver(circuit.bb_version)

      subproofs.push({
        proof: await proveCircuit(prover, circuit, step.inputs),
        vkeyHash: circuit.vkey_hash,
        version: manifest.version as ProofResult["version"],
        name: circuit.name,
        index,
        total: steps.length,
        ...(step.committedInputs
          ? { committedInputs: { [step.committedInputsKey ?? circuit.name]: step.committedInputs } }
          : {}),
      } as ProofResult)
    }
  } finally {
    await prover?.destroy()
  }

  return { subproofs, queryResult: getQueryResult(passport, query, overrides) }
}

/**
 * Compress the subproofs into one outer proof, as the app does in compressed modes with its cloud
 * prover
 */
export async function proveOuterProof({
  subproofs,
  circuitVersion,
  registry,
  evm = false,
}: {
  /** The DSC, ID data and integrity proofs, then the disclosure proofs */
  subproofs: ProofResult[]
  circuitVersion: string
  registry: RegistryClient
  /** Prove the EVM outer circuit, for compressed-evm mode */
  evm?: boolean
}): Promise<ProofResult> {
  const manifest = await registry.getCircuitManifest(undefined, { version: circuitVersion })
  const outerCircuitProofs: OuterCircuitProof[] = []
  for (const subproof of subproofs) {
    const circuit = await registry.getPackagedCircuit(subproof.name as string, manifest)
    outerCircuitProofs.push(await getOuterCircuitProof(subproof, circuit, manifest))
  }
  // A camera-read ID's or an Aadhaar's outer circuit takes its one base proof in place of the
  // chip's three
  const attested = subproofs[0].name?.startsWith("attested_id")
  const aadhaar = subproofs[0].name === "aadhaar_id"
  const [dsc, idData, integrity] = outerCircuitProofs
  const disclosures = outerCircuitProofs.slice(attested || aadhaar ? 1 : 3)
  const inputs = attested
    ? getAttestedOuterCircuitInputs(
        dsc,
        disclosures,
        manifest.root,
        // An attested ID uses no certificate, but the verifier checks this root as for a chip ID
        await registry.getLatestCertificateRoot(),
      )
    : aadhaar
      ? getAadhaarOuterCircuitInputs(dsc, disclosures, manifest.root)
      : getOuterCircuitInputs(dsc, idData, integrity, disclosures, manifest.root)

  const circuit = await registry.getPackagedCircuit(
    attested
      ? getAttestedOuterCircuitName(disclosures.length, { evm })
      : aadhaar
        ? getAadhaarOuterCircuitName(disclosures.length, { evm })
        : getOuterCircuitName(disclosures.length, { evm }),
    manifest,
    // The JS vkey hash of the EVM outer circuits doesn't match their packaged one, so the SDK and
    // the app load them unvalidated too
    { validate: !evm },
  )
  const prover = await startProver(circuit.bb_version)
  try {
    return {
      proof: await proveCircuit(prover, circuit, inputs, { evm }),
      vkeyHash: circuit.vkey_hash,
      version: manifest.version as ProofResult["version"],
      name: circuit.name,
      index: 0,
      total: 1,
      committedInputs: subproofs.reduce<ProofResult["committedInputs"]>(
        (committedInputs, subproof) => ({ ...committedInputs, ...subproof.committedInputs }),
        {},
      ),
    }
  } finally {
    await prover.destroy()
  }
}

/**
 * Prove what the app sends the OPRF nodes for a passport's unique identifier: the DSC, ID data and
 * integrity subproofs, a facematch proof of `attestation`, and an oprf_auth proof, whose public
 * outputs are the blinded unique identifier
 */
export async function proveOprfAuthProofs({
  passport,
  attestation,
  domain,
  scope,
  circuitVersion,
  registry,
}: {
  passport: PassportViewModel
  attestation: FacematchAttestation
  domain: string
  scope?: string
  circuitVersion: string
  registry: RegistryClient
}): Promise<{ proofs: ProofResult[]; blindedUniqueIdentifier: string }> {
  const { subproofs } = await proveSubproofs({
    passport,
    query: {},
    domain,
    scope,
    circuitVersion,
    registry,
  })
  const manifest = await registry.getCircuitManifest(undefined, { version: circuitVersion })

  const salts = getIntegrityToDisclosureSalts(SALT)
  const mode = attestation.facematch_mode === 1 ? "regular" : "strict"
  const facematchInputs = {
    ...required(
      await getFacematchCircuitInputs(
        passport,
        { facematch: { mode } },
        salts,
        0n,
        getServiceScopeHash(domain),
        getServiceSubscopeHash(scope as string),
        Math.floor(Date.now() / 1000),
        true,
      ),
      "facematch_ios",
    ),
    ...attestation,
  }
  const { inputs: oprfAuthInputs } = await getOprfAuthCircuitInputs(
    passport,
    salts,
    randomBlindingFactor(),
  )

  const facematchCircuit = await registry.getPackagedCircuit("facematch_ios", manifest)
  const oprfAuthCircuit = await registry.getPackagedCircuit("oprf_auth", manifest)
  const prover = await startProver(facematchCircuit.bb_version)
  try {
    // Committed inputs as the app's DisclosureProofService records them
    const facematch: ProofResult = {
      proof: await proveCircuit(prover, facematchCircuit, facematchInputs),
      vkeyHash: facematchCircuit.vkey_hash,
      version: manifest.version as ProofResult["version"],
      name: facematchCircuit.name,
      committedInputs: {
        facematch: {
          rootKeyLeaf: APPLE_APP_ATTEST_ROOT_KEY_LEAF,
          environment: attestation.environment === 1 ? "production" : "development",
          appIdHash: ZKPASSPORT_IOS_APP_ID_HASH,
          integrityPubkeyHash: "0x0",
          mode,
        },
      },
    }
    const oprfAuth: ProofResult = {
      proof: await proveCircuit(prover, oprfAuthCircuit, oprfAuthInputs),
      vkeyHash: oprfAuthCircuit.vkey_hash,
      version: manifest.version as ProofResult["version"],
      name: oprfAuthCircuit.name,
    }

    const { publicInputs } = getProofData(
      oprfAuth.proof as string,
      getNumberOfPublicInputs(oprfAuthCircuit.name),
    )
    const [, blindedX, blindedY] = publicInputs.map((input) =>
      BigInt(input).toString(16).padStart(64, "0"),
    )
    return {
      proofs: [...subproofs, facematch, oprfAuth],
      blindedUniqueIdentifier: `0x${blindedX}${blindedY}`,
    }
  } finally {
    await prover.destroy()
  }
}

/** The passport is on a sanctions list, so no exclusion proof exists for it */
export class SanctionsCheckFailedError extends Error {}

/**
 * Prove `circuit` on `inputs`, in the layout of the app's generateProof(): the public inputs, then
 * the proof, in hex without 0x
 */
async function proveCircuit(
  prover: Prover,
  circuit: PackagedCircuit,
  inputs: object,
  options?: { evm?: boolean },
): Promise<string> {
  const proofKey = JSON.stringify([circuit.vkey_hash, options, inputs])
  const existingProof = PROOFS.get(proofKey)
  if (existingProof) {
    return existingProof
  }

  // Packaged circuits carry no debug symbols
  const noir = new Noir({
    bytecode: circuit.bytecode,
    abi: circuit.abi as CompiledCircuit["abi"],
    debug_symbols: "",
    file_map: {},
  })
  const { witness } = await noir.execute(inputs as InputMap)
  const { proof, publicInputs } = await prover.prove(circuit.bytecode, witness, options)

  const provedCircuit =
    publicInputs.map((input) => input.replace(/^0x/, "").padStart(64, "0")).join("") +
    Buffer.from(proof).toString("hex")
  PROOFS.set(proofKey, provedCircuit)

  return provedCircuit
}

/** Start a prover on the bb.js release for `bbVersion` */
async function startProver(bbVersion: string): Promise<Prover> {
  if (bbVersion === "5.0.0") {
    const { Barretenberg, UltraHonkBackend } = await import("@aztec/bb.js")
    const barretenberg = await startBarretenberg(() => Barretenberg.new())
    return {
      prove: (bytecode, witness, options) =>
        new UltraHonkBackend(bytecode, barretenberg).generateProof(
          witness,
          getProofOptions(options),
        ),
      destroy: () => barretenberg.destroy(),
    }
  }

  if (bbVersion === "6.0.0") {
    const { Barretenberg, UltraHonkBackend } = await import("@aztec-foundation/bb.js")
    const barretenberg = await startBarretenberg(() => Barretenberg.new())
    return {
      prove: (bytecode, witness, options) =>
        new UltraHonkBackend(bytecode, barretenberg).generateProof(
          witness,
          getProofOptions(options),
        ),
      destroy: () => barretenberg.destroy(),
    }
  }

  throw new Error(`No bb.js for circuits packaged with bb ${bbVersion}`)
}

/**
 * The bb.js proof options, the same in bb.js 5 and 6. An EVM proof is what the cloud prover makes
 * with `--oracle_hash keccak --disable_zk`
 */
function getProofOptions(options?: { evm?: boolean }) {
  return options?.evm ? { verifierTarget: "evm-no-zk" as const } : undefined
}

/**
 * A Barretenberg whose native prover accepted its connection. bb.js gives the prover 5 seconds to
 * start, which a slow CI runner's first start can miss, and reports the miss only at the first call,
 * so connect here and start again on that timeout.
 */
async function startBarretenberg<
  T extends {
    blake2s: (input: { data: Uint8Array }) => Promise<unknown>
    destroy: () => Promise<void>
  },
>(create: () => Promise<T>, attempts = 3): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    const barretenberg = await create()
    try {
      await barretenberg.blake2s({ data: new Uint8Array() })
      return barretenberg
    } catch (error) {
      await barretenberg.destroy().catch(() => {})
      if (attempt >= attempts || !/Timeout (waiting for bb|connecting to bb)/.test(String(error))) {
        throw error
      }
    }
  }
}

/** The sanctions tree published for the latest sanctions root of the registry's chain */
async function getSanctionsBuilder(registry: RegistryClient): Promise<SanctionsBuilder> {
  const { serialised } = await registry.getSanctionsTree()
  return new SanctionsBuilder(await AsyncOrderedMT.fromSerialized(serialised, poseidon2))
}

/** A failed exclusion proof read the way the app's circuit-matcher.ts reads it */
function toSanctionsCheckFailed(error: unknown): never {
  if (error instanceof TargetExistsError) {
    throw new SanctionsCheckFailedError()
  }
  throw error
}

/** A curve as circuit names spell it, the way the app's circuit-matcher.ts does: nist_p256 */
function curveId(curve: string): string {
  const family = curve.includes("brainpool") ? "brainpool" : "nist"
  const name = curve.replace("brainpoolP", "").replace("nist", "").replace("-", "").toLowerCase()
  return `${family}_${name}`
}

/** Inputs from a @zkpassport/utils builder, which returns null or undefined when it cannot build them */
function required<T extends object>(inputs: T | null | undefined, circuitName: string): T {
  if (!inputs) {
    throw new Error(`Could not build the inputs of ${circuitName}`)
  }
  return inputs
}

/** What the app's getPassportFieldsFromQuery() reports for a query this headless app proves */
function getQueryResult(
  passport: PassportViewModel,
  query: Query,
  { selfDeclaredAddress, addressDocument, platform = "ios" }: ProvingOverrides = {},
): QueryResult {
  const result: Record<string, unknown> = {}
  if (query.age) {
    result.age = { gte: { expected: query.age.gte as number, result: true } }
  }
  if (query.nationality) {
    result.nationality = { disclose: { result: passport.nationality } }
  }
  if (query.document_type) {
    result.document_type = { disclose: { result: parseDocumentType(passport.mrz.slice(0, 2)) } }
  }
  if (query.sanctions) {
    // Proving succeeded, so the passport is not on the lists
    const passed = { passed: true }
    result.sanctions = {
      passed: true,
      countries: { US: passed, GB: passed, EU: passed, CH: passed },
      lists: {
        US_OFAC_SDN: passed,
        CH_SECO_SANCTIONS: passed,
        EU_FSF_SANCTIONS: passed,
        GB_FCDO_SANCTIONS: passed,
      },
      isStrict: query.sanctions.strict ?? false,
    }
  }
  if (query.bind) {
    result.bind = query.bind
  }
  if (query.facematch) {
    result.facematch = { mode: query.facematch.mode ?? "regular", passed: true }
  }
  if (query.address) {
    const address = selfDeclaredAddress?.address ?? (addressDocument ?? passport).address!.address
    result.address = {
      ...(query.address.disclose && { disclose: { result: address.text } }),
      verificationMethod: selfDeclaredAddress
        ? DEVICES[platform].selfDeclaredMethod
        : addressDocument || isChiplessPassport(passport)
          ? DEVICES[platform].attestedMethod
          : passport.address!.verificationMethod,
      source: selfDeclaredAddress ? "self_declared" : "document",
      holderLink: addressDocument ? "face_match" : "same_document",
      ...(selfDeclaredAddress && { location: selfDeclaredAddress.location }),
    }
  }
  return result as QueryResult
}

// Copied from zkpassport-mobile-app src/lib/index.ts
function getPublicSalt(salt: bigint): bigint {
  const saltBytes = Buffer.from(salt.toString(16), "hex")
  return BigInt("0x" + createHash("sha256").update(saltBytes).digest("hex"))
}

// Copied from zkpassport-mobile-app src/lib/index.ts
function getIntegrityToDisclosureSalts(salt: bigint) {
  const publicSalt = getPublicSalt(salt)
  return {
    dg1Salt: salt,
    dg2HashSalt: publicSalt,
    expiryDateSalt: publicSalt,
    privateNullifierSalt: salt,
  }
}

/**
 * The chip address circuit for a passport, as zkpassport-mobile-app's getChipAddressCircuit names
 * it: eContent's hash and the size of the SOD signature as the base proofs take it
 */
function getChipAddressCircuitName(passport: PassportViewModel, { evm }: { evm: boolean }) {
  const dgHash = passport.sod.encapContentInfo.eContent.hashAlgorithm.toLowerCase().replace("-", "")
  const signatureBytes = processSodSignature(
    passport.sod.signerInfo.signature.toNumberArray(),
    passport,
  ).length
  return `address_chip_dg_${dgHash}_sig_${signatureBytes}${evm ? "_evm" : ""}`
}

/** A chip's DSC, ID data and integrity proofs */
async function getChipBaseSteps(
  passport: PassportViewModel,
  salts: ReturnType<typeof getIntegrityToDisclosureSalts>,
  packagedCerts: PackagedCertificatesFile,
): Promise<ProofStep[]> {
  const names = await getBaseCircuitNames(passport, packagedCerts.certificates)
  return [
    {
      name: names.dsc,
      inputs: required(await getDSCCircuitInputs(passport, SALT, packagedCerts), names.dsc),
    },
    {
      name: names.idData,
      inputs: required(await getIDDataCircuitInputs(passport, SALT, SALT), names.idData),
    },
    {
      name: names.integrity,
      inputs: required(
        await getIntegrityCheckCircuitInputs(passport, SALT, salts),
        names.integrity,
      ),
    },
  ]
}

/**
 * The DSC, ID data and integrity circuit names for a passport, as zkpassport-mobile-app's
 * getDSCCircuit, getIDDataCircuit and getIntegrityCheckCircuit build them; RSA PKCS only
 */
async function getBaseCircuitNames(
  passport: PassportViewModel,
  certificates: PackagedCertificate[],
) {
  const tbsMaxLen = getTBSMaxLen(passport)
  const csca = await getCscaForPassportAsync(passport.sod.certificate, certificates)
  if (!csca) {
    throw new Error("No CSCA found for the passport's DSC in the certificate registry")
  }
  const cscaKey =
    csca.public_key.type === "EC"
      ? `ecdsa_${curveId(csca.public_key.curve)}`
      : `rsa_${csca.signature_algorithm === "RSA-PSS" ? "pss" : "pkcs"}_${getBitSize(BigInt(csca.public_key.modulus))}`
  const dsc = `sig_check_dsc_tbs_${tbsMaxLen}_${cscaKey}_${getDSCSignatureAlgorithmHashAlgorithm(passport)}`

  const tbs = extractTBS(passport)
  if (!tbs) {
    throw new Error("Could not extract the DSC TBS")
  }
  const idScheme = passport.sod.signerInfo.signatureAlgorithm.name.toLowerCase().includes("pss")
    ? "pss"
    : "pkcs"
  const dscKey =
    getSodSignatureAlgorithmType(passport) === "ECDSA"
      ? `ecdsa_${curveId(getECDSAInfo(tbs.subjectPublicKeyInfo).curve)}`
      : `rsa_${idScheme}_${getBitSize(getRSAInfo(tbs.subjectPublicKeyInfo).modulus)}`
  const idData = `sig_check_id_data_tbs_${tbsMaxLen}_${dscKey}_${getSodSignatureAlgorithmHashAlgorithm(passport)}`

  const saHash = passport.sod.signerInfo.digestAlgorithm.toLowerCase().replace("-", "")
  const dgHash = passport.sod.encapContentInfo.eContent.hashAlgorithm.toLowerCase().replace("-", "")
  const integrity = `data_check_integrity_sa_${saHash}_dg_${dgHash}`
  return { dsc, idData, integrity }
}
