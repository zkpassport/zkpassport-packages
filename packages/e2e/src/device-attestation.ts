import {
  ADDRESS_CLIENT_DATA_MAX_LEN,
  type AddressLocation,
  type AddressStatement,
  type AttestedDigest,
  type CanonicalAddress,
  encodeAddressClientData,
} from "@zkpassport/utils/proof-of-address"
import {
  attestOnIos,
  getFaceMatchClientData,
  type MockAttestation,
  MockAttestationType,
} from "@zkpassport/utils/mock-attestations"
import {
  AddressHolderLink,
  type AddressParameters,
  calculateAttestedDigest,
  DG1_INPUT_SIZE,
  type FacematchCommittedInputs,
  formatAddressCommittedInputs,
  getAadhaarDataFromPassport,
  getAadhaarPhotoHash,
  getAddressCircuitInputs,
  getFacematchCircuitInputs,
  getPortraitHash,
  isAadhaarPassport,
  isChiplessPassport,
  type PassportViewModel,
  type Query,
  VerificationMethod,
  VerificationTier,
} from "@zkpassport/utils"

type Alpha3Code = Extract<AddressStatement, { country: unknown }>["country"]

/** An address the user typed, with the country they picked and the location reading the app adds */
export type SelfDeclaredAddress = {
  address: CanonicalAddress
  country: Alpha3Code
  location: AddressLocation
}

/** The salts the base proof commits to and the disclosure proofs open */
export type IntegrityToDisclosureSalts = {
  dg1Salt: bigint
  dg2HashSalt: bigint
  expiryDateSalt: bigint
  privateNullifierSalt: bigint
}

/** A proof step, as the headless app proves it: the circuit, its inputs, what it commits to */
export type AttestedProofStep = {
  name: string
  inputs: object
  committedInputs: unknown
  committedInputsKey: string
}

// Hex for a field input, reduced into the BN254 scalar field as the app's attested ID inputs are
const FIELD_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
const toField = (value: bigint) => `0x${(value % FIELD_MODULUS).toString(16)}`

const STRICT = 2

/**
 * The attested_id_ios proof of a camera-read ID: the iPhone's attestation of its DG1 and of the
 * portrait the face was strictly matched against, in place of a chip's three base proofs
 */
export async function getAttestedIdStep(
  passport: PassportViewModel,
  salts: IntegrityToDisclosureSalts,
): Promise<AttestedProofStep> {
  const dg1 = passport.dataGroups.find((dg) => dg.groupNumber === 1)!.value
  const portraitHash = getPortraitHash(passport)
  const attestation = await attestOnIos(
    getFaceMatchClientData({
      mode: STRICT,
      digest: calculateAttestedDigest(Uint8Array.from(dg1), portraitHash),
      attestationType: MockAttestationType.ATTESTED_ID,
    }),
    169,
  )
  return {
    name: "attested_id_ios",
    inputs: {
      ...attestation.inputs,
      salted_dg1: {
        salt: toField(salts.dg1Salt),
        value: [...dg1, ...new Array(DG1_INPUT_SIZE - dg1.length).fill(0)],
        hash: "0x0",
      },
      expiry_date_salt: toField(salts.expiryDateSalt),
      dg2_hash_salt: toField(salts.dg2HashSalt),
      private_nullifier_salt: toField(salts.privateNullifierSalt),
      portrait_hash: Array.from(portraitHash),
    },
    committedInputs: getCommittedAnchors(attestation, "strict"),
    committedInputsKey: "attested_id_ios",
  }
}

/** The facematch_ios proof the request asks for: the iPhone matched the face to the ID's portrait */
export async function getFacematchStep(
  passport: PassportViewModel,
  query: Query,
  ...disclosureArgs: [IntegrityToDisclosureSalts, bigint, bigint, bigint, number]
): Promise<AttestedProofStep> {
  const mode = query.facematch?.mode ?? "regular"
  const [salts, nullifierSecret, scopeHash, subscopeHash, currentDate] = disclosureArgs
  const attestation = await attestOnIos(
    getFaceMatchClientData({
      mode: mode === "regular" ? 1 : 2,
      digest: getIdentityDg2Hash(passport).digest,
      attestationType: MockAttestationType.FACE_MATCH,
    }),
    169,
  )
  return {
    name: "facematch_ios",
    inputs: {
      ...(await getFacematchCircuitInputs(
        passport,
        { facematch: { mode } },
        salts,
        nullifierSecret,
        scopeHash,
        subscopeHash,
        currentDate,
        true,
      )),
      ...attestation.inputs,
    },
    committedInputs: getCommittedAnchors(attestation, mode),
    committedInputsKey: "facematch",
  }
}

/**
 * The address_attested_ios proof of an address the iPhone attests: the ID's own, one the user
 * typed (tier 3), or a second ID's, matched to the face on both portraits
 */
export async function getAttestedAddressStep(
  passport: PassportViewModel,
  query: Query,
  {
    selfDeclared,
    addressDocument,
  }: { selfDeclared?: SelfDeclaredAddress; addressDocument?: PassportViewModel },
  salts: IntegrityToDisclosureSalts,
  scopeHash: bigint,
  subscopeHash: bigint,
  currentDate: number,
): Promise<AttestedProofStep> {
  if (query.address_country) {
    throw new Error("The headless app proves attested addresses without country lists")
  }
  const address = selfDeclared?.address ?? (addressDocument ?? passport).address?.address
  if (!address) {
    throw new Error("The ID has no address")
  }
  const identityDg1 = Uint8Array.from(passport.dataGroups.find((dg) => dg.groupNumber === 1)!.value)
  const clientData = encodeAddressClientData({
    appVersion: "1.6.5",
    statement: selfDeclared
      ? {
          tier: VerificationTier.SELF_DECLARED,
          address,
          identityDg1,
          country: selfDeclared.country,
          location: selfDeclared.location,
        }
      : { tier: VerificationTier.DEVICE_ATTESTED, address, identityDg1 },
    identityDg2Hash: getIdentityDg2Hash(passport),
    ...(addressDocument && {
      secondDocument: { portraitHash: getIdentityDg2Hash(addressDocument) },
    }),
  })
  const attestation = await attestOnIos(clientData, ADDRESS_CLIENT_DATA_MAX_LEN)
  const anchors = attestation.anchors

  const parameters: AddressParameters = {
    verificationMethod: selfDeclared
      ? VerificationMethod.SELF_DECLARED_IOS
      : VerificationMethod.ATTESTED_CAPTURE_IOS,
    holderLink: addressDocument ? AddressHolderLink.FACE_MATCH : AddressHolderLink.SAME_DOCUMENT,
    anchors: {
      kind: "attested",
      rootKeyLeaf: BigInt(anchors.rootKeyLeaf),
      environment: 1n,
      appIdHash: BigInt(anchors.appIdHash),
      integrityAnchor: BigInt(anchors.integrityPubkeyHash),
      revocationRoot: BigInt(anchors.revocationRoot),
    },
    ...(query.address?.disclose && { disclosed: address }),
    ...(selfDeclared && { location: selfDeclared.location }),
  }
  return {
    name: "address_attested_ios",
    inputs: {
      ...(await getAddressCircuitInputs(
        passport,
        query,
        salts,
        address,
        scopeHash,
        subscopeHash,
        currentDate,
        selfDeclared && { country: selfDeclared.country, location: selfDeclared.location },
      )),
      ...attestation.inputs,
    },
    committedInputs: { bytes: Array.from(formatAddressCommittedInputs(parameters)) },
    committedInputsKey: "address",
  }
}

/**
 * The digest a face is matched against for an ID, as the circuits commit it: a chip's DG2 hash,
 * an Aadhaar's photo hash, or, for an ID read by camera, the attested digest of its DG1 and portrait
 */
function getIdentityDg2Hash(passport: PassportViewModel): AttestedDigest {
  if (isAadhaarPassport(passport)) {
    return {
      algorithm: "sha256",
      digest: getAadhaarPhotoHash(getAadhaarDataFromPassport(passport)),
    }
  }
  if (isChiplessPassport(passport)) {
    const dg1 = passport.dataGroups.find((dg) => dg.groupNumber === 1)!.value
    return {
      algorithm: "sha256",
      digest: calculateAttestedDigest(Uint8Array.from(dg1), getPortraitHash(passport)),
    }
  }
  const dg2Hash = Uint8Array.from(passport.dataGroups.find((dg) => dg.groupNumber === 2)!.hash)
  return { algorithm: DIGEST_ALGORITHMS[dg2Hash.length], digest: dg2Hash }
}

const DIGEST_ALGORITHMS: Record<number, AttestedDigest["algorithm"]> = {
  20: "sha1",
  28: "sha224",
  32: "sha256",
  48: "sha384",
  64: "sha512",
}

function getCommittedAnchors(
  { anchors }: MockAttestation,
  mode: "regular" | "strict",
): FacematchCommittedInputs {
  return {
    rootKeyLeaf: anchors.rootKeyLeaf,
    environment: anchors.environment,
    appIdHash: anchors.appIdHash,
    integrityPubkeyHash: anchors.integrityPubkeyHash,
    mode,
    ...(anchors.revocationRoot !== "0x0" && { revocationRoot: anchors.revocationRoot }),
  }
}
