/**
 * Convert an outer-proof fixture JSON into the Prover.toml of the recursion harness crate for its
 * kind: recursive_verification for a disclose fixture, recursive_verification_sanctions_facematch
 * for a sanctions_facematch fixture.
 *
 * Usage: bun fixture-to-prover-toml.ts <fixture.json> <Prover.toml> [tamper-mode]
 *
 * Tamper modes:
 *   --tamper-proof         flip the last hex digit of proof[-1]  -> dies at `bb prove`/`bb verify`
 *   --tamper-public-input  flip the last hex digit of public_inputs[0]
 *                          -> dies at `bb prove`/`bb verify` (recursion constraint over the PI
 *                             array -- the load-bearing control: nothing downstream in-circuit
 *                             reads public_inputs[0], so this is the only layer that catches it)
 */
import { createHash } from "crypto"
import { readFileSync, writeFileSync } from "fs"

const TAMPER_MODES = ["--tamper-proof", "--tamper-public-input"]

const tomlFieldArray = (name: string, values: string[]) =>
  `${name} = [${values.map((v) => `"${v}"`).join(", ")}]\n`

const tomlBoolArray = (name: string, values: (boolean | number)[]) =>
  `${name} = [${values.map((v) => (v ? "true" : "false")).join(", ")}]\n`

const tomlIntArray = (name: string, values: number[]) =>
  `${name} = [${values.map((v) => String(Math.trunc(v))).join(", ")}]\n`

const flipLastHexDigit = (value: string) =>
  value.slice(0, -1) + (value.endsWith("0") ? "1" : "0")

// A domain or scope as the SDK hashes it: SHA-256 truncated to its first 31 bytes, 0 for none
const scopeHash = (value: string) =>
  value ? `0x${createHash("sha256").update(value).digest("hex").slice(0, 62)}` : "0x0"

const expectLen = (name: string, arr: unknown[], len: number) => {
  if (arr.length !== len) throw new Error(`${name} len ${arr.length}, expected ${len}`)
}

// The inputs the disclose harness takes beside the proof: the disclosed bytes and their mask
function discloseInputs(fx: any, pis: string[]): string {
  expectLen("publicInputs", pis, 10)
  expectLen("discloseMask", fx.discloseMask, 90)
  expectLen("disclosedBytes", fx.disclosedBytes, 90)
  return tomlBoolArray("disclose_mask", fx.discloseMask) + tomlIntArray("disclosed_bytes", fx.disclosedBytes)
}

// The inputs the sanctions_facematch harness takes beside the proof: what each of its four param
// commitments commits to, and the domain and scope the proof is made for
function sanctionsFacematchInputs(fx: any, pis: string[]): string {
  expectLen("publicInputs", pis, 13)
  const faceMatch = fx.faceMatch
  const environment = { development: 0, production: 1 }[faceMatch.environment as string]
  const mode = { regular: 1, strict: 2 }[faceMatch.mode as string]
  if (environment === undefined || mode === undefined) {
    throw new Error(`unknown face match environment ${faceMatch.environment} or mode ${faceMatch.mode}`)
  }
  return (
    `domain = "${scopeHash(fx.serviceDomain)}"\n` +
    `scope = "${scopeHash(fx.serviceScope)}"\n` +
    `sanctions_root = "${fx.sanctionsRoot}"\n` +
    `sanctions_strict = ${fx.sanctionsStrict}\n` +
    `face_match_root_key_leaf = "${faceMatch.rootKeyLeaf}"\n` +
    `face_match_environment = ${environment}\n` +
    `face_match_app_id_hash = "${faceMatch.appIdHash}"\n` +
    `face_match_integrity_public_key_hash = "${faceMatch.integrityPubkeyHash}"\n` +
    `face_match_mode = ${mode}\n` +
    `face_match_revocation_root = "${faceMatch.revocationRoot}"\n` +
    `excluded_nationalities = [${fx.excludedNationalities.map((c: string) => `"${c}"`).join(", ")}]\n` +
    `bind_address = "${fx.bindAddress}"\n` +
    `bind_chain_id = "${fx.bindChainId}"\n`
  )
}

const KIND_INPUTS: Record<string, (fx: any, pis: string[]) => string> = {
  disclose: discloseInputs,
  sanctions_facematch: sanctionsFacematchInputs,
}

function main() {
  const [fixturePath, outPath, ...rest] = process.argv.slice(2)
  const modes = rest.filter((a) => a)
  for (const m of modes) {
    if (!TAMPER_MODES.includes(m)) {
      throw new Error(`unknown tamper mode '${m}'; expected one of ${TAMPER_MODES.join(", ")}`)
    }
  }

  const fx = JSON.parse(readFileSync(fixturePath, "utf8"))

  const vk: string[] = fx.vkeyFields
  const proof: string[] = [...fx.proof]
  const pis: string[] = fx.publicInputs
  const expectedVkHash: string = fx.vkeyHashBB

  const kindInputs = KIND_INPUTS[fx.kind]
  if (!kindInputs) {
    throw new Error(`${fixturePath}: no recursion harness drives a ${fx.kind} fixture`)
  }
  expectLen("vk", vk, 115)
  expectLen("proof", proof, 458)
  const inputs = kindInputs(fx, pis)

  console.log(
    `kind=${fx.kind} vk=${vk.length} proof=${proof.length} publicInputs=${pis.length} ` +
      `expected_vk_hash=${expectedVkHash}`,
  )

  if (modes.includes("--tamper-proof")) {
    const flipped = flipLastHexDigit(proof[proof.length - 1])
    console.log(`TAMPER(proof): proof[-1] ${proof[proof.length - 1]} -> ${flipped}`)
    proof[proof.length - 1] = flipped
  }

  if (modes.includes("--tamper-public-input")) {
    const flipped = flipLastHexDigit(pis[0])
    console.log(`TAMPER(public-input): public_inputs[0] ${pis[0]} -> ${flipped}`)
    pis[0] = flipped
  }

  writeFileSync(
    outPath,
    tomlFieldArray("verification_key", vk) +
      tomlFieldArray("proof", proof) +
      tomlFieldArray("public_inputs", pis) +
      `expected_vk_hash = "${expectedVkHash}"\n` +
      inputs,
  )
}

main()
