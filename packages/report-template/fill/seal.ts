import { gcm } from "@noble/ciphers/aes.js"
import { scryptAsync } from "@noble/hashes/scrypt.js"

const DISCLOSE = 0
const SEALED_TYPE = 0xfe
const SCRYPT = { N: 1 << 16, r: 8, p: 1 }

/** The details that make the key of a sealed identity: only someone who knows them can open it. */
export type SealFacts = {
  name: string
  birthDate: string
  documentNumber: string
  website: string
  subscope: string
}

type Box = { iv: string; ct: string; tag: string }

/** The identity disclosure of a proof, encrypted for whoever already knows the holder's details. */
export type SealedIdentity = {
  v: 1
  record: number
  scheme: "zkpassport-v1"
  commitment: string
  payload: Box
  locks: {
    type: "user-data"
    kdf: { alg: "scrypt"; N: number; r: number; p: number; salt: string }
    wrapped: Box
  }[]
}

function base64(bytes: Uint8Array): string {
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function encrypt(key: Uint8Array, plain: Uint8Array, aad: Uint8Array): Box {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const sealed = gcm(key, iv, aad).encrypt(plain)
  return {
    iv: base64(iv),
    ct: base64(sealed.subarray(0, sealed.length - 16)),
    tag: base64(sealed.subarray(sealed.length - 16)),
  }
}

function userDataKeyInput(facts: SealFacts): string {
  const name = facts.name
    .toUpperCase()
    .replace(/[^A-Z]+/g, " ")
    .trim()
  const documentNumber = facts.documentNumber.toUpperCase().replace(/[^A-Z0-9]/g, "")
  return [
    "zkpv-seal-v1",
    name,
    facts.birthDate.trim(),
    documentNumber,
    facts.website.trim().toLowerCase(),
    facts.subscope.trim(),
  ].join("|")
}

/**
 * Takes the identity disclosure out of a proof's committed inputs, leaving a placeholder that
 * keeps its place, and encrypts it under a key made from the holder's details and the request.
 * @returns The committed inputs without the disclosure, and the sealed disclosure; undefined when
 * the proof discloses nothing.
 */
export async function sealIdentity(
  committed: Uint8Array,
  commitments: Uint8Array[],
  facts: SealFacts,
): Promise<{ committed: Uint8Array; sealed: SealedIdentity } | undefined> {
  let offset = 0
  let index = 0
  while (offset < committed.length && committed[offset] !== DISCLOSE) {
    offset += 3 + ((committed[offset + 1] << 8) | committed[offset + 2])
    index++
  }
  if (offset >= committed.length) return undefined
  const end = offset + 3 + ((committed[offset + 1] << 8) | committed[offset + 2])
  const record = committed.subarray(offset, end)
  const commitment = commitments[index]

  const contentKey = crypto.getRandomValues(new Uint8Array(32))
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const userKey = await scryptAsync(new TextEncoder().encode(userDataKeyInput(facts)), salt, {
    ...SCRYPT,
    dkLen: 32,
  })
  const out = new Uint8Array(committed.length - record.length + 4)
  out.set(committed.subarray(0, offset))
  out.set([SEALED_TYPE, 0, 1, DISCLOSE], offset)
  out.set(committed.subarray(end), offset + 4)
  return {
    committed: out,
    sealed: {
      v: 1,
      record: index,
      scheme: "zkpassport-v1",
      commitment: `0x${Array.from(commitment, (b) => b.toString(16).padStart(2, "0")).join("")}`,
      payload: encrypt(contentKey, record, commitment),
      locks: [
        {
          type: "user-data",
          kdf: { alg: "scrypt", ...SCRYPT, salt: base64(salt) },
          wrapped: encrypt(userKey, contentKey, new TextEncoder().encode("user-data")),
        },
      ],
    },
  }
}
