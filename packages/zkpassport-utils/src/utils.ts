/* eslint-disable @typescript-eslint/no-explicit-any */

import { bigIntToBuffer } from "@zk-kit/utils"
import { HashAlgorithm, Query, QueryResult, SupportedChain } from "./types"
import { hexToBytes } from "@noble/hashes/utils.js"
import {
  HASH_ALGORITHM_SHA1,
  HASH_ALGORITHM_SHA224,
  HASH_ALGORITHM_SHA256,
  HASH_ALGORITHM_SHA384,
  HASH_ALGORITHM_SHA512,
} from "./registry"

/**
 * Convert a little-endian buffer into a BigInt.
 * @param buf - The little-endian buffer to convert.
 * @returns A BigInt with the little-endian representation of buf.
 */
export function toBigIntLE(buf: Buffer): bigint {
  const reversed = buf
  reversed.reverse()
  const hex = reversed.toString("hex")
  if (hex.length === 0) {
    return BigInt(0)
  }
  return BigInt(`0x${hex}`)
}

/**
 * Convert a big-endian buffer into a BigInt.
 * @param buf - The big-endian buffer to convert.
 * @returns A BigInt with the big-endian representation of buf.
 */
export function toBigIntBE(buf: Buffer): bigint {
  const hex = buf.toString("hex")
  if (hex.length === 0) {
    return BigInt(0)
  }
  return BigInt(`0x${hex}`)
}

/**
 * Convert a BigInt to a little-endian buffer.
 * @param num - The BigInt to convert.
 * @param width - The number of bytes that the resulting buffer should be.
 * @returns A little-endian buffer representation of num.
 */
export function toBufferLE(num: bigint, width: number): Buffer {
  if (num < BigInt(0)) {
    throw new Error(`Cannot convert negative bigint ${num.toString()} to buffer with toBufferLE.`)
  }
  const hex = num.toString(16)
  const buffer = Buffer.from(hex.padStart(width * 2, "0").slice(0, width * 2), "hex")
  buffer.reverse()
  return buffer
}

/**
 * Convert a BigInt to a big-endian buffer.
 * @param num - The BigInt to convert.
 * @param width - The number of bytes that the resulting buffer should be.
 * @returns A big-endian buffer representation of num.
 */
export function toBufferBE(num: bigint, width: number): Buffer {
  if (num < BigInt(0)) {
    throw new Error(`Cannot convert negative bigint ${num.toString()} to buffer with toBufferBE.`)
  }
  const hex = num.toString(16)
  const buffer = Buffer.from(hex.padStart(width * 2, "0").slice(0, width * 2), "hex")
  if (buffer.length > width) {
    throw new Error(`Number ${num.toString(16)} does not fit in ${width}`)
  }
  return buffer
}

/**
 * Converts a BigInt to its hex representation.
 * @param num - The BigInt to convert.
 * @param padTo32 - Whether to pad the resulting string to 32 bytes.
 * @returns An even-length 0x-prefixed string.
 */
export function toHex(num: bigint, padTo32 = false): `0x${string}` {
  const str = num.toString(16)
  const targetLen = str.length % 2 === 0 ? str.length : str.length + 1
  const paddedStr = str.padStart(padTo32 ? 64 : targetLen, "0")
  return `0x${paddedStr}`
}

/**
 * Converts a hex string to a buffer. Throws if input is not a valid hex string.
 * @param value - The hex string to convert. May be 0x prefixed or not.
 * @returns A buffer.
 */
export function fromHex(value: string): Buffer {
  const hexRegex = /^(0x)?[0-9a-fA-F]*$/
  if (!hexRegex.test(value) || value.length % 2 !== 0) {
    throw new Error(`Invalid hex string: ${value}`)
  }
  return Buffer.from(value.replace(/^0x/i, ""), "hex")
}

/**
 * Strips the '0x' prefix from a hexadecimal string.
 * @param input - The input string.
 * @returns The input string without the '0x' prefix.
 */
export function strip0x(input: string): string {
  return input.startsWith("0x") ? input.slice(2) : input
}

/**
 * Normalise a hash to a 0x-prefixed, 64 character lowercase hex string
 * @param hash - The hash to normalise
 * @returns The normalised hash
 */
export function normaliseHash(hash: string | bigint): string {
  if (typeof hash === "bigint") {
    return `0x${hash.toString(16).toLowerCase().padStart(64, "0")}`
  }
  return `0x${strip0x(hash).toLowerCase().padStart(64, "0")}`
}

/**
 * Normalise a hex string or bigint into a 0x-prefixed even 0-padded hex string
 * @param hex - The hex string or bigint to normalise
 * @returns A normalised hex string, e.g. 0x0123
 */
export function normaliseHex(hex: string | bigint): string {
  const hexInput = typeof hex === "bigint" ? hex.toString(16) : hex
  // Output 0x-prefixed even 0-padded hex string
  return `0x${hexInput.toLowerCase().padStart(hexInput.length % 2 ? hexInput.length + 1 : hexInput.length, "0")}`
}

export function fromBytesToBigInt(bytes: number[]): bigint {
  return BigInt("0x" + Buffer.from(bytes).toString("hex"))
}

export function fromArrayBufferToBigInt(buffer: ArrayBuffer): bigint {
  return BigInt("0x" + Buffer.from(buffer).toString("hex"))
}

export function rightPadArrayWithZeros(array: number[], length: number): number[] {
  return array.concat(Array(length - array.length).fill(0))
}

export function rightPadCountryCodeArray(array: string[], length: number): string[] {
  return array.concat(Array(length - array.length).fill("\u0000\u0000\u0000"))
}

export function leftPadArrayWithZeros(array: number[], length: number): number[] {
  return Array(length - array.length)
    .fill(0)
    .concat(array)
}

export function getBitSize(number: number | string | bigint): number {
  return number.toString(2).length
}

export function getOffsetInArray(
  array: any[],
  arrayToFind: any[],
  startPosition: number = 0,
): number {
  for (let i = startPosition; i < array.length; i++) {
    if (array.slice(i, i + arrayToFind.length).every((val, index) => val === arrayToFind[index])) {
      return i
    }
  }
  return -1
}

export function bigintToBytes(value: bigint): number[] {
  return Array.from(bigIntToBuffer(value))
}

export function bigintToNumber(value: bigint): number {
  return Number(value)
}

export function assert(truthy: boolean, errorMsg: string): void {
  if (!truthy) {
    throw new Error(errorMsg)
  }
}

export function packBeBytesIntoField(x: Uint8Array, maxFieldSize: number): bigint {
  let result: bigint = BigInt(0)
  for (let i = 0; i < maxFieldSize; i++) {
    result *= BigInt(256)
    result += BigInt(x[i])
  }
  return result
}

export function packBeBitsIntoField(x: number[], maxFieldSize: number): bigint {
  let result: bigint = BigInt(0)
  for (let i = 0; i < Math.min(maxFieldSize, x.length); i++) {
    result *= BigInt(2)
    result += BigInt(x[i])
  }
  return result
}

/**
 * Packs bytes into field elements using big-endian encoding, matching the Noir pack_be_bytes_into_fields function
 * Note: A 254 bit field can hold up to 31 bytes
 */
export function packBeBytesIntoFields(bytes: Uint8Array, maxChunkSize: number): string[] {
  if (bytes.length === 0) return []
  const totalFields = Math.ceil(bytes.length / maxChunkSize)
  const result = new Array(totalFields)
  // Calculate size of first chunk (might be smaller than maxChunkSize)
  const firstChunkSize = bytes.length % maxChunkSize || maxChunkSize
  let byteIndex = 0
  for (let fieldIndex = totalFields - 1; fieldIndex >= 0; fieldIndex--) {
    const chunkSize = fieldIndex === totalFields - 1 ? firstChunkSize : maxChunkSize
    let value = 0n
    for (let i = 0; i < chunkSize; i++) {
      value = (value << 8n) | BigInt(bytes[byteIndex++])
    }
    const hex = value.toString(16)
    result[fieldIndex] = "0x" + (hex.length % 2 ? "0" : "") + hex
  }
  return result
}

export function packLeBytesIntoFields(bytes: Uint8Array, maxChunkSize: number): string[] {
  if (bytes.length === 0) return []
  const totalFields = Math.ceil(bytes.length / maxChunkSize)
  const result = new Array(totalFields)
  let byteIndex = 0
  // Pack all fields in little-endian order
  for (let fieldIndex = 0; fieldIndex < totalFields; fieldIndex++) {
    const remainingBytes = bytes.length - byteIndex
    const chunkSize = Math.min(maxChunkSize, remainingBytes)
    // Pack bytes in little-endian order (reverse the chunk)
    let value = 0n
    for (let i = chunkSize - 1; i >= 0; i--) {
      value = (value << 8n) | BigInt(bytes[byteIndex + i]!)
    }
    byteIndex += chunkSize
    const hex = value.toString(16)
    result[fieldIndex] = "0x" + hex
  }
  return result
}

/**
 * Converts a string (or string array) into a hex string array
 * Useful for going from text to unicode
 * @param str
 * @returns
 */
export function stringToAsciiStringArray(str: string): string[] {
  const asciiStringArray = []
  for (let i = 0; i < str.length; i++) {
    asciiStringArray.push(BigInt(str.charCodeAt(i)))
  }
  return asciiStringArray.map((b) => `0x${b.toString(16)}`)
}

/**
 * The Starknet networks a proof can be bound to. Their chain IDs are ASCII strings ("SN_MAIN" and
 * "SN_SEPOLIA") read as big-endian integers, too large for a JS number. Starknet has no registry of
 * its own yet, so the roots are read from the registry of `registryChain`.
 */
export const STARKNET_CHAINS = {
  starknet: { chainId: 0x534e5f4d41494en, registryChain: "ethereum" },
  starknet_sepolia: { chainId: 0x534e5f5345504f4c4941n, registryChain: "ethereum_sepolia" },
} as const

type StarknetChain = keyof typeof STARKNET_CHAINS

export function isStarknetChain(chain: SupportedChain): chain is StarknetChain {
  return chain in STARKNET_CHAINS
}

/** The ID each supported chain is bound to a proof by */
export const CHAIN_IDS: Record<Exclude<SupportedChain, StarknetChain>, number> = {
  // Mainnets
  ethereum: 1,
  base: 8453,
  robinhood: 4663,
  // An Aztec network has no EIP-155 chain id, so its id is its rollup version, which an Aztec
  // contract reads as context.version()
  aztec: 2070860440,
  // Testnets
  ethereum_sepolia: 11155111,
  aztec_testnet: 679261766,
  local: 31337,
}

export function getIdFromChain(chain: SupportedChain): number {
  if (isStarknetChain(chain) || !CHAIN_IDS[chain]) {
    throw new Error(`Unsupported chain: ${chain}`)
  }
  return CHAIN_IDS[chain]
}

export function getChainFromId(chainId: number): SupportedChain {
  for (const chain in CHAIN_IDS) {
    if (CHAIN_IDS[chain as keyof typeof CHAIN_IDS] === chainId) {
      return chain as SupportedChain
    }
  }
  throw new Error(`Unsupported chain ID: ${chainId}`)
}

/**
 * Get the chain for a query
 * @param query - The query
 * @param devMode - Whether the query's request is in dev mode
 * @returns The bound chain (for a Starknet network, the chain its registry roots are read from),
 * else Ethereum Sepolia in dev mode and Ethereum otherwise
 */
export function getChainFromQuery(query: Query, devMode: boolean): SupportedChain {
  const chain = query.bind?.chain
  if (chain && isStarknetChain(chain)) return STARKNET_CHAINS[chain].registryChain
  return chain ?? (devMode ? "ethereum_sepolia" : "ethereum")
}

export function getChainDisplayName(chain: SupportedChain): string {
  return chain.replace(/_/g, " ").replace(/\b\w/g, (char) => char.toUpperCase())
}

export function areDatesEqual(date1: Date | string | number, date2: Date | string | number) {
  if (typeof date1 === "string" || typeof date1 === "number") {
    date1 = new Date(date1)
  }
  if (typeof date2 === "string" || typeof date2 === "number") {
    date2 = new Date(date2)
  }
  return (
    date1.getFullYear() === date2.getFullYear() &&
    date1.getMonth() === date2.getMonth() &&
    date1.getDate() === date2.getDate()
  )
}

export function formatDate(date: Date | string | number) {
  if (typeof date === "string" || typeof date === "number") {
    return new Date(date)
  }
  return date
}

export function getUnixTimestamp(date: Date | string | number): number {
  if (typeof date === "string" || typeof date === "number") {
    const timestamp = Math.floor(new Date(date).getTime() / 1000)
    // Adds 1 second to the timestamp as 0 is the ignored value for the date proof
    return timestamp === 0 ? timestamp + 1 : timestamp
  }
  const timestamp = Math.floor(date.getTime() / 1000)
  // Adds 1 second to the timestamp as 0 is the ignored value for the date proof
  return timestamp === 0 ? timestamp + 1 : timestamp
}

export function getTodayTimestamp(): number {
  const today = Date.UTC(
    new Date().getUTCFullYear(),
    new Date().getUTCMonth(),
    new Date().getUTCDate(),
    0,
    0,
    0,
    0,
  )

  return Math.floor(today / 1000)
}

export function getNowTimestamp(): number {
  const now = Date.UTC(
    new Date().getUTCFullYear(),
    new Date().getUTCMonth(),
    new Date().getUTCDate(),
    new Date().getUTCHours(),
    new Date().getUTCMinutes(),
    new Date().getUTCSeconds(),
  )
  return Math.floor(now / 1000)
}

export function formatQueryResultDates(queryResult: QueryResult) {
  // Iterate over the query result and format the dates
  for (const key in queryResult) {
    const value = queryResult[key as keyof QueryResult]

    // Only format dates for birthdate and expiry_date credentials
    if ((key === "birthdate" || key === "expiry_date") && value && typeof value === "object") {
      // Handle eq.expected
      if ("eq" in value && value.eq) {
        value.eq.expected = formatDate(value.eq.expected) as any
      }

      // Handle gte.expected
      if ("gte" in value && value.gte) {
        value.gte.expected = formatDate(value.gte.expected) as any
      }

      // Handle gt.expected
      if ("gt" in value && value.gt) {
        value.gt.expected = formatDate(value.gt.expected) as any
      }

      // Handle lte.expected
      if ("lte" in value && value.lte) {
        value.lte.expected = formatDate(value.lte.expected) as any
      }

      // Handle lt.expected
      if ("lt" in value && value.lt) {
        value.lt.expected = formatDate(value.lt.expected) as any
      }

      // Handle range.expected
      if ("range" in value && value.range && Array.isArray(value.range.expected)) {
        const [start, end] = value.range.expected
        value.range.expected = [formatDate(start), formatDate(end)] as any
      }

      // Handle disclose.result
      if ("disclose" in value && value.disclose) {
        value.disclose.result = formatDate(value.disclose.result) as any
      }
    }
  }
  return queryResult
}

export function numberToBytesBE(n: number | bigint, len: number): Uint8Array {
  return hexToBytes(n.toString(16).padStart(len * 2, "0"))
}

export function getHashAlgorithmLength(hashAlgorithm: HashAlgorithm): number {
  if (hashAlgorithm === "SHA-1") {
    return 20
  } else if (hashAlgorithm === "SHA-224") {
    return 28
  } else if (hashAlgorithm === "SHA-256") {
    return 32
  } else if (hashAlgorithm === "SHA-384") {
    return 48
  } else if (hashAlgorithm === "SHA-512") {
    return 64
  }
  throw new Error(`Unsupported hash algorithm: ${hashAlgorithm}`)
}

/**
 * Get the hash algorithm identifier from the length of the hash
 * Since only SHA1 and SHA2s are used, we can use the length to determine the hash algorithm safely
 * @param length - The length of the hash
 * @returns The hash algorithm identifier
 */
export function getHashAlgorithmIdentifierFromLength(length: number): number {
  if (length === 20) {
    return HASH_ALGORITHM_SHA1
  } else if (length === 28) {
    return HASH_ALGORITHM_SHA224
  } else if (length === 32) {
    return HASH_ALGORITHM_SHA256
  } else if (length === 48) {
    return HASH_ALGORITHM_SHA384
  } else if (length === 64) {
    return HASH_ALGORITHM_SHA512
  }
  throw new Error(`Unsupported hash algorithm length: ${length}`)
}

export { AggregateError, PromisePool } from "./promise-pool"

export async function withRetry<T>(
  operation: () => Promise<T>,
  retryCount: number = 3,
): Promise<T> {
  let lastError: any
  for (let attempt = 0; attempt <= retryCount; attempt++) {
    try {
      const result = await operation()
      return result
    } catch (error) {
      lastError = error
      const isLastAttempt = attempt === retryCount

      if (isLastAttempt) {
        throw error
      }

      // Exponential backoff: 100ms, 200ms, 400ms, etc.
      const delay = Math.min(100 * Math.pow(2, attempt), 5000)
      await new Promise((resolve) => setTimeout(resolve, delay))
    }
  }
  throw lastError
}

// Helper functions to convert between Uint8Array and hex strings
export function uint8ArrayToHex(arr: Uint8Array): string {
  return Array.from(arr)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
}

export function hexToUint8Array(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16)
  }
  return bytes
}
