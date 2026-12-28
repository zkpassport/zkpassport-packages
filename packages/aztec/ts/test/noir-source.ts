import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

const NOIR = new URL("../../noir/", import.meta.url)

/** A Noir source file of the workspace, by its path under `packages/aztec/noir/`. */
export const noirSource = (path: string) => readFileSync(new URL(path, NOIR), "utf8")

/** The value a Noir global is initialized with, as the first capture group of `value`. */
export function noirGlobal(source: string, name: string, value: string): string {
  const match = source.match(new RegExp(`global ${name}: [^=]+=\\s*${value}`))
  assert.ok(match, `${name} not found`)
  return match[1]
}

/** The address a Noir `AztecAddress` global holds. */
export const noirAddress = (source: string, name: string) =>
  noirGlobal(source, name, "AztecAddress::from_field\\(\\s*(0x[0-9a-f]{64})")
