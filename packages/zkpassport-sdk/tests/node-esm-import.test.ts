import { describe, expect, it } from "bun:test"
import { spawnSync } from "node:child_process"
import pkg from "../package.json"

const entryPoints = Object.keys(pkg.exports).map((subpath) => subpath.replace(/^\./, pkg.name))

describe("ES module build in Node", () => {
  it.each(entryPoints)(
    "imports %s",
    (entryPoint) => {
      // Bun accepts imports that Node's ES module loader refuses, so this imports the last build of the package with Node itself
      const { status, stderr } = spawnSync(
        "node",
        ["--input-type=module", "--eval", `await import(${JSON.stringify(entryPoint)})`],
        { cwd: import.meta.dir, encoding: "utf8" },
      )
      expect({ status, stderr }).toMatchObject({ status: 0 })
    },
    30_000,
  )
})
