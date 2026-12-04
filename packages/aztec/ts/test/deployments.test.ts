import assert from "node:assert/strict"
import { test } from "node:test"

import { defaultZKPassportRegistryAddress } from "../src/deployments.ts"
import { noirAddress, noirGlobal, noirSource } from "./noir-source.ts"

const VERIFY_NR = noirSource("verifier/src/verify.nr")
const LOCAL_NETWORK_REGISTRY_ADDRESS = noirAddress(
  noirSource("registry_contract/src/local_network_registry.nr"),
  "LOCAL_NETWORK_REGISTRY_ADDRESS",
)

const field = (name: string) => Number(noirGlobal(VERIFY_NR, name, "(\\d+);"))
const address = (name: string) =>
  name === "LOCAL_NETWORK_REGISTRY_ADDRESS"
    ? LOCAL_NETWORK_REGISTRY_ADDRESS
    : noirAddress(VERIFY_NR, name)

/** The rows of Noir's `REGISTRY_DEPLOYMENTS`, with each global read from the Noir source. */
function noirDeployments() {
  const table = VERIFY_NR.match(/global REGISTRY_DEPLOYMENTS: [^=]+= \[([\s\S]*?)\];/)
  assert.ok(table, "REGISTRY_DEPLOYMENTS not found")
  const rows = [...table[1].matchAll(/\((\w+), Option::(?:some\((\w+)\)|none\(\)), (\w+)\)/g)]
  assert.ok(rows.length > 0, "REGISTRY_DEPLOYMENTS has no rows")
  return rows.map(([, chainId, version, registry]) => ({
    chainId: field(chainId),
    rollupVersion: version === undefined ? undefined : field(version),
    address: address(registry),
  }))
}

test("each network in Noir's REGISTRY_DEPLOYMENTS has Noir's registry, or none if it is local", () => {
  for (const { chainId, rollupVersion, address } of noirDeployments()) {
    // A row with no version matches any version
    const version = rollupVersion ?? 12345
    if (address === LOCAL_NETWORK_REGISTRY_ADDRESS) {
      assert.throws(() => defaultZKPassportRegistryAddress(chainId, version), /local network/)
    } else {
      assert.equal(defaultZKPassportRegistryAddress(chainId, version).toString(), address)
    }
  }
})

test("another rollup version on the testnet's L1 has no default registry", () => {
  assert.throws(
    () => defaultZKPassportRegistryAddress(field("TESTNET_CHAIN_ID"), field("TESTNET_VERSION") + 1),
    /no default ZKPassport registry on this network/,
  )
})
