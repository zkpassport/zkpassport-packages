import assert from "node:assert/strict"
import { test } from "node:test"

import type { ContractArtifact } from "@aztec-labs/aztec.js/abi"
import { AztecAddress } from "@aztec-labs/aztec.js/addresses"
import { Fr } from "@aztec-labs/aztec.js/fields"
import { getContractClassFromArtifact } from "@aztec-labs/stdlib/contract"
import type { ContractInstanceWithAddress } from "@aztec-labs/stdlib/contract"

import { ZKPassportRegistryArtifact } from "../src/artifact.ts"
import { registerDefaultZKPassportRegistry, registerZKPassportRegistry } from "../src/register.ts"
import { noirAddress, noirGlobal, noirSource } from "./noir-source.ts"

const ADDRESS = "0x2993422d9415492ab74a962d9884c7c5010edd30e05caaa6d2b98bfbc714c7f2"

function onChain(currentContractClassId: Fr, originalContractClassId = currentContractClassId) {
  return {
    address: AztecAddress.fromStringUnsafe(ADDRESS),
    originalContractClassId,
    currentContractClassId,
  } as unknown as ContractInstanceWithAddress
}

function nodeWith(instance: ContractInstanceWithAddress | undefined) {
  return { getContract: async () => instance }
}

/**
 * A wallet shaped like aztec.js 6.0's BaseWallet: artifacts keyed by class id, instances by address. The PXE resolves
 * an instance's current class from the chain, so a call only works when the artifact for that class is stored.
 */
function pxeWallet() {
  const artifacts = new Map<string, ContractArtifact>()
  const instances = new Map<string, ContractInstanceWithAddress>()
  const registered: ContractInstanceWithAddress[] = []
  return {
    artifacts,
    instances,
    registered,
    async registerContract(instance: ContractInstanceWithAddress, artifact: ContractArtifact) {
      registered.push(instance)
      artifacts.set((await getContractClassFromArtifact(artifact)).id.toString(), artifact)
      instances.set(instance.address.toString(), instance)
    },
    async getContractMetadata(address: AztecAddress) {
      return { instance: instances.get(address.toString()) }
    },
    async getContractClassMetadata(id: Fr) {
      return { isArtifactRegistered: artifacts.has(id.toString()) }
    },
  }
}

test("artifact loads and its contract class id computes", async () => {
  const cls = await getContractClassFromArtifact(ZKPassportRegistryArtifact)
  assert.ok(!cls.id.isZero())
})

test("registers when the on-chain class matches the artifact", async () => {
  const cls = await getContractClassFromArtifact(ZKPassportRegistryArtifact)
  const wallet = pxeWallet()
  await registerZKPassportRegistry(wallet, nodeWith(onChain(cls.id)), ADDRESS)
  assert.equal(wallet.registered.length, 1)
})

test("skips registration when the wallet has the instance and the current class's artifact", async () => {
  const cls = await getContractClassFromArtifact(ZKPassportRegistryArtifact)
  const wallet = pxeWallet()
  const node = nodeWith(onChain(cls.id))
  await registerZKPassportRegistry(wallet, node, ADDRESS)
  await registerZKPassportRegistry(wallet, node, ADDRESS)
  assert.equal(wallet.registered.length, 1)
})

test("registers the current artifact when the wallet knows the address under an older class", async () => {
  const current = (await getContractClassFromArtifact(ZKPassportRegistryArtifact)).id
  const old = new Fr(0x01dn)

  const wallet = pxeWallet()
  wallet.instances.set(ADDRESS, onChain(old))
  wallet.artifacts.set(old.toString(), { name: "ZKPassportRegistry" } as ContractArtifact)

  await registerZKPassportRegistry(wallet, nodeWith(onChain(current, old)), ADDRESS)

  assert.equal((await wallet.getContractClassMetadata(current)).isArtifactRegistered, true)
})

test("rejects a class mismatch with both ids in the message", async () => {
  await assert.rejects(
    registerZKPassportRegistry(pxeWallet(), nodeWith(onChain(new Fr(0xdeadn))), ADDRESS),
    /is class 0x[0-9a-f]*dead.*INITIAL_DELAY/s,
  )
})

test("rejects an address with no contract on the node", async () => {
  await assert.rejects(
    registerZKPassportRegistry(pxeWallet(), nodeWith(undefined), ADDRESS),
    /no contract at/,
  )
})

const VERIFY_NR = noirSource("verifier/src/verify.nr")
const noirField = (name: string) => Number(noirGlobal(VERIFY_NR, name, "(\\d+);"))

/** The rows of Noir's `REGISTRY_DEPLOYMENTS`, by the names of their globals. */
function noirDeployments() {
  const table = noirGlobal(VERIFY_NR, "REGISTRY_DEPLOYMENTS", "\\[([\\s\\S]*?)\\];")
  const rows = [...table.matchAll(/\(\w+, Option::(?:some\((\w+)\)|none\(\)), (\w+)\)/g)]
  return rows.map(([, version, registry]) => ({ version, registry }))
}

/** A node of the network with `rollupVersion`, with the registry deployed at `at`. */
function networkNode(rollupVersion: number, at: string, classId: Fr) {
  return {
    getVersion: async () => rollupVersion,
    getContract: async (address: AztecAddress) =>
      address.toString() === at
        ? ({
            address,
            originalContractClassId: classId,
            currentContractClassId: classId,
          } as unknown as ContractInstanceWithAddress)
        : undefined,
  }
}

test("with no address, registers the registry Noir verifies against on each live network", async () => {
  const cls = await getContractClassFromArtifact(ZKPassportRegistryArtifact)
  const live = noirDeployments().filter((d) => d.registry !== "LOCAL_NETWORK_REGISTRY_ADDRESS")
  assert.ok(live.length > 0, "REGISTRY_DEPLOYMENTS has no live network")
  for (const { version, registry } of live) {
    const address = noirAddress(VERIFY_NR, registry)
    const wallet = pxeWallet()
    await registerDefaultZKPassportRegistry(
      wallet,
      networkNode(noirField(version), address, cls.id),
    )
    assert.deepEqual([...wallet.instances.keys()], [address])
  }
})

for (const [network, rollupVersion] of [
  ["TXE", noirField("TXE_VERSION")],
  ["a local network", 2941362139],
] as const) {
  test(`with no address, registration on ${network} fails and asks for one`, async () => {
    await assert.rejects(
      registerDefaultZKPassportRegistry(
        pxeWallet(),
        networkNode(rollupVersion, ADDRESS, new Fr(1n)),
      ),
      /no default ZKPassport registry.*registerZKPassportRegistry/,
    )
  })
}
