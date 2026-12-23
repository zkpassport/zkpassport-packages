import type { ContractArtifact } from "@aztec-labs/aztec.js/abi"
import { AztecAddress } from "@aztec-labs/aztec.js/addresses"
import type { Fr } from "@aztec-labs/aztec.js/fields"
import { getContractClassFromArtifact } from "@aztec-labs/stdlib/contract"
import type { ContractInstanceWithAddress } from "@aztec-labs/stdlib/contract"
import { getNetworkConstants } from "@zkpassport/registry"
import { CHAIN_IDS } from "@zkpassport/utils"

import { ZKPassportRegistryArtifact } from "./artifact.ts"

export interface RegistryNode {
  getContract(address: AztecAddress): Promise<ContractInstanceWithAddress | undefined>
}

/** A `RegistryNode` that also says which network it is on, as an aztec.js `AztecNode` does. */
export interface NetworkRegistryNode extends RegistryNode {
  /** The network's rollup version. */
  getVersion(): Promise<number>
}

/** The slice of an aztec.js `Wallet` that registration uses. */
export interface RegistryWallet {
  registerContract(
    instance: ContractInstanceWithAddress,
    artifact: ContractArtifact,
  ): Promise<unknown>
  getContractMetadata(address: AztecAddress): Promise<{ instance?: unknown }>
  getContractClassMetadata(id: Fr): Promise<{ isArtifactRegistered: boolean }>
}

/**
 * Register the shared ZKPassportRegistry's artifact with the wallet's PXE.
 *
 * Any app whose verifier calls `verify_zkpassport_proof*` needs this once per
 * wallet: the verifier privately `.view()`s the registry, and the PXE executes
 * that call locally during simulation/proving.
 *
 * Registration is skipped only when the wallet reports both the registry's
 * instance and the artifact of its current class. After the registry is
 * upgraded, a wallet that still holds the old class's artifact is registered
 * again with the current one.
 */
export async function registerZKPassportRegistry(
  wallet: RegistryWallet,
  node: RegistryNode,
  registryAddress: AztecAddress | string,
  artifact: ContractArtifact = ZKPassportRegistryArtifact,
): Promise<ContractInstanceWithAddress> {
  const address =
    typeof registryAddress === "string"
      ? AztecAddress.fromStringUnsafe(registryAddress)
      : registryAddress

  const instance = await node.getContract(address)
  if (!instance) {
    throw new Error(
      `no contract at ${address.toString()} on this node — wrong network, or the registry is not deployed there`,
    )
  }

  const expected = (await getContractClassFromArtifact(artifact)).id
  if (!instance.currentContractClassId.equals(expected)) {
    throw new Error(
      `ZKPassportRegistry artifact is class ${expected.toString()} but the registry at ` +
        `${address.toString()} is class ${instance.currentContractClassId.toString()} — ` +
        `swap in the artifact of the deployed build (a different INITIAL_DELAY is a different class)`,
    )
  }

  // The PXE resolves the current class from chain state and looks its artifact up by class id, so
  // knowing the address is not enough once `update_to` has moved the registry to a new class.
  const [{ instance: known }, { isArtifactRegistered }] = await Promise.all([
    wallet.getContractMetadata(address),
    wallet.getContractClassMetadata(expected),
  ])
  if (known && isArtifactRegistered) return instance
  await wallet.registerContract(instance, artifact)
  return instance
}

/**
 * `registerZKPassportRegistry` for ZKPassport's registry on the node's network. The rollup version
 * names the network, as in a proof bound to it, and `@zkpassport/registry` has the address.
 *
 * It works on the Aztec testnet and mainnet. On another network, such as a local one, it throws:
 * pass the address of the registry the app verifies against to `registerZKPassportRegistry`.
 */
export async function registerDefaultZKPassportRegistry(
  wallet: RegistryWallet,
  node: NetworkRegistryNode,
  artifact: ContractArtifact = ZKPassportRegistryArtifact,
): Promise<ContractInstanceWithAddress> {
  const rollupVersion = await node.getVersion()
  // Not every known id is an Aztec network's: TXE's rollup version is Ethereum's chain id
  if (rollupVersion !== CHAIN_IDS.aztec && rollupVersion !== CHAIN_IDS.aztec_testnet) {
    throw new Error(
      `no default ZKPassport registry on this network (rollup version ${rollupVersion}): pass a ` +
        `registry's address to registerZKPassportRegistry`,
    )
  }
  const { rootRegistry } = getNetworkConstants(rollupVersion)
  return registerZKPassportRegistry(wallet, node, rootRegistry, artifact)
}
