import type { ContractArtifact } from "@aztec-labs/aztec.js/abi"
import { AztecAddress } from "@aztec-labs/aztec.js/addresses"
import type { Fr } from "@aztec-labs/aztec.js/fields"
import { getContractClassFromArtifact } from "@aztec-labs/stdlib/contract"
import type { ContractInstanceWithAddress } from "@aztec-labs/stdlib/contract"

import { ZKPassportRegistryArtifact } from "./artifact.ts"
import { defaultZKPassportRegistryAddress } from "./deployments.ts"

export interface RegistryNode {
  getContract(address: AztecAddress): Promise<ContractInstanceWithAddress | undefined>
}

/** A `RegistryNode` that also says which network it is on, as an aztec.js `AztecNode` does. */
export interface NetworkRegistryNode extends RegistryNode {
  /** The L1 chain id the network settles on. */
  getChainId(): Promise<number>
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
 * `registerZKPassportRegistry` for ZKPassport's registry on the node's network, found by its L1
 * chain id and rollup version as `defaultZKPassportRegistryAddress` finds it.
 *
 * On the Aztec testnet and mainnet the app needs no address. On TXE and a local network it throws:
 * the app deploys its own registry there and passes its address to `registerZKPassportRegistry`.
 */
export async function registerDefaultZKPassportRegistry(
  wallet: RegistryWallet,
  node: NetworkRegistryNode,
  artifact: ContractArtifact = ZKPassportRegistryArtifact,
): Promise<ContractInstanceWithAddress> {
  const [chainId, rollupVersion] = await Promise.all([node.getChainId(), node.getVersion()])
  const address = defaultZKPassportRegistryAddress(chainId, rollupVersion)
  return registerZKPassportRegistry(wallet, node, address, artifact)
}
