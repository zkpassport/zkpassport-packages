import { AztecAddress } from "@aztec-labs/aztec.js/addresses"

/** The local network registry's address in TXE and on a local network. */
const LOCAL_NETWORK_REGISTRY_ADDRESS =
  "0x1127d640c6cab8a620b0a99f4823d04a19df04b6231bd6560823cb0bcbd9f0f1"

/**
 * ZKPassport's registry deployments, as `REGISTRY_DEPLOYMENTS` in `noir/verifier/src/verify.nr`
 * lists them: the L1 chain id the network settles on, its rollup version (none matches every
 * version on that chain), and the registry's address. `test/deployments.test.ts` fails when the two
 * differ.
 */
const REGISTRY_DEPLOYMENTS: readonly {
  chainId: number
  rollupVersion?: number
  address: string
}[] = [
  { chainId: 1, rollupVersion: 1, address: LOCAL_NETWORK_REGISTRY_ADDRESS },
  { chainId: 31337, address: LOCAL_NETWORK_REGISTRY_ADDRESS },
  {
    chainId: 11155111,
    rollupVersion: 679261766,
    address: "0x019de2b2c83e178733dce20707949a17ec3465caba6ccd24b3d861f151bf0f30",
  },
  {
    chainId: 1,
    rollupVersion: 2070860440,
    address: "0x1478d06759c62f151751aa08e2ce8950dd49e9891c40b9a93774a4686000e8fc",
  },
]

/**
 * ZKPassport's registry on the network with L1 chain id `chainId` and rollup version
 * `rollupVersion`: the registry that `verify_zkpassport_proof` and `registry_or` use on the Aztec
 * testnet and mainnet.
 *
 * Throws on TXE and a local network, where an app verifies against a registry it deploys itself and
 * passes that registry's address, and on any network without a ZKPassport registry.
 */
export function defaultZKPassportRegistryAddress(
  chainId: number,
  rollupVersion: number,
): AztecAddress {
  // The last matching row wins, as in Noir's `default_registry`
  const deployment = REGISTRY_DEPLOYMENTS.filter(
    (d) =>
      d.chainId === chainId && (d.rollupVersion === undefined || d.rollupVersion === rollupVersion),
  ).at(-1)
  if (!deployment) {
    throw new Error(
      `no default ZKPassport registry on this network (L1 chain id ${chainId}, rollup version ` +
        `${rollupVersion})`,
    )
  }
  if (deployment.address === LOCAL_NETWORK_REGISTRY_ADDRESS) {
    throw new Error(
      `a local network has no default ZKPassport registry (L1 chain id ${chainId}): pass the ` +
        `address of the registry the app deployed to registerZKPassportRegistry`,
    )
  }
  return AztecAddress.fromStringUnsafe(deployment.address)
}
