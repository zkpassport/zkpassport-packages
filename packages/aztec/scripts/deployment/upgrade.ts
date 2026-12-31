/**
 * Upgrade ZKPassportRegistry on an Aztec network to the class compiled in ../noir/target.
 *
 * The registry's admin calls `update_to(class id)`, which takes effect after the contract's
 * update delay (24 hours unless `set_update_delay` changed it). The registry keeps its address
 * and storage, so its roots, vks, versions and config carry over. `update_to` reverts unless
 * the class is published, so the script publishes it first when the node doesn't know it.
 *
 * Re-runs are safe: a registry already on the class, or with an upgrade to it pending, is
 * reported and left alone.
 *
 * Preferred entry point: ./upgrade.sh <network>, which compiles the registry first.
 *
 * Env:
 *   REGISTRY_ADMIN_SECRET        REQUIRED: secret of the account holding the admin role
 *   ZKPASSPORT_REGISTRY_ADDRESS  REQUIRED: the registry to upgrade
 *   AZTEC_NODE_URL               node RPC (default per network, same as the deploy scripts)
 *   SALT                         admin account salt (default 0)
 *   DRY_RUN                      run every check and the fee estimate, then stop before any
 *                                transaction
 *
 * Fees: testnet's SponsoredFPC. On mainnet the admin pays with its own Fee Juice, which must
 * be bridged from L1 first (see deploy-mainnet.ts).
 */
import { AztecAddress } from "@aztec-labs/aztec.js/addresses"
import type { ContractFunctionInteraction } from "@aztec-labs/aztec.js/contracts"
import { publishContractClass } from "@aztec-labs/aztec.js/deployment"
import { SponsoredFeePaymentMethod } from "@aztec-labs/aztec.js/fee"
import { Fr } from "@aztec-labs/aztec.js/fields"
import { FeeJuiceContract, ProtocolContractAddress } from "@aztec-labs/aztec.js/protocol"
import { DEFAULT_UPDATE_DELAY, UPDATED_CLASS_IDS_SLOT } from "@aztec-labs/constants"
import { getContractClassFromArtifact } from "@aztec-labs/stdlib/contract"
import { DelayedPublicMutableValues } from "@aztec-labs/stdlib/delayed-public-mutable"
import { deriveStorageSlotInMap } from "@aztec-labs/stdlib/hash"
import type { EmbeddedWallet } from "@aztec-labs/wallets/embedded"
import { ZKPassportRegistryContract } from "../artifacts/ZKPassportRegistry.js"
import {
  type Network,
  type NodeClient,
  WAIT,
  connectAndCheckNode,
  createEphemeralWallet,
  defaultNodeUrl,
  deriveSchnorrAccount,
  requiredSecret,
  saltFromEnv,
  verifySponsoredFPC,
  writeDeploymentRecord,
} from "./common.js"

const ONE_FJ = 10n ** 18n

/** Estimated cost → required balance: covers base-fee drift between estimate and send. */
const FEE_BUFFER_NUMERATOR = 2n

async function main() {
  const network = process.argv[2] as Network
  if (network !== "testnet" && network !== "mainnet") {
    throw new Error(`usage: upgrade.ts <testnet|mainnet> (got "${process.argv[2]}")`)
  }
  const adminSecret = requiredSecret("REGISTRY_ADMIN_SECRET")
  const registryAddress = requiredAddress("ZKPASSPORT_REGISTRY_ADDRESS")
  const nodeUrl = process.env.AZTEC_NODE_URL ?? defaultNodeUrl(network)

  const { node, nodeVersion } = await connectAndCheckNode(nodeUrl, network)

  const artifact = ZKPassportRegistryContract.artifact
  const { id: classId } = await getContractClassFromArtifact(artifact)
  const instance = await node.getContract(registryAddress)
  if (!instance) {
    throw new Error(`no contract at ${registryAddress}`)
  }
  console.log(`registry ${registryAddress}`)
  console.log(`  current class: ${instance.currentContractClassId}`)
  console.log(`  target class:  ${classId} (../noir/target)`)

  if (instance.currentContractClassId.equals(classId)) {
    console.log("the registry already runs the target class: nothing to do")
    return
  }

  const pending = await readPendingUpdate(node, registryAddress)
  console.log(`  update delay:  ${pending.delay}s`)
  if (pending.classId) {
    if (pending.classId.equals(classId)) {
      console.log(
        `the upgrade to the target class is already pending: it takes effect at ${formatTime(pending.at)}`,
      )
      return
    }
    throw new Error(
      `an upgrade to class ${pending.classId} is pending, taking effect at ${formatTime(pending.at)}: resolve it first`,
    )
  }

  const wallet = await createEphemeralWallet(nodeUrl, true)
  const admin = await deriveSchnorrAccount(wallet, adminSecret, saltFromEnv())
  const registryAdmin = AztecAddress.fromFieldUnsafe(
    await node.getPublicStorageAt("latest", registryAddress, artifact.storageLayout.admin.slot),
  )
  if (!admin.address.equals(registryAdmin)) {
    throw new Error(
      `REGISTRY_ADMIN_SECRET is for ${admin.address}, but the registry's admin is ${registryAdmin}`,
    )
  }
  console.log(`admin: ${admin.address}`)

  // update_to is a public call, so the wallet needs only the ABI, not the class the registry runs
  await wallet.registerContract(instance, artifact)
  const registry = await ZKPassportRegistryContract.at(registryAddress, wallet)

  let fee: { paymentMethod: SponsoredFeePaymentMethod } | undefined
  if (network === "testnet") {
    const fpc = await verifySponsoredFPC(node, wallet)
    fee = { paymentMethod: new SponsoredFeePaymentMethod(fpc.address) }
  }

  const classPublished = Boolean(await node.getContractClass(classId))
  console.log(`target class published: ${classPublished ? "yes" : "no, publishing it first"}`)

  const steps: { name: string; interaction: ContractFunctionInteraction }[] = []
  if (!classPublished) {
    steps.push({
      name: "publish the class",
      interaction: await publishContractClass(wallet, artifact),
    })
  }
  steps.push({ name: `update_to(${classId})`, interaction: registry.methods.update_to(classId) })

  // update_to can only be simulated once the class is published
  const estimated = classPublished ? steps : steps.slice(0, 1)
  let cost = 0n
  for (const step of estimated) {
    const stepCost = await estimateCost(node, step.interaction, admin.address)
    console.log(`estimated cost of ${step.name}: ${fj(stepCost)}`)
    cost += stepCost
  }
  if (!classPublished) {
    console.log("update_to is estimated after the class is published")
  }

  if (!fee) {
    const balance = await feeJuiceBalance(wallet, admin.address)
    console.log(
      `admin Fee Juice: ${fj(balance)}; needs ${fj(cost * FEE_BUFFER_NUMERATOR)} for the estimate above`,
    )
    if (balance < cost * FEE_BUFFER_NUMERATOR) {
      const message = `bridge Fee Juice from L1 to ${admin.address} first (see deploy-mainnet.ts)`
      if (process.env.DRY_RUN) {
        console.log(`not enough Fee Juice: ${message}`)
      } else {
        throw new Error(message)
      }
    }
  }

  if (process.env.DRY_RUN) {
    console.log("DRY_RUN set: all checks passed, stopping before any transaction")
    return
  }

  const txHashes: Record<string, string> = {}
  for (const step of steps) {
    if (step.name.startsWith("update_to") && !fee) {
      const updateCost = await estimateCost(node, step.interaction, admin.address)
      const balance = await feeJuiceBalance(wallet, admin.address)
      console.log(
        `estimated cost of ${step.name}: ${fj(updateCost)}; admin Fee Juice: ${fj(balance)}`,
      )
      if (balance < updateCost * FEE_BUFFER_NUMERATOR) {
        throw new Error(
          `bridge Fee Juice from L1 to ${admin.address}, then re-run: the class is published`,
        )
      }
    }

    console.log(`sending ${step.name} (client-side proving, takes minutes)...`)
    const { receipt } = await step.interaction.send({
      from: admin.address,
      ...(fee ? { fee } : {}),
      wait: WAIT,
    })
    txHashes[step.name] = receipt.txHash.toString()
    console.log(`  mined: ${receipt.txHash}`)
  }

  const scheduled = await readPendingUpdate(node, registryAddress)
  if (!scheduled.classId?.equals(classId)) {
    throw new Error("update_to was mined, but no upgrade to the target class is pending")
  }
  console.log(`upgrade scheduled: the registry runs ${classId} from ${formatTime(scheduled.at)}`)

  writeDeploymentRecord(`${network}-upgrade.json`, {
    network,
    nodeUrl,
    nodeVersion,
    registry: registryAddress.toString(),
    fromClass: instance.currentContractClassId.toString(),
    toClass: classId.toString(),
    takesEffectAt: formatTime(scheduled.at),
    txHashes,
    sentAt: new Date().toISOString(),
  })
}

function requiredAddress(envVar: string): AztecAddress {
  const env = process.env[envVar]
  if (!env) {
    console.error(`${envVar} is required`)
    process.exit(1)
  }
  return AztecAddress.fromStringUnsafe(env)
}

/**
 * The contract's scheduled class change in the ContractInstanceRegistry, if one is still to take
 * effect, and the update delay in force.
 */
async function readPendingUpdate(
  node: NodeClient,
  address: AztecAddress,
): Promise<{ classId?: Fr; at: bigint; delay: bigint }> {
  const slot = await deriveStorageSlotInMap(new Fr(UPDATED_CLASS_IDS_SLOT), address)
  const values = await DelayedPublicMutableValues.readFromTree(slot, (storageSlot) =>
    node.getPublicStorageAt(
      "latest",
      ProtocolContractAddress.ContractInstanceRegistry,
      storageSlot,
    ),
  )
  const block = await node.getBlockData("latest")
  if (!block) {
    throw new Error("the node returned no latest block")
  }
  const now = block.header.globalVariables.timestamp

  const { sdc } = values
  const delay =
    (now >= sdc.timestampOfChange ? (sdc.post ?? sdc.pre) : sdc.pre) ?? BigInt(DEFAULT_UPDATE_DELAY)
  const at = values.svc.timestampOfChange
  return at > now ? { classId: values.svc.post[0], at, delay } : { at, delay }
}

async function estimateCost(
  node: NodeClient,
  interaction: ContractFunctionInteraction,
  from: AztecAddress,
): Promise<bigint> {
  const simulation = await interaction.simulate({
    from,
    skipFeeEnforcement: true,
    includeMetadata: true,
  })
  const { daGas, l2Gas } = (
    simulation as unknown as { gasUsed: { billedGas: { daGas: number; l2Gas: number } } }
  ).gasUsed.billedGas
  const fees = await node.getCurrentMinFees()
  return BigInt(daGas) * fees.feePerDaGas + BigInt(l2Gas) * fees.feePerL2Gas
}

async function feeJuiceBalance(wallet: EmbeddedWallet, address: AztecAddress): Promise<bigint> {
  const { result } = await FeeJuiceContract.withWallet(wallet)
    .methods.balance_of_public(address)
    .simulate({ from: address })
  return BigInt(result.toString())
}

function fj(wei: bigint): string {
  const whole = wei / ONE_FJ
  const fraction = ((wei % ONE_FJ) * 10000n) / ONE_FJ
  return `${whole}.${fraction.toString().padStart(4, "0")} FJ`
}

function formatTime(seconds: bigint): string {
  return new Date(Number(seconds) * 1000).toISOString()
}

main()
  .then(() => process.exit(0))
  .catch((e) => {
    console.error(e)
    process.exit(1)
  })
