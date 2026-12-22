/**
 * A credential that requires an address, end to end on a fork of Sepolia:
 *
 *   ZKPassportCredentials and a dev-mode PolicyEvaluatorV3 deployed on the fork → a policy that
 *   requires a tier 1 address → SDK request() for that policy's scope → bridge → headless app proves
 *   the address the mock passport's DG11 signs, in one outer EVM proof → issue()
 *
 * No circuits release has the address circuits yet, so these tests run only on packaged circuits
 * that do (LOCAL_CIRCUITS_DIR).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  type CredentialPolicyRequirements,
  CredentialsClient,
  type CredentialsCall,
  credentialQueryFromRequirements,
  PolicyEvaluatorV3Abi,
} from "@zkpassport/onchain-credentials"
import { VerificationTier } from "@zkpassport/utils"
import {
  type Abi,
  type Address,
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  http,
  parseEventLogs,
} from "viem"
import type { HeadlessApp } from "../src/headless-app"
import { localCircuitsHave } from "../src/packaged-circuits"
import { startTestEnv, type TestEnv } from "../src/test-env"
import { CHIP_ADDRESS_CIRCUIT, createMockPassportWithAddress } from "../src/utils"

const ADMIN: Address = "0x00000000000000000000000000000000000ad111"
const POLICY_OWNER: Address = "0x0000000000000000000000000000000000000111"
const WALLET: Address = "0x0000000000000000000000000000000000000222"
const SALT = `0x${"00".repeat(31)}01` as const

const requiringAddress = (allowedVerificationMethods: number[]): CredentialPolicyRequirements => ({
  minAge: 0,
  includedNationalities: [],
  excludedNationalities: [],
  address: { allowedVerificationMethods },
})

describe.skipIf(!localCircuitsHave(CHIP_ADDRESS_CIRCUIT))(
  "a credential that requires an address, end to end on a Sepolia fork",
  () => {
    let testEnv: TestEnv
    let credentials: CredentialsClient
    let publicClient: ReturnType<typeof createPublicClient>
    let policyId: bigint
    let scope: string
    let app: HeadlessApp

    /** The error a call made by `account` reverts with, decoded with the evaluator's errors too */
    const revertOf = async (call: CredentialsCall, account: Address) => {
      const error = await publicClient
        .simulateContract({
          ...call,
          abi: [...call.abi, ...PolicyEvaluatorV3Abi] as Abi,
          account,
        })
        .then(
          () => undefined,
          (reason: unknown) => reason,
        )
      expect(error).toBeInstanceOf(BaseError)
      const revert = (error as BaseError).walk(
        (cause) => cause instanceof ContractFunctionRevertedError,
      ) as ContractFunctionRevertedError | null
      return revert?.data?.errorName
    }

    const issueCall = () => {
      const { proofs } = app.request.result()!
      const proof = proofs.find((candidate) => candidate.name?.startsWith("outer_evm"))!
      const params = testEnv.getSolidityVerifierParameters({ proof, scope })
      return credentials.buildIssueCall({ policyId, params })
    }

    beforeAll(async () => {
      testEnv = await startTestEnv()
      publicClient = createPublicClient({ transport: http(testEnv.fork.rpcUrl) })

      const address = await testEnv.fork.deployCredentials({
        rootVerifier: testEnv.rootVerifier,
        domain: testEnv.domain,
        admin: ADMIN,
      })
      credentials = new CredentialsClient({ client: publicClient, address })
      const createPolicy = credentials.buildCreatePolicyCall({
        salt: SALT,
        requirements: requiringAddress([VerificationTier.GOVERNMENT_SIGNED]),
        credentialDuration: 86_400n,
        metadataURL: "https://zkpassport.id/e2e.json",
        enforceUniqueness: false,
        ownerEditable: true,
      })
      const receipt = await testEnv.fork.sendAs(POLICY_OWNER, createPolicy)
      const [created] = parseEventLogs({
        abi: createPolicy.abi,
        eventName: "PolicyCreated",
        logs: receipt.logs,
      })
      policyId = created.args.policyId
      scope = await credentials.policyScope(policyId)

      app = await testEnv.runHeadlessApp({
        passport: createMockPassportWithAddress(),
        query: (query) =>
          query.address().bind("user_address", WALLET).bind("chain", "ethereum_sepolia"),
        mode: "compressed-evm",
        request: {
          scope,
          allowedAddressVerificationMethods: [VerificationTier.GOVERNMENT_SIGNED],
        },
      })
    }, 600_000)

    afterAll(() => testEnv?.stop())

    test("the request asks for what the policy requires, bound to the wallet", async () => {
      const requirements = await credentials.getRequirements(await credentials.getPolicy(policyId))

      expect(app.request.query).toEqual({
        ...credentialQueryFromRequirements(requirements),
        bind: { user_address: WALLET, chain: "ethereum_sepolia" },
      })
      expect(app.request.generatedProofs().map((proof) => proof.name)).toEqual([
        "outer_evm_count_5",
      ])
    })

    test("a policy cannot accept a self-declared address", async () => {
      for (const methods of [[VerificationTier.SELF_DECLARED], [300], [301]]) {
        const createPolicy = credentials.buildCreatePolicyCall({
          salt: `0x${"00".repeat(31)}02`,
          requirements: requiringAddress(methods),
          credentialDuration: 86_400n,
          metadataURL: "",
          enforceUniqueness: false,
        })
        expect(await revertOf(createPolicy, POLICY_OWNER)).toBe(
          "PolicyEvaluator__InvalidAddressVerificationMethods",
        )
      }
    })

    test("a policy that accepts only tier 2 addresses refuses the chip's address", async () => {
      await testEnv.fork.sendAs(
        POLICY_OWNER,
        credentials.buildSetRequirementsCall(
          policyId,
          requiringAddress([VerificationTier.DEVICE_ATTESTED]),
        ),
      )

      expect(await revertOf(issueCall(), WALLET)).toBe(
        "PolicyEvaluator__AddressVerificationMethodNotAllowed",
      )
    }, 60_000)

    test("a policy that accepts tier 1 addresses issues the credential to the bound wallet", async () => {
      await testEnv.fork.sendAs(
        POLICY_OWNER,
        credentials.buildSetRequirementsCall(
          policyId,
          requiringAddress([VerificationTier.GOVERNMENT_SIGNED]),
        ),
      )

      const call = issueCall()
      const receipt = await testEnv.fork.sendAs(WALLET, call)

      const [issued] = parseEventLogs({
        abi: call.abi,
        eventName: "CredentialIssued",
        logs: receipt.logs,
      })
      expect(issued.args.wallet.toLowerCase()).toBe(WALLET)
      expect(issued.args.policyId).toBe(policyId)
      expect(await credentials.balanceOf(WALLET, policyId)).toBe(1n)
    }, 60_000)
  },
)
