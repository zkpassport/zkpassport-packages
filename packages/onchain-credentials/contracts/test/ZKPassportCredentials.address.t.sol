// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {FaceMatchMode} from "@registry/lib/Types.sol";
import {PolicyEvaluatorV3} from "../src/PolicyEvaluatorV3.sol";
import {ZKPassportCredentialsTestBase} from "./ZKPassportCredentialsTestBase.sol";

/// The address a policy asks for, by the verification method behind it
contract ZKPassportCredentialsAddressTest is ZKPassportCredentialsTestBase {
    uint256 internal salt;

    function setUp() public {
        _deployWithMocks();
    }

    function _methods(uint256 a) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = a;
    }

    function _methods(uint256 a, uint256 b) internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = a;
        list[1] = b;
    }

    function _addressRequirements(bool addressRequired, uint256[] memory allowedAddressVerificationMethods)
        internal
        view
        returns (bytes memory)
    {
        PolicyEvaluatorV3.PolicyRequirements memory r = _emptyRequirements();
        r.addressRequired = addressRequired;
        r.allowedAddressVerificationMethods = allowedAddressVerificationMethods;
        return abi.encode(r);
    }

    function _createPolicy(bytes memory requirements) internal returns (uint256) {
        vm.prank(creator);
        return zkPassportCredentials.createPolicy(
            bytes32(++salt), requirements, 30 days, "https://policy.example/1", false, false, false, false
        );
    }

    function _issueWithAddress(uint256 policyId, uint256 method) internal {
        mockHelper.setAddressVerificationMethod(method);
        zkPassportCredentials.issue(policyId, _params());
    }

    function _expectAddressRefused(uint256 policyId, uint256 method) internal {
        mockHelper.setAddressVerificationMethod(method);
        vm.expectRevert(PolicyEvaluatorV3.PolicyEvaluator__AddressVerificationMethodNotAllowed.selector);
        zkPassportCredentials.issue(policyId, _params());
    }

    function testAPolicyWithoutAnAddressIssuesWithoutAnAddressProof() public {
        uint256 policyId = _createPolicy(_addressRequirements(false, new uint256[](0)));
        zkPassportCredentials.issue(policyId, _params());
        assertEq(zkPassportCredentials.balanceOf(wallet, policyId), 1);
    }

    function testAnAddressPolicyRefusesAProofWithoutAnAddress() public {
        uint256 policyId = _createPolicy(_addressRequirements(true, new uint256[](0)));
        vm.expectRevert("Address proof inputs not found");
        zkPassportCredentials.issue(policyId, _params());
    }

    function testAnEmptyAddressListAcceptsTier1Only() public {
        uint256 policyId = _createPolicy(_addressRequirements(true, new uint256[](0)));
        _expectAddressRefused(policyId, 200);
        _issueWithAddress(policyId, 100);
        assertEq(zkPassportCredentials.balanceOf(wallet, policyId), 1);
    }

    function testAWholeTierOrAnExactMethodAcceptsItsAddresses() public {
        uint256 tiers = _createPolicy(_addressRequirements(true, _methods(1, 2)));
        _issueWithAddress(tiers, 101);
        _issueWithAddress(tiers, 200);
        _issueWithAddress(tiers, 201);

        uint256 android = _createPolicy(_addressRequirements(true, _methods(201)));
        _expectAddressRefused(android, 200);
        _issueWithAddress(android, 201);
    }

    function testASelfDeclaredAddressNeverIssues() public {
        uint256 policyId = _createPolicy(_addressRequirements(true, _methods(1, 2)));
        _expectAddressRefused(policyId, 300);
        _expectAddressRefused(policyId, 301);
    }

    function testTheAddressIsCheckedAtTheProofsTime() public {
        uint256 policyId = _createPolicy(_addressRequirements(true, new uint256[](0)));
        vm.warp(30 days);
        mockHelper.setProofTimestamp(block.timestamp - 1 hours);
        _issueWithAddress(policyId, 100);
        assertEq(zkPassportCredentials.balanceOf(wallet, policyId), 1);
    }

    function testAddressMethodsAreRefusedAtCreationUnlessKnownAndBelowTier3() public {
        uint256[8] memory bad = [uint256(0), 3, 102, 103, 202, 300, 301, 999];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.expectRevert(PolicyEvaluatorV3.PolicyEvaluator__InvalidAddressVerificationMethods.selector);
            evaluator.validateRequirements(_addressRequirements(true, _methods(bad[i])));
        }
        evaluator.validateRequirements(_addressRequirements(true, _methods(1, 2)));
        evaluator.validateRequirements(_addressRequirements(true, _methods(101, 200)));
    }

    function testAddressMethodsWithoutAnAddressAreRefusedAtCreation() public {
        vm.expectRevert(PolicyEvaluatorV3.PolicyEvaluator__InvalidAddressVerificationMethods.selector);
        evaluator.validateRequirements(_addressRequirements(false, _methods(1)));
    }

    function testIdentityChecksStillApply() public {
        PolicyEvaluatorV3.PolicyRequirements memory r = _emptyRequirements();
        r.addressRequired = true;
        r.faceMatchMode = FaceMatchMode.STRICT;
        uint256 policyId = _createPolicy(abi.encode(r));
        mockHelper.setFaceMatchOk(false);
        mockHelper.setAddressVerificationMethod(100);
        vm.expectRevert(PolicyEvaluatorV3.PolicyEvaluator__FaceMatchRequirementNotMet.selector);
        zkPassportCredentials.issue(policyId, _params());
    }
}
