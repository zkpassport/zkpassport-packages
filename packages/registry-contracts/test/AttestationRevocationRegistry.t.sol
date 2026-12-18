// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {AttestationRevocationRegistry} from "../src/registries/AttestationRevocationRegistry.sol";

contract AttestationRevocationRegistryTest is Test {
    AttestationRevocationRegistry registry;
    address oracle = makeAddr("oracle");
    bytes32 constant ROOT_1 = bytes32(uint256(1));
    bytes32 constant ROOT_2 = bytes32(uint256(2));
    uint256 constant T1 = 1_800_000_000;
    uint256 constant T2 = T1 + 1 days;

    function setUp() public {
        registry = new AttestationRevocationRegistry(makeAddr("admin"), oracle, makeAddr("guardian"));
        vm.startPrank(oracle);
        registry.updateRoot(ROOT_1, bytes32(0), T1, 1, bytes32(0));
        registry.updateRoot(ROOT_2, ROOT_1, T2, 1, bytes32(0));
        vm.stopPrank();
    }

    function testSupersededRootStaysValidForSevenDays() public view {
        assertEq(registry.treeHeight(), 20);
        assertTrue(registry.isRootValid(ROOT_2, T2 + 365 days));
        assertTrue(registry.isRootValid(ROOT_1, T2 + 7 days - 1));
        assertFalse(registry.isRootValid(ROOT_1, T2 + 7 days));
    }

    function testRevokedRootStopsAtOnce() public {
        vm.prank(oracle);
        registry.setRevocationStatus(ROOT_1, true);
        assertFalse(registry.isRootValid(ROOT_1, T2));
    }
}
