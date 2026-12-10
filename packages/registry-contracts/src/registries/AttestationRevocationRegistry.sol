// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
/*
 ______ _     _  _____  _______ _______ _______  _____   _____   ______ _______
  ____/ |____/  |_____] |_____| |______ |______ |_____] |     | |_____/    |
 /_____ |    \_ |       |     | ______| ______| |       |_____| |    \_    |

*/

pragma solidity ^0.8.30;

import {RegistryInstance} from "../RegistryInstance.sol";
import {RootValidationMode} from "../IRegistryInstance.sol";

/**
 * @title AttestationRevocationRegistry
 * @dev Roots of the ordered Merkle tree the Android face match circuits check a device against.
 * Its leaves are typed: the attestation certificate serial numbers Google's status list revokes,
 * which each intermediate certificate of the attestation chain must be absent from, the verified
 * boot keys accepted for a user-installed OS, and the certificates the app is signed with. A root
 * stays valid until it is revoked: a new boot key or app signer leaves older roots usable, while a
 * new revocation or a removed entry revokes them.
 */
contract AttestationRevocationRegistry is RegistryInstance {
    constructor(address _admin, address _oracle, address _guardian)
        RegistryInstance(_admin, _oracle, _guardian, 20, RootValidationMode.VALID_UNTIL_REVOKED, 0)
    {}
}
