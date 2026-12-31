// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
/*
 ______ _     _  _____  _______ _______ _______  _____   _____   ______ _______
  ____/ |____/  |_____] |_____| |______ |______ |_____] |     | |_____/    |
 /_____ |    \_ |       |     | ______| ______| |       |_____| |    \_    |

*/

pragma solidity ^0.8.30;

import {AppAttest, RegistryID} from "./Constants.sol";
import {RootRegistry} from "../RootRegistry.sol";
import {VerificationMethod} from "./VerificationMethods.sol";
import {Environment, FaceMatchMode} from "./Types.sol";

/**
 * @notice A service can accept proofs from its own app next to the ZKPassport apps. ZKPassport lists
 *         the app for the service's domain once it has checked who owns the domain.
 */
library ClientApp {
    /// @param scopeHash The proof's scope, which is the hash of the service's domain
    function isAllowed(RootRegistry rootRegistry, bytes32 scopeHash, bytes32 appIdHash) internal view returns (bool) {
        return scopeHash != bytes32(0) && rootRegistry.config(configKey(scopeHash, appIdHash)) != bytes32(0);
    }

    /// @notice The root registry config key whose non-zero value allows the app for the domain
    function configKey(bytes32 scopeHash, bytes32 appIdHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("zkpassport.client-app", scopeHash, appIdHash));
    }
}

/**
 * @notice The circuit takes the attestation root key as an input, so a device attested (2xx)
 *         credential is only sound if the verifier pins it, along with the app and the face match mode
 */
library AttestedId {
    function isValid(
        RootRegistry rootRegistry,
        bytes32 scopeHash,
        uint256 verificationMethod,
        bytes32 rootKeyHash,
        Environment environment,
        bytes32 appIdHash,
        bytes32 integrityPublicKeyHash,
        FaceMatchMode mode
    ) internal view returns (bool) {
        if (environment != Environment.PRODUCTION || mode != FaceMatchMode.STRICT) {
            return false;
        }
        if (verificationMethod == VerificationMethod.ATTESTED_CAPTURE_IOS) {
            return rootKeyHash == AppAttest.APPLE_ROOT_KEY_HASH && integrityPublicKeyHash == bytes32(0)
                && (appIdHash == AppAttest.IOS_APP_ID_HASH || ClientApp.isAllowed(rootRegistry, scopeHash, appIdHash));
        }
        if (verificationMethod == VerificationMethod.ATTESTED_CAPTURE_ANDROID) {
            return (rootKeyHash == AppAttest.GOOGLE_RSA_ROOT_KEY_HASH
                    || rootKeyHash == AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH)
                && integrityPublicKeyHash == AppAttest.ANDROID_INTEGRITY_PUBLIC_KEY_HASH
                && (appIdHash == AppAttest.ANDROID_APP_ID_HASH
                    || ClientApp.isAllowed(rootRegistry, scopeHash, appIdHash));
        }
        return false;
    }
}

/// @notice The face match circuit takes its root key as an input, so the verifier pins the root key and the app
library FaceMatch {
    function isGenuine(
        RootRegistry rootRegistry,
        bytes32 scopeHash,
        bytes32 rootKeyHash,
        Environment environment,
        bytes32 appIdHash,
        bytes32 integrityPublicKeyHash
    ) internal view returns (bool) {
        if (environment != Environment.PRODUCTION) {
            return false;
        }
        if (rootKeyHash == AppAttest.APPLE_ROOT_KEY_HASH) {
            return integrityPublicKeyHash == bytes32(0)
                && (appIdHash == AppAttest.IOS_APP_ID_HASH
                    || appIdHash == AppAttest.IOS_APP_CLIP_APP_ID_HASH
                    || ClientApp.isAllowed(rootRegistry, scopeHash, appIdHash));
        }
        if (rootKeyHash == AppAttest.GOOGLE_RSA_ROOT_KEY_HASH || rootKeyHash == AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH) {
            return integrityPublicKeyHash == AppAttest.ANDROID_INTEGRITY_PUBLIC_KEY_HASH
                && (appIdHash == AppAttest.ANDROID_APP_ID_HASH
                    || ClientApp.isAllowed(rootRegistry, scopeHash, appIdHash));
        }
        return false;
    }
}

/**
 * @notice An Android attestation chain is checked in the circuit against a tree of revoked certificate serials,
 *         whose root the verifier must find in the attestation revocation registry. The empty tree's root is
 *         accepted only while that registry has no root, so it stops being accepted once the first one is published.
 */
library AttestationRevocation {
    function isRootAccepted(RootRegistry rootRegistry, bytes32 revocationRoot, uint256 timestamp)
        internal
        view
        returns (bool)
    {
        if (revocationRoot == AppAttest.EMPTY_REVOCATION_ROOT) {
            return rootRegistry.latestRoot(RegistryID.ATTESTATION_REVOCATION) == bytes32(0);
        }
        return rootRegistry.isRootValid(RegistryID.ATTESTATION_REVOCATION, revocationRoot, timestamp);
    }
}
