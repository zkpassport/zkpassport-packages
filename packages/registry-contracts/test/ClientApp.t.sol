// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {RootRegistry} from "../src/RootRegistry.sol";
import {RootVerifier} from "../src/RootVerifier.sol";
import {SubVerifier} from "../src/SubVerifier.sol";
import {VerifierHelper} from "../src/VerifierHelper.sol";
import {ClientApp} from "../src/lib/AttestedId.sol";
import {AppAttest, PublicInput} from "../src/lib/Constants.sol";
import {VerificationMethod} from "../src/lib/VerificationMethods.sol";
import {Environment, FaceMatchMode, OS, ProofType} from "../src/lib/Types.sol";

contract ClientAppHarness is SubVerifier {
    constructor() SubVerifier(msg.sender, RootVerifier(address(1)), bytes32(0)) {}

    function verifyDeviceAttestation(
        RootRegistry rootRegistry,
        bytes32 scopeHash,
        uint256 verificationMethod,
        bytes calldata committedInputs
    ) external view {
        _verifyDeviceAttestation(rootRegistry, scopeHash, verificationMethod, committedInputs);
    }

    function verifyAadhaarFaceMatch(RootRegistry rootRegistry, bytes32 scopeHash, bytes calldata committedInputs)
        external
        view
    {
        _verifyAadhaarFaceMatch(rootRegistry, scopeHash, committedInputs);
    }
}

contract ClientAppTest is Test {
    uint256 constant IOS = VerificationMethod.ATTESTED_CAPTURE_IOS;
    uint256 constant ANDROID = VerificationMethod.ATTESTED_CAPTURE_ANDROID;
    bytes32 constant APPLE_ROOT = AppAttest.APPLE_ROOT_KEY_HASH;
    bytes32 constant GOOGLE_ROOT = AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH;
    bytes32 constant ANDROID_INTEGRITY_KEY = AppAttest.ANDROID_INTEGRITY_PUBLIC_KEY_HASH;
    bytes32 constant CLIENT_APP_ID_HASH = keccak256("client app");
    // Not constants: sha256 is a call, which vm.expectRevert would take for the call under test
    bytes32 CLIENT_SCOPE = sha256("client.example") >> 8;
    bytes32 OTHER_SCOPE = sha256("other.example") >> 8;

    RootRegistry rootRegistry = new RootRegistry(address(this), address(0));
    VerifierHelper helper = new VerifierHelper(rootRegistry);
    ClientAppHarness subVerifier = new ClientAppHarness();

    function _setAllowed(bool allowed) internal {
        rootRegistry.updateConfig(
            ClientApp.configKey(CLIENT_SCOPE, CLIENT_APP_ID_HASH), allowed ? bytes32(uint256(1)) : bytes32(0)
        );
    }

    function _entry(ProofType proofType, bytes32 rootKeyHash, bytes32 appIdHash, bytes32 integrityPublicKeyHash)
        internal
        pure
        returns (bytes memory)
    {
        // iOS commits no revocation root, Android the empty tree's while the registry has none
        bytes32 revocationRoot = rootKeyHash == APPLE_ROOT ? bytes32(0) : AppAttest.EMPTY_REVOCATION_ROOT;
        return abi.encodePacked(
            uint8(proofType),
            uint16(130),
            rootKeyHash,
            uint8(Environment.PRODUCTION),
            appIdHash,
            integrityPublicKeyHash,
            uint8(FaceMatchMode.STRICT),
            revocationRoot
        );
    }

    function _publicInputs(bytes32 scopeHash) internal pure returns (bytes32[] memory publicInputs) {
        publicInputs = new bytes32[](PublicInput.SCOPE_INDEX + 1);
        publicInputs[PublicInput.SCOPE_INDEX] = scopeHash;
    }

    function _assertListedAppRefused(uint256 verificationMethod, bytes32 rootKeyHash, bytes32 integrityPublicKeyHash)
        internal
    {
        bytes memory attestedId = _entry(ProofType.ATTESTED_ID, rootKeyHash, CLIENT_APP_ID_HASH, integrityPublicKeyHash);
        bytes memory faceMatch = _entry(ProofType.FACEMATCH, rootKeyHash, CLIENT_APP_ID_HASH, integrityPublicKeyHash);
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(rootRegistry, CLIENT_SCOPE, verificationMethod, attestedId);
        vm.expectRevert("Invalid Aadhaar face match");
        subVerifier.verifyAadhaarFaceMatch(rootRegistry, CLIENT_SCOPE, faceMatch);
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, faceMatch, _publicInputs(CLIENT_SCOPE)));
    }

    function test_DeviceAttestationAcceptsAClientAppOnlyForItsDomain() public {
        bytes memory inputs = _entry(ProofType.ATTESTED_ID, APPLE_ROOT, CLIENT_APP_ID_HASH, bytes32(0));
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(rootRegistry, CLIENT_SCOPE, IOS, inputs);

        _setAllowed(true);
        subVerifier.verifyDeviceAttestation(rootRegistry, CLIENT_SCOPE, IOS, inputs);
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(rootRegistry, OTHER_SCOPE, IOS, inputs);

        _setAllowed(false);
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(rootRegistry, CLIENT_SCOPE, IOS, inputs);
    }

    function test_AadhaarFaceMatchAcceptsAClientAppOnlyForItsDomain() public {
        bytes memory inputs = _entry(ProofType.FACEMATCH, APPLE_ROOT, CLIENT_APP_ID_HASH, bytes32(0));
        vm.expectRevert("Invalid Aadhaar face match");
        subVerifier.verifyAadhaarFaceMatch(rootRegistry, CLIENT_SCOPE, inputs);

        _setAllowed(true);
        subVerifier.verifyAadhaarFaceMatch(rootRegistry, CLIENT_SCOPE, inputs);
        vm.expectRevert("Invalid Aadhaar face match");
        subVerifier.verifyAadhaarFaceMatch(rootRegistry, OTHER_SCOPE, inputs);
    }

    function test_HelperAcceptsAClientAppOnlyWithItsDomain() public {
        bytes memory ios = _entry(ProofType.FACEMATCH, APPLE_ROOT, CLIENT_APP_ID_HASH, bytes32(0));
        bytes memory android = _entry(ProofType.FACEMATCH, GOOGLE_ROOT, CLIENT_APP_ID_HASH, ANDROID_INTEGRITY_KEY);
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, ios, _publicInputs(CLIENT_SCOPE)));

        _setAllowed(true);
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, ios, _publicInputs(CLIENT_SCOPE)));
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANDROID, android, _publicInputs(CLIENT_SCOPE)));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, ios, _publicInputs(OTHER_SCOPE)));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, ios));
    }

    function test_AListedAppStillHasToPassThePlatformChecks() public {
        _setAllowed(true);
        subVerifier.verifyDeviceAttestation(
            rootRegistry,
            CLIENT_SCOPE,
            ANDROID,
            _entry(ProofType.ATTESTED_ID, GOOGLE_ROOT, CLIENT_APP_ID_HASH, ANDROID_INTEGRITY_KEY)
        );
        subVerifier.verifyAadhaarFaceMatch(
            rootRegistry,
            CLIENT_SCOPE,
            _entry(ProofType.FACEMATCH, GOOGLE_ROOT, CLIENT_APP_ID_HASH, ANDROID_INTEGRITY_KEY)
        );

        bytes32 selfSignedRoot = bytes32(uint256(0xbad));
        _assertListedAppRefused(IOS, selfSignedRoot, bytes32(0));
        _assertListedAppRefused(IOS, APPLE_ROOT, ANDROID_INTEGRITY_KEY);
        _assertListedAppRefused(ANDROID, selfSignedRoot, ANDROID_INTEGRITY_KEY);
        _assertListedAppRefused(ANDROID, GOOGLE_ROOT, bytes32(0));
    }

    function test_ZKPassportAppsNeverReadTheList() public {
        // No contract at this address, so any call to it reverts
        RootRegistry noRegistry = RootRegistry(address(0xdead));
        bytes memory iosFaceMatch = _entry(ProofType.FACEMATCH, APPLE_ROOT, AppAttest.IOS_APP_ID_HASH, bytes32(0));

        subVerifier.verifyDeviceAttestation(
            noRegistry,
            CLIENT_SCOPE,
            IOS,
            _entry(ProofType.ATTESTED_ID, APPLE_ROOT, AppAttest.IOS_APP_ID_HASH, bytes32(0))
        );
        subVerifier.verifyDeviceAttestation(
            noRegistry,
            CLIENT_SCOPE,
            ANDROID,
            _entry(ProofType.ATTESTED_ID, GOOGLE_ROOT, AppAttest.ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_KEY)
        );
        subVerifier.verifyAadhaarFaceMatch(noRegistry, CLIENT_SCOPE, iosFaceMatch);
        subVerifier.verifyAadhaarFaceMatch(
            noRegistry,
            CLIENT_SCOPE,
            _entry(ProofType.FACEMATCH, GOOGLE_ROOT, AppAttest.ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_KEY)
        );
        assertTrue(
            new VerifierHelper(noRegistry)
                .isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, iosFaceMatch, _publicInputs(CLIENT_SCOPE))
        );
    }
}
