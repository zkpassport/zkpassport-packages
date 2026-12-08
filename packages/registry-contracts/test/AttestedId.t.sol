pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../src/RootRegistry.sol";
import "../src/RootVerifier.sol";
import "../src/SubVerifier.sol";
import "../src/VerifierHelper.sol";
import {AttestedId} from "../src/lib/AttestedId.sol";
import {InputsExtractor} from "../src/lib/InputsExtractor.sol";
import {AppAttest, CommittedInputLen, RegistryID} from "../src/lib/Constants.sol";
import {MockRegistry} from "./MockRegistry.sol";
import {VerificationMethod} from "../src/lib/VerificationMethods.sol";
import {ProofType, Environment, FaceMatchMode, OS} from "../src/lib/Types.sol";

// The anchor of a build signed with the debug keystore: the circuit commits whichever environment
// the prover gives, so production must only ever pass with the production build's anchor
bytes32 constant ANDROID_DEVELOPMENT_INTEGRITY_ANCHOR =
    0x0621b31c7656538ef85da23172d39f6b541901280c51c2b3d5990fb0812deb8a;

contract AttestedIdHarness {
    function getAttestedIdProofInputs(bytes calldata committedInputs)
        external
        pure
        returns (bytes32, Environment, bytes32, bytes32, FaceMatchMode, bytes32)
    {
        return InputsExtractor.getAttestedIdProofInputs(committedInputs);
    }

    function containsProofType(bytes calldata committedInputs, ProofType proofType) external pure returns (bool) {
        return InputsExtractor.containsProofType(committedInputs, proofType);
    }

    function isValid(
        uint256 scheme,
        bytes32 rootKeyHash,
        Environment environment,
        bytes32 appIdHash,
        bytes32 integrityPublicKeyHash,
        FaceMatchMode mode
    ) external pure returns (bool) {
        return AttestedId.isValid(scheme, rootKeyHash, environment, appIdHash, integrityPublicKeyHash, mode);
    }
}

contract SubVerifierHarness is SubVerifier {
    constructor() SubVerifier(address(0x1), RootVerifier(address(0x2)), bytes32(0)) {}

    function verifyDeviceAttestation(uint256 verificationMethod, bytes calldata committedInputs) external pure {
        _verifyDeviceAttestation(verificationMethod, committedInputs);
    }

    function verifyAttestationRevocation(
        RootRegistry rootRegistry,
        uint256 verificationMethod,
        bytes calldata committedInputs
    ) external view {
        _verifyAttestationRevocation(rootRegistry, verificationMethod, committedInputs, block.timestamp);
    }
}

contract AttestedIdTest is Test {
    AttestedIdHarness public harness;
    SubVerifierHarness public subVerifier;
    VerifierHelper public helper;

    function setUp() public {
        harness = new AttestedIdHarness();
        subVerifier = new SubVerifierHarness();
        helper = new VerifierHelper(new RootRegistry(address(0x1), address(0x2)));
    }

    function attestationPayload(
        bytes32 rootKeyHash,
        Environment environment,
        bytes32 appIdHash,
        bytes32 integrityPublicKeyHash,
        FaceMatchMode mode
    ) internal pure returns (bytes memory) {
        // iOS commits no revocation root, Android the empty tree's while the registry has none
        bytes32 revocationRoot =
            rootKeyHash == AppAttest.APPLE_ROOT_KEY_HASH ? bytes32(0) : AppAttest.EMPTY_REVOCATION_ROOT;
        return abi.encodePacked(
            rootKeyHash, uint8(environment), appIdHash, integrityPublicKeyHash, uint8(mode), revocationRoot
        );
    }

    function entry(ProofType proofType, bytes memory payload) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(proofType), uint16(payload.length), payload);
    }

    function iosPayload() internal pure returns (bytes memory) {
        return attestationPayload(
            AppAttest.APPLE_ROOT_KEY_HASH,
            Environment.PRODUCTION,
            AppAttest.IOS_APP_ID_HASH,
            bytes32(0),
            FaceMatchMode.STRICT
        );
    }

    function androidPayload(bytes32 rootKeyHash) internal pure returns (bytes memory) {
        return attestationPayload(
            rootKeyHash,
            Environment.PRODUCTION,
            AppAttest.ANDROID_APP_ID_HASH,
            AppAttest.ANDROID_INTEGRITY_ANCHOR,
            FaceMatchMode.STRICT
        );
    }

    function ageEntry() internal pure returns (bytes memory) {
        return entry(ProofType.AGE, abi.encodePacked(uint8(18), uint8(0)));
    }

    // ---- Types ----

    function testProofTypeAndLength() public pure {
        assertEq(uint256(ProofType.FACEMATCH), 10);
        assertEq(uint256(ProofType.ATTESTED_ID), 11);
        assertEq(CommittedInputLen.ATTESTED_ID, 130);
    }

    // ---- Extractor ----

    function testExtractorReadsFirstEntry() public view {
        bytes memory inputs = bytes.concat(entry(ProofType.ATTESTED_ID, iosPayload()), ageEntry());
        (bytes32 root, Environment env, bytes32 app, bytes32 integrity, FaceMatchMode mode, bytes32 revocationRoot) =
            harness.getAttestedIdProofInputs(inputs);
        assertEq(revocationRoot, bytes32(0));
        assertEq(root, AppAttest.APPLE_ROOT_KEY_HASH);
        assertEq(uint256(env), uint256(Environment.PRODUCTION));
        assertEq(app, AppAttest.IOS_APP_ID_HASH);
        assertEq(integrity, bytes32(0));
        assertEq(uint256(mode), uint256(FaceMatchMode.STRICT));
    }

    function testExtractorReadsAndroidFields() public view {
        bytes memory inputs = entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH));
        (bytes32 root,, bytes32 app, bytes32 integrity,, bytes32 revocationRoot) =
            harness.getAttestedIdProofInputs(inputs);
        assertEq(revocationRoot, AppAttest.EMPTY_REVOCATION_ROOT);
        assertEq(root, AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH);
        assertEq(app, AppAttest.ANDROID_APP_ID_HASH);
        assertEq(integrity, AppAttest.ANDROID_INTEGRITY_ANCHOR);
    }

    function testExtractorRejectsNonFirstEntry() public {
        bytes memory inputs = bytes.concat(ageEntry(), entry(ProofType.ATTESTED_ID, iosPayload()));
        vm.expectRevert("Attested ID proof inputs not found");
        harness.getAttestedIdProofInputs(inputs);
    }

    function testExtractorRejectsAbsent() public {
        vm.expectRevert("Attested ID proof inputs not found");
        harness.getAttestedIdProofInputs(ageEntry());

        vm.expectRevert("Attested ID proof inputs not found");
        harness.getAttestedIdProofInputs("");

        vm.expectRevert("Attested ID proof inputs not found");
        harness.getAttestedIdProofInputs(entry(ProofType.FACEMATCH, iosPayload()));
    }

    function testExtractorRejectsWrongLength() public {
        vm.expectRevert("Invalid attested ID proof inputs length");
        harness.getAttestedIdProofInputs(entry(ProofType.ATTESTED_ID, bytes.concat(iosPayload(), hex"00")));

        bytes memory short = new bytes(97);
        vm.expectRevert("Invalid attested ID proof inputs length");
        harness.getAttestedIdProofInputs(entry(ProofType.ATTESTED_ID, short));

        // Declared length right, payload truncated
        bytes memory truncated = abi.encodePacked(uint8(ProofType.ATTESTED_ID), uint16(130), new bytes(50));
        vm.expectRevert("Invalid attested ID proof inputs length");
        harness.getAttestedIdProofInputs(truncated);
    }

    function testContainsProofType() public view {
        bytes memory inputs = bytes.concat(ageEntry(), entry(ProofType.ATTESTED_ID, iosPayload()));
        assertTrue(harness.containsProofType(inputs, ProofType.ATTESTED_ID));
        assertTrue(harness.containsProofType(inputs, ProofType.AGE));
        assertFalse(harness.containsProofType(inputs, ProofType.FACEMATCH));
        assertFalse(harness.containsProofType("", ProofType.ATTESTED_ID));
    }

    // ---- AttestedId.isValid ----

    function testIsValidIos() public view {
        assertTrue(
            harness.isValid(
                VerificationMethod.ATTESTED_CAPTURE_IOS,
                AppAttest.APPLE_ROOT_KEY_HASH,
                Environment.PRODUCTION,
                AppAttest.IOS_APP_ID_HASH,
                bytes32(0),
                FaceMatchMode.STRICT
            )
        );
    }

    function testIsValidAndroidBothRoots() public view {
        assertTrue(
            harness.isValid(
                VerificationMethod.ATTESTED_CAPTURE_ANDROID,
                AppAttest.GOOGLE_RSA_ROOT_KEY_HASH,
                Environment.PRODUCTION,
                AppAttest.ANDROID_APP_ID_HASH,
                AppAttest.ANDROID_INTEGRITY_ANCHOR,
                FaceMatchMode.STRICT
            )
        );
        assertTrue(
            harness.isValid(
                VerificationMethod.ATTESTED_CAPTURE_ANDROID,
                AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH,
                Environment.PRODUCTION,
                AppAttest.ANDROID_APP_ID_HASH,
                AppAttest.ANDROID_INTEGRITY_ANCHOR,
                FaceMatchMode.STRICT
            )
        );
    }

    function testIsValidIosRejectsWrongFields() public view {
        uint256 s = VerificationMethod.ATTESTED_CAPTURE_IOS;
        bytes32 root = AppAttest.APPLE_ROOT_KEY_HASH;
        bytes32 app = AppAttest.IOS_APP_ID_HASH;
        Environment prod = Environment.PRODUCTION;
        FaceMatchMode strict = FaceMatchMode.STRICT;
        // Self-signed or other platform root
        assertFalse(harness.isValid(s, bytes32(uint256(1)), prod, app, 0, strict));
        assertFalse(harness.isValid(s, AppAttest.GOOGLE_RSA_ROOT_KEY_HASH, prod, app, 0, strict));
        // Wrong app
        assertFalse(harness.isValid(s, root, prod, AppAttest.ANDROID_APP_ID_HASH, 0, strict));
        assertFalse(harness.isValid(s, root, prod, bytes32(uint256(1)), 0, strict));
        // Non-zero integrity key
        assertFalse(harness.isValid(s, root, prod, app, AppAttest.ANDROID_INTEGRITY_ANCHOR, strict));
        // Dev environment
        assertFalse(harness.isValid(s, root, Environment.DEVELOPMENT, app, 0, strict));
        // Non strict mode
        assertFalse(harness.isValid(s, root, prod, app, 0, FaceMatchMode.REGULAR));
        assertFalse(harness.isValid(s, root, prod, app, 0, FaceMatchMode.NONE));
    }

    function testIsValidAndroidRejectsProductionUnderADevelopmentBuildAnchor() public view {
        assertFalse(
            harness.isValid(
                VerificationMethod.ATTESTED_CAPTURE_ANDROID,
                AppAttest.GOOGLE_RSA_ROOT_KEY_HASH,
                Environment.PRODUCTION,
                AppAttest.ANDROID_APP_ID_HASH,
                ANDROID_DEVELOPMENT_INTEGRITY_ANCHOR,
                FaceMatchMode.STRICT
            )
        );
    }

    function testIsValidAndroidRejectsWrongFields() public view {
        uint256 s = VerificationMethod.ATTESTED_CAPTURE_ANDROID;
        bytes32 root = AppAttest.GOOGLE_RSA_ROOT_KEY_HASH;
        bytes32 app = AppAttest.ANDROID_APP_ID_HASH;
        bytes32 key = AppAttest.ANDROID_INTEGRITY_ANCHOR;
        Environment prod = Environment.PRODUCTION;
        FaceMatchMode strict = FaceMatchMode.STRICT;
        assertFalse(harness.isValid(s, bytes32(uint256(1)), prod, app, key, strict));
        assertFalse(harness.isValid(s, AppAttest.APPLE_ROOT_KEY_HASH, prod, app, key, strict));
        assertFalse(harness.isValid(s, root, prod, AppAttest.IOS_APP_ID_HASH, key, strict));
        assertFalse(harness.isValid(s, root, prod, app, bytes32(0), strict));
        assertFalse(harness.isValid(s, root, prod, app, bytes32(uint256(1)), strict));
        assertFalse(harness.isValid(s, root, Environment.DEVELOPMENT, app, key, strict));
        assertFalse(harness.isValid(s, root, prod, app, key, FaceMatchMode.REGULAR));
    }

    function testIsValidRejectsOtherSchemes() public view {
        uint256[4] memory schemes = [uint256(202), uint256(203), VerificationMethod.ICAO_CHIP, uint256(299)];
        for (uint256 i = 0; i < schemes.length; i++) {
            assertFalse(
                harness.isValid(
                    schemes[i],
                    AppAttest.APPLE_ROOT_KEY_HASH,
                    Environment.PRODUCTION,
                    AppAttest.IOS_APP_ID_HASH,
                    bytes32(0),
                    FaceMatchMode.STRICT
                )
            );
            assertFalse(
                harness.isValid(
                    schemes[i],
                    AppAttest.GOOGLE_RSA_ROOT_KEY_HASH,
                    Environment.PRODUCTION,
                    AppAttest.ANDROID_APP_ID_HASH,
                    AppAttest.ANDROID_INTEGRITY_ANCHOR,
                    FaceMatchMode.STRICT
                )
            );
        }
    }

    // ---- SubVerifier policy ----

    function testSubVerifierAcceptsValidDeviceAttestation() public view {
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ATTESTED_CAPTURE_IOS,
            bytes.concat(entry(ProofType.ATTESTED_ID, iosPayload()), ageEntry())
        );
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ATTESTED_CAPTURE_ANDROID,
            entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_RSA_ROOT_KEY_HASH))
        );
    }

    function testSubVerifierRejectsDeviceTierWithoutAttestationFirst() public {
        vm.expectRevert("Attested ID proof inputs not found");
        subVerifier.verifyDeviceAttestation(VerificationMethod.ATTESTED_CAPTURE_IOS, ageEntry());

        vm.expectRevert("Attested ID proof inputs not found");
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ATTESTED_CAPTURE_IOS,
            bytes.concat(ageEntry(), entry(ProofType.ATTESTED_ID, iosPayload()))
        );

        // A FACEMATCH entry is not a device attestation of the ID
        vm.expectRevert("Attested ID proof inputs not found");
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ATTESTED_CAPTURE_IOS, entry(ProofType.FACEMATCH, iosPayload())
        );
    }

    function testSubVerifierRejectsInvalidDeviceAttestation() public {
        bytes memory selfSigned = entry(
            ProofType.ATTESTED_ID,
            attestationPayload(
                bytes32(uint256(0xbad)),
                Environment.PRODUCTION,
                AppAttest.IOS_APP_ID_HASH,
                bytes32(0),
                FaceMatchMode.STRICT
            )
        );
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(VerificationMethod.ATTESTED_CAPTURE_IOS, selfSigned);

        // Platform mismatch between scheme and attestation
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ATTESTED_CAPTURE_ANDROID, entry(ProofType.ATTESTED_ID, iosPayload())
        );

        // A method in the attested range that no circuit proves
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(202, entry(ProofType.ATTESTED_ID, iosPayload()));
        vm.expectRevert("Invalid device attestation");
        subVerifier.verifyDeviceAttestation(
            203, entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_RSA_ROOT_KEY_HASH))
        );
    }

    function testSubVerifierSignedTierRejectsAttestedIdAnywhere() public {
        // Chip proofs keep working, with or without a face match
        subVerifier.verifyDeviceAttestation(VerificationMethod.ICAO_CHIP, ageEntry());
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.ICAO_CHIP, bytes.concat(ageEntry(), entry(ProofType.FACEMATCH, iosPayload()))
        );
        subVerifier.verifyDeviceAttestation(VerificationMethod.ICAO_CHIP, "");

        vm.expectRevert("Unexpected device attestation");
        subVerifier.verifyDeviceAttestation(VerificationMethod.ICAO_CHIP, entry(ProofType.ATTESTED_ID, iosPayload()));

        vm.expectRevert("Unexpected device attestation");
        subVerifier.verifyDeviceAttestation(
            VerificationMethod.JPKI, bytes.concat(ageEntry(), entry(ProofType.ATTESTED_ID, iosPayload()))
        );
    }

    // ---- VerifierHelper.isFaceMatchVerified ----

    function testFaceMatchFallsBackToAttestedId() public view {
        bytes memory ios = bytes.concat(entry(ProofType.ATTESTED_ID, iosPayload()), ageEntry());
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, ios));
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, ios));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANDROID, ios));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.REGULAR, OS.IOS, ios));

        bytes memory android = entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH));
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANDROID, android));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, android));
    }

    function testFaceMatchPrefersFacematchEntry() public view {
        bytes memory regularFacematch = entry(
            ProofType.FACEMATCH,
            attestationPayload(
                AppAttest.APPLE_ROOT_KEY_HASH,
                Environment.PRODUCTION,
                AppAttest.IOS_APP_ID_HASH,
                bytes32(0),
                FaceMatchMode.REGULAR
            )
        );
        bytes memory inputs = bytes.concat(entry(ProofType.ATTESTED_ID, iosPayload()), regularFacematch);
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.REGULAR, OS.IOS, inputs));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, inputs));
    }

    function testFaceMatchUnchangedForFacematchOnly() public view {
        bytes memory inputs = bytes.concat(ageEntry(), entry(ProofType.FACEMATCH, iosPayload()));
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, inputs));
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANDROID, inputs));
    }

    function testFaceMatchRevertsWithoutEvidence() public {
        vm.expectRevert("Facematch proof inputs not found");
        helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.ANY, ageEntry());
    }

    function testFaceMatchRejectsDevAttestedId() public view {
        bytes memory inputs = entry(
            ProofType.ATTESTED_ID,
            attestationPayload(
                AppAttest.APPLE_ROOT_KEY_HASH,
                Environment.DEVELOPMENT,
                AppAttest.IOS_APP_ID_HASH,
                bytes32(0),
                FaceMatchMode.STRICT
            )
        );
        assertFalse(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, inputs));
    }

    // ---- attestation revocation root ----

    function androidPayloadWithRevocationRoot(bytes32 revocationRoot) internal pure returns (bytes memory) {
        return abi.encodePacked(
            AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH,
            uint8(Environment.PRODUCTION),
            AppAttest.ANDROID_APP_ID_HASH,
            AppAttest.ANDROID_INTEGRITY_ANCHOR,
            uint8(FaceMatchMode.STRICT),
            revocationRoot
        );
    }

    function testRevocationAcceptsEmptyRootWhileRegistryHasNone() public {
        RootRegistry bare = new RootRegistry(address(this), address(0));
        subVerifier.verifyAttestationRevocation(
            bare,
            VerificationMethod.ATTESTED_CAPTURE_ANDROID,
            entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH))
        );
    }

    function testRevocationRefusesUnknownRootWhileRegistryHasNone() public {
        RootRegistry bare = new RootRegistry(address(this), address(0));
        bytes memory inputs = entry(ProofType.ATTESTED_ID, androidPayloadWithRevocationRoot(keccak256("root")));
        vm.expectRevert("Invalid attestation revocation root");
        subVerifier.verifyAttestationRevocation(bare, VerificationMethod.ATTESTED_CAPTURE_ANDROID, inputs);
    }

    function testRevocationChecksTheRegistryOnceItHasARoot() public {
        RootRegistry rootRegistry = new RootRegistry(address(this), address(0));
        MockRegistry revocationRegistry = new MockRegistry(true);
        rootRegistry.addRegistry(RegistryID.ATTESTATION_REVOCATION, revocationRegistry);
        bytes memory current = entry(ProofType.ATTESTED_ID, androidPayloadWithRevocationRoot(keccak256("root")));
        subVerifier.verifyAttestationRevocation(rootRegistry, VerificationMethod.ATTESTED_CAPTURE_ANDROID, current);

        bytes memory empty = entry(ProofType.ATTESTED_ID, androidPayload(AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH));
        vm.expectRevert("Invalid attestation revocation root");
        subVerifier.verifyAttestationRevocation(rootRegistry, VerificationMethod.ATTESTED_CAPTURE_ANDROID, empty);

        revocationRegistry.setShouldReturnValid(false);
        vm.expectRevert("Invalid attestation revocation root");
        subVerifier.verifyAttestationRevocation(rootRegistry, VerificationMethod.ATTESTED_CAPTURE_ANDROID, current);
    }

    function testRevocationRefusesAnIosRoot() public {
        RootRegistry bare = new RootRegistry(address(this), address(0));
        bytes memory payload = bytes.concat(
            abi.encodePacked(
                AppAttest.APPLE_ROOT_KEY_HASH,
                uint8(Environment.PRODUCTION),
                AppAttest.IOS_APP_ID_HASH,
                bytes32(0),
                uint8(FaceMatchMode.STRICT)
            ),
            abi.encodePacked(AppAttest.EMPTY_REVOCATION_ROOT)
        );
        vm.expectRevert("Unexpected attestation revocation root");
        subVerifier.verifyAttestationRevocation(
            bare, VerificationMethod.ATTESTED_CAPTURE_IOS, entry(ProofType.ATTESTED_ID, payload)
        );
        subVerifier.verifyAttestationRevocation(
            bare, VerificationMethod.ATTESTED_CAPTURE_IOS, entry(ProofType.ATTESTED_ID, iosPayload())
        );
    }

    function testRevocationIgnoresIssuerSignedCredentials() public {
        RootRegistry bare = new RootRegistry(address(this), address(0));
        subVerifier.verifyAttestationRevocation(bare, VerificationMethod.ICAO_CHIP, ageEntry());
    }
}
