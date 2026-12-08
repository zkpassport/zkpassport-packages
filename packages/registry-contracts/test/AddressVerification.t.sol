// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../src/RootRegistry.sol";
import "../src/VerifierHelper.sol";
import {MockRegistry} from "./MockRegistry.sol";
import {AppAttest, RegistryID} from "../src/lib/Constants.sol";
import {AddressHolderLink, AddressLocation, Environment, FaceMatchMode, OS, ProofType} from "../src/lib/Types.sol";
import {VerificationMethod, VerificationTier} from "../src/lib/VerificationMethods.sol";

/**
 * The helper reads an address proof's committed inputs. The fixtures (test/fixtures/address) are
 * the committed inputs utils formats for each kind of evidence, written by
 * packages/zkpassport-utils/scripts/address-contract-fixtures.ts.
 */
contract AddressVerificationTest is Test {
    // The proof's timestamp, at which registry roots are checked
    uint256 constant PROOF_TIME = 1796256000;
    // Offsets into a fixture: the entry's 3-byte header, then the core's 3-byte header
    uint256 constant METHOD = 6;
    uint256 constant HOLDER_LINK = 8;
    uint256 constant ROOT_KEY = 9;
    uint256 constant ENVIRONMENT = 41;
    uint256 constant AFTER_CORE = 138;

    VerifierHelper helper;
    MockRegistry certificateRegistry;
    MockRegistry revocationRegistry;

    function setUp() public {
        RootRegistry rootRegistry = new RootRegistry(address(this), address(0));
        certificateRegistry = new MockRegistry(true);
        revocationRegistry = new MockRegistry(true);
        rootRegistry.addRegistry(RegistryID.CERTIFICATE, certificateRegistry);
        rootRegistry.addRegistry(RegistryID.ATTESTATION_REVOCATION, revocationRegistry);
        helper = new VerifierHelper(rootRegistry);
    }

    function fixture(string memory name) internal view returns (bytes memory) {
        string memory path = string.concat(vm.projectRoot(), "/test/fixtures/address/", name, ".hex");
        return vm.parseBytes(string.concat("0x", vm.readFile(path)));
    }

    function withByte(bytes memory inputs, uint256 index, uint8 value) internal pure returns (bytes memory) {
        inputs[index] = bytes1(value);
        return inputs;
    }

    function withMethod(bytes memory inputs, uint256 method) internal pure returns (bytes memory) {
        inputs[METHOD] = bytes1(uint8(method >> 8));
        inputs[METHOD + 1] = bytes1(uint8(method));
        return inputs;
    }

    function countries(string memory a, string memory b) internal pure returns (string[] memory list) {
        list = new string[](2);
        list[0] = a;
        list[1] = b;
    }

    function policy(uint256 entry) internal pure returns (uint256[] memory allowed) {
        allowed = new uint256[](1);
        allowed[0] = entry;
    }

    function testReadsTheAddressAChipSigns() public view {
        bytes memory inputs = fixture("chip");

        assertEq(helper.getAddress(PROOF_TIME, inputs), unicode"HEIDESTRASSE 17\n51147 KÖLN");
        assertEq(helper.getAddressVerificationMethod(PROOF_TIME, inputs), VerificationMethod.ICAO_CHIP);
        assertEq(uint8(helper.getAddressHolderLink(PROOF_TIME, inputs)), uint8(AddressHolderLink.SAME_DOCUMENT));
    }

    function testReadsAnAadhaarAddressOnlyUnderAValidCertificateRoot() public {
        bytes memory inputs = fixture("aadhaar");
        assertEq(helper.getAddressVerificationMethod(PROOF_TIME, inputs), VerificationMethod.UIDAI_AADHAAR);
        vm.expectRevert("Address not disclosed");
        helper.getAddress(PROOF_TIME, inputs);

        certificateRegistry.setShouldReturnValid(false);
        vm.expectRevert("Invalid Aadhaar address certificate root");
        helper.getAddressVerificationMethod(PROOF_TIME, inputs);
    }

    function testReadsAnAddressTheIosAppAttested() public view {
        bytes memory inputs = fixture("attested-ios");

        assertEq(helper.getAddress(PROOF_TIME, inputs), unicode"Heidestraße 17\n51147 Köln");
        assertEq(helper.getAddressVerificationMethod(PROOF_TIME, inputs), VerificationMethod.ATTESTED_CAPTURE_IOS);
    }

    function testReadsAnEnteredAddressFromAnotherDocumentWithItsCountriesAndLocation() public view {
        bytes memory inputs = fixture("self-declared-android");

        assertEq(helper.getAddressVerificationMethod(PROOF_TIME, inputs), VerificationMethod.SELF_DECLARED_ANDROID);
        assertEq(uint8(helper.getAddressHolderLink(PROOF_TIME, inputs)), uint8(AddressHolderLink.FACE_MATCH));
        assertTrue(helper.isAddressCountryIn(countries("FRA", "DEU"), PROOF_TIME, inputs));
        assertFalse(helper.isAddressCountryIn(countries("DEU", "FRA"), PROOF_TIME, inputs));
        // The exclusion list is committed sorted
        assertTrue(helper.isAddressCountryOut(countries("CAN", "USA"), PROOF_TIME, inputs));
        assertFalse(helper.isAddressCountryOut(countries("USA", "CAN"), PROOF_TIME, inputs));

        AddressLocation memory location = helper.getAddressLocation(PROOF_TIME, inputs);
        assertEq(location.latitude, 5093753);
        assertEq(location.longitude, -696028);
        assertEq(location.accuracyMeters, 3932);
        assertEq(location.timestamp, 1796256000);
    }

    function testAnswersNoCountryListOrLocationTheProofDoesNotCarry() public {
        bytes memory inputs = fixture("attested-ios");
        assertFalse(helper.isAddressCountryIn(countries("FRA", "DEU"), PROOF_TIME, inputs));
        assertFalse(helper.isAddressCountryOut(countries("CAN", "USA"), PROOF_TIME, inputs));
        vm.expectRevert("Address has no location");
        helper.getAddressLocation(PROOF_TIME, inputs);
    }

    function testRefusesAnAttestationThatIsNotTheAppsInProduction() public {
        vm.expectRevert("Invalid address attestation");
        helper.getAddressVerificationMethod(PROOF_TIME, withByte(fixture("attested-ios"), ROOT_KEY, 0x99));

        vm.expectRevert("Invalid address attestation");
        helper.getAddressVerificationMethod(
            PROOF_TIME, withByte(fixture("attested-ios"), ENVIRONMENT, uint8(Environment.DEVELOPMENT))
        );
    }

    function testRefusesAnAttestationFromAnotherPlatformThanTheMethodNames() public {
        bytes memory inputs = withMethod(fixture("self-declared-android"), VerificationMethod.SELF_DECLARED_IOS);
        vm.expectRevert("Address verification method not supported");
        helper.getAddressVerificationMethod(PROOF_TIME, inputs);
    }

    function testRefusesAnAndroidAttestationUnderARevocationRootNotAccepted() public {
        revocationRegistry.setShouldReturnValid(false);
        vm.expectRevert("Invalid address attestation revocation root");
        helper.getAddressVerificationMethod(PROOF_TIME, fixture("self-declared-android"));
    }

    function testRefusesAChipAddressWithAnchorsOrAnotherDocument() public {
        vm.expectRevert("Invalid chip address anchors");
        helper.getAddressVerificationMethod(PROOF_TIME, withByte(fixture("chip"), ROOT_KEY, 1));

        vm.expectRevert("Invalid address holder link");
        helper.getAddressVerificationMethod(
            PROOF_TIME, withByte(fixture("chip"), HOLDER_LINK, uint8(AddressHolderLink.FACE_MATCH))
        );
    }

    function testRefusesAMethodNoAddressCircuitProves() public {
        vm.expectRevert("Address verification method not supported");
        helper.getAddressVerificationMethod(PROOF_TIME, withMethod(fixture("chip"), VerificationMethod.JPKI));
    }

    function testRefusesALocationOnlyAnEnteredAddressCarries() public {
        bytes memory inputs = withMethod(fixture("self-declared-android"), VerificationMethod.ATTESTED_CAPTURE_ANDROID);
        vm.expectRevert("Invalid address location");
        helper.getAddressVerificationMethod(PROOF_TIME, inputs);
    }

    function testRefusesAnUnknownRecordTrailingBytesOrAWrongLength() public {
        // A sixth kind of record after the chip's core and disclosed address
        uint256 afterRecords = AFTER_CORE + 3 + 256;
        bytes memory unknown = withByte(fixture("chip"), afterRecords, 6);
        vm.expectRevert("Invalid address record");
        helper.getAddressVerificationMethod(PROOF_TIME, unknown);

        bytes memory trailing = withByte(fixture("chip"), afterRecords + 1, 1);
        vm.expectRevert("Unexpected bytes after the address records");
        helper.getAddressVerificationMethod(PROOF_TIME, trailing);

        bytes memory wrongLength = withByte(fixture("chip"), 5, 0x85);
        vm.expectRevert("Invalid address record length");
        helper.getAddressVerificationMethod(PROOF_TIME, wrongLength);
    }

    function testAcceptsATierOrAnExactMethodInTheAddressPolicy() public view {
        bytes memory chip = fixture("chip");
        bytes memory attested = fixture("attested-ios");
        bytes memory entered = fixture("self-declared-android");
        uint256[] memory none = new uint256[](0);

        assertTrue(helper.isAddressVerificationMethodAllowed(none, PROOF_TIME, chip));
        assertFalse(helper.isAddressVerificationMethodAllowed(none, PROOF_TIME, attested));
        assertTrue(
            helper.isAddressVerificationMethodAllowed(policy(VerificationTier.DEVICE_ATTESTED), PROOF_TIME, attested)
        );
        assertFalse(
            helper.isAddressVerificationMethodAllowed(policy(VerificationTier.DEVICE_ATTESTED), PROOF_TIME, entered)
        );
        assertTrue(
            helper.isAddressVerificationMethodAllowed(policy(VerificationTier.SELF_DECLARED), PROOF_TIME, entered)
        );
        assertTrue(
            helper.isAddressVerificationMethodAllowed(
                policy(VerificationMethod.SELF_DECLARED_ANDROID), PROOF_TIME, entered
            )
        );
    }

    function testEnforceAddressVerificationMethodReverts() public {
        bytes memory attested = fixture("attested-ios");
        vm.expectRevert("Address verification method not allowed");
        helper.enforceAddressVerificationMethod(policy(VerificationTier.SELF_DECLARED), PROOF_TIME, attested);
    }

    function testTier3NeverPassesAnIdPolicy() public view {
        bytes32[] memory publicInputs = new bytes32[](9);
        publicInputs[8] = bytes32(VerificationMethod.SELF_DECLARED_IOS);
        assertFalse(helper.isVerificationMethodAllowed(policy(VerificationTier.SELF_DECLARED), publicInputs));
    }

    function testReadsAnAddressBesideOtherEntriesWhichStillRead() public view {
        bytes memory facematch = abi.encodePacked(
            uint8(ProofType.FACEMATCH),
            uint16(130),
            AppAttest.APPLE_ROOT_KEY_HASH,
            uint8(Environment.PRODUCTION),
            AppAttest.IOS_APP_ID_HASH,
            bytes32(0),
            uint8(FaceMatchMode.STRICT),
            bytes32(0)
        );
        bytes memory inputs = bytes.concat(facematch, fixture("attested-ios"));

        assertEq(helper.getAddressVerificationMethod(PROOF_TIME, inputs), VerificationMethod.ATTESTED_CAPTURE_IOS);
        assertTrue(helper.isFaceMatchVerified(FaceMatchMode.STRICT, OS.IOS, inputs));
    }
}
