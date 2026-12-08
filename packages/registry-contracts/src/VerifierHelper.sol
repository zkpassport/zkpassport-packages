// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
/*
 ______ _     _  _____  _______ _______ _______  _____   _____   ______ _______
  ____/ |____/  |_____] |_____| |______ |______ |_____] |     | |_____/    |
 /_____ |    \_ |       |     | ______| ______| |       |_____| |    \_    |

*/

pragma solidity ^0.8.30;

import {RootRegistry} from "./RootRegistry.sol";
import {DateUtils} from "./lib/DateUtils.sol";
import {StringUtils} from "./lib/StringUtils.sol";
import {InputsExtractor, AddressInputs} from "./lib/InputsExtractor.sol";
import {SECONDS_BETWEEN_1900_AND_1970, PublicInput, AppAttest, RegistryID} from "./lib/Constants.sol";
import {VerificationMethods, VerificationMethod, VerificationTier} from "./lib/VerificationMethods.sol";
import {AttestationRevocation, FaceMatch} from "./lib/AttestedId.sol";
import {
    ProofType,
    DisclosedData,
    BoundData,
    FaceMatchMode,
    Environment,
    OS,
    NullifierType,
    AddressHolderLink,
    AddressLocation
} from "./lib/Types.sol";

contract VerifierHelper {
    RootRegistry public immutable rootRegistry;

    constructor(RootRegistry _rootRegistry) {
        require(address(_rootRegistry) != address(0), "Root registry cannot be zero address");
        rootRegistry = _rootRegistry;
    }

    /**
     * @notice Gets the data disclosed by the proof
     * @param committedInputs The committed inputs
     * @param isIDCard Whether the proof is an ID card
     * @return disclosedData The data disclosed by the proof
     */
    function getDisclosedData(bytes calldata committedInputs, bool isIDCard)
        external
        pure
        returns (DisclosedData memory disclosedData)
    {
        (, bytes memory discloseBytes) = InputsExtractor.getDiscloseProofInputs(committedInputs);
        require(discloseBytes[0] == 0 || isIDCard == (discloseBytes[0] != "P"), "Document type does not match isIDCard");
        disclosedData = InputsExtractor.getDisclosedData(discloseBytes, isIDCard);
    }

    /**
     * @notice Checks if the age is above or equal to the given age
     * @param minAge The age must be above or equal to this age
     * @param committedInputs The committed inputs
     * @return True if the age is above or equal to the given age, false otherwise
     */
    function isAgeAboveOrEqual(uint8 minAge, bytes calldata committedInputs) public pure returns (bool) {
        (uint8 min, uint8 max) = InputsExtractor.getAgeProofInputs(committedInputs);
        require(max == 0, "The proof upper bound must be 0, please use isAgeBetween instead");
        return minAge == min;
    }

    /**
     * @notice Checks if the age is above the given age
     * @param minAge The age must be above this age
     * @param committedInputs The committed inputs
     * @return True if the age is above the given age, false otherwise
     */
    function isAgeAbove(uint8 minAge, bytes calldata committedInputs) public pure returns (bool) {
        return isAgeAboveOrEqual(minAge + 1, committedInputs);
    }

    /**
     * @notice Checks if the age is in the given range
     * @param minAge The age must be greater than or equal to this age
     * @param maxAge The age must be less than or equal to this age
     * @param committedInputs The committed inputs
     * @return True if the age is in the given range, false otherwise
     */
    function isAgeBetween(uint8 minAge, uint8 maxAge, bytes calldata committedInputs) public pure returns (bool) {
        (uint8 min, uint8 max) = InputsExtractor.getAgeProofInputs(committedInputs);
        require(minAge <= maxAge, "Min age must be less than or equal to max age");
        require(min != 0, "The proof lower bound must be non-zero, please use isAgeBelowOrEqual instead");
        require(max != 0, "The proof upper bound must be non-zero, please use isAgeAboveOrEqual instead");
        return minAge == min && maxAge == max;
    }

    /**
     * @notice Checks if the age is below or equal to the given age
     * @param maxAge The age must be below or equal to this age
     * @param committedInputs The committed inputs
     * @return True if the age is below or equal to the given age, false otherwise
     */
    function isAgeBelowOrEqual(uint8 maxAge, bytes calldata committedInputs) public pure returns (bool) {
        (uint8 min, uint8 max) = InputsExtractor.getAgeProofInputs(committedInputs);
        require(min == 0, "The proof lower bound must be 0, please use isAgeBetween instead");
        return maxAge == max;
    }

    /**
     * @notice Checks if the age is below the given age
     * @param maxAge The age must be below this age
     * @param committedInputs The committed inputs
     * @return True if the age is below the given age, false otherwise
     */
    function isAgeBelow(uint8 maxAge, bytes calldata committedInputs) public pure returns (bool) {
        require(maxAge > 0, "Max age must be greater than 0");
        return isAgeBelowOrEqual(maxAge - 1, committedInputs);
    }

    /**
     * @notice Checks if the age is equal to the given age
     * @param age The age must be equal to this age
     * @param committedInputs The committed inputs
     * @return True if the age is equal to the given age, false otherwise
     */
    function isAgeEqual(uint8 age, bytes calldata committedInputs) public pure returns (bool) {
        return isAgeBetween(age, age, committedInputs);
    }

    function _isDateAfterOrEqual(uint256 minDate, ProofType proofType, bytes calldata committedInputs)
        private
        pure
        returns (bool)
    {
        (uint256 min, uint256 max) = InputsExtractor.getDateProofInputs(committedInputs, proofType);
        require(proofType == ProofType.BIRTHDATE || proofType == ProofType.EXPIRY_DATE, "Invalid proof type");
        if (proofType == ProofType.BIRTHDATE) {
            require(max == 0, "The proof upper bound must be 0, please use isBirthdateBetween instead");
            // Birthdate comparison dates use 1900 as the starting epoch so the proof can take in value
            // prior to 1970, so we need to subtract the difference between 1900 and 1970 (starting UNIX epoch)
            return minDate == min - SECONDS_BETWEEN_1900_AND_1970;
        } else {
            require(max == 0, "The proof upper bound must be 0, please use isExpiryDateBetween instead");
            return minDate == min;
        }
    }

    function _isDateBetween(uint256 minDate, uint256 maxDate, ProofType proofType, bytes calldata committedInputs)
        private
        pure
        returns (bool)
    {
        (uint256 min, uint256 max) = InputsExtractor.getDateProofInputs(committedInputs, proofType);
        require(minDate <= maxDate, "Min date must be less than or equal to max date");
        require(proofType == ProofType.BIRTHDATE || proofType == ProofType.EXPIRY_DATE, "Invalid proof type");
        if (proofType == ProofType.BIRTHDATE) {
            require(min != 0, "The proof lower bound must be non-zero, please use isBirthdateBelowOrEqual instead");
            require(max != 0, "The proof upper bound must be non-zero, please use isBirthdateAboveOrEqual instead");
            // Birthdate comparison dates use 1900 as the starting epoch so the proof can take in values
            // prior to 1970, so we need to subtract the difference between 1900 and 1970 (starting UNIX epoch)
            return minDate == min - SECONDS_BETWEEN_1900_AND_1970 && maxDate == max - SECONDS_BETWEEN_1900_AND_1970;
        } else {
            require(min != 0, "The proof lower bound must be non-zero, please use isExpiryDateBelowOrEqual instead");
            require(max != 0, "The proof upper bound must be non-zero, please use isExpiryDateAboveOrEqual instead");
            return minDate == min && maxDate == max;
        }
    }

    function _isDateBeforeOrEqual(uint256 maxDate, ProofType proofType, bytes calldata committedInputs)
        private
        pure
        returns (bool)
    {
        (uint256 min, uint256 max) = InputsExtractor.getDateProofInputs(committedInputs, proofType);
        require(min == 0, "The proof lower bound must be 0, please use _isDateBetween instead");
        require(proofType == ProofType.BIRTHDATE || proofType == ProofType.EXPIRY_DATE, "Invalid proof type");
        if (proofType == ProofType.BIRTHDATE) {
            require(max != 0, "The proof upper bound must be non-zero, please use isBirthdateAboveOrEqual instead");
            // Birthdate comparison dates use 1900 as the starting epoch so the proof can take in value
            // prior to 1970, so we need to subtract the difference between 1900 and 1970 (starting UNIX epoch)
            return maxDate == max - SECONDS_BETWEEN_1900_AND_1970;
        } else {
            require(max != 0, "The proof upper bound must be non-zero, please use isExpiryDateAboveOrEqual instead");
            return maxDate == max;
        }
    }

    /**
     * @notice Checks if the birthdate is after or equal to the given date
     * @param minDate The birthdate must be after or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is after or equal to the given date, false otherwise
     */
    function isBirthdateAfterOrEqual(uint256 minDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateAfterOrEqual(minDate, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the birthdate is after the given date
     * @param minDate The birthdate must be after this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is after the given date, false otherwise
     */
    function isBirthdateAfter(uint256 minDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateAfterOrEqual(minDate + 1 days, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the birthdate is between the given dates
     * @param minDate The birthdate must be after or equal to this date
     * @param maxDate The birthdate must be before or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is between the given dates, false otherwise
     */
    function isBirthdateBetween(uint256 minDate, uint256 maxDate, bytes calldata committedInputs)
        public
        pure
        returns (bool)
    {
        return _isDateBetween(minDate, maxDate, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the birthdate is before or equal to the given date
     * @param maxDate The birthdate must be before or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is before or equal to the given date, false otherwise
     */
    function isBirthdateBeforeOrEqual(uint256 maxDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBeforeOrEqual(maxDate, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the birthdate is before the given date
     * @param maxDate The birthdate must be before this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is before the given date, false otherwise
     */
    function isBirthdateBefore(uint256 maxDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBeforeOrEqual(maxDate - 1 days, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the birthdate is equal to the given date
     * @param date The birthdate must be equal to this date
     * @param committedInputs The committed inputs
     * @return True if the birthdate is equal to the given date, false otherwise
     */
    function isBirthdateEqual(uint256 date, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBetween(date, date, ProofType.BIRTHDATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is after or equal to the given date
     * @param minDate The expiry date must be after or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is after or equal to the given date, false otherwise
     */
    function isExpiryDateAfterOrEqual(uint256 minDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateAfterOrEqual(minDate, ProofType.EXPIRY_DATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is after the given date
     * @param minDate The expiry date must be after this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is after the given date, false otherwise
     */
    function isExpiryDateAfter(uint256 minDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateAfterOrEqual(minDate + 1 days, ProofType.EXPIRY_DATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is between the given dates
     * @param minDate The expiry date must be after or equal to this date
     * @param maxDate The expiry date must be before or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is between the given dates, false otherwise
     */
    function isExpiryDateBetween(uint256 minDate, uint256 maxDate, bytes calldata committedInputs)
        public
        pure
        returns (bool)
    {
        return _isDateBetween(minDate, maxDate, ProofType.EXPIRY_DATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is before or equal to the given date
     * @param maxDate The expiry date must be before or equal to this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is before or equal to the given date, false otherwise
     */
    function isExpiryDateBeforeOrEqual(uint256 maxDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBeforeOrEqual(maxDate, ProofType.EXPIRY_DATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is before the given date
     * @param maxDate The expiry date must be before this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is before the given date, false otherwise
     */
    function isExpiryDateBefore(uint256 maxDate, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBeforeOrEqual(maxDate - 1 days, ProofType.EXPIRY_DATE, committedInputs);
    }

    /**
     * @notice Checks if the expiry date is equal to the given date
     * @param date The expiry date must be equal to this date
     * @param committedInputs The committed inputs
     * @return True if the expiry date is equal to the given date, false otherwise
     */
    function isExpiryDateEqual(uint256 date, bytes calldata committedInputs) public pure returns (bool) {
        return _isDateBetween(date, date, ProofType.EXPIRY_DATE, committedInputs);
    }

    function isCountryInOrOut(string[] memory countryList, ProofType proofType, bytes calldata committedInputs)
        private
        pure
        returns (bool)
    {
        (string[] memory inputCountryList, uint256 inputCountryListLength) =
            InputsExtractor.getCountryProofInputs(committedInputs, proofType);
        if (countryList.length != inputCountryListLength) {
            return false;
        }
        for (uint256 i = 0; i < inputCountryListLength; i++) {
            if (!StringUtils.equals(countryList[i], inputCountryList[i])) {
                return false;
            }
        }
        return true;
    }

    /**
     * @notice Checks if the nationality is in the list of countries
     * @param countryList The list of countries (needs to match exactly the list of countries in the proof)
     * @param committedInputs The committed inputs
     * @return True if the nationality is in the list of countries, false otherwise
     */
    function isNationalityIn(string[] memory countryList, bytes calldata committedInputs) external pure returns (bool) {
        return isCountryInOrOut(countryList, ProofType.NATIONALITY_INCLUSION, committedInputs);
    }

    /**
     * @notice Checks if the issuing country is in the list of countries
     * @param countryList The list of countries (needs to match exactly the list of countries in the proof)
     * @param committedInputs The committed inputs
     * @return True if the issuing country is in the list of countries, false otherwise
     */
    function isIssuingCountryIn(string[] memory countryList, bytes calldata committedInputs)
        external
        pure
        returns (bool)
    {
        return isCountryInOrOut(countryList, ProofType.ISSUING_COUNTRY_INCLUSION, committedInputs);
    }

    /**
     * @notice Checks if the nationality is not in the list of countries
     * @param countryList The list of countries (needs to match exactly the list of countries in the proof)
     * Note: The list of countries must be sorted in alphabetical order
     * @param committedInputs The committed inputs
     * @return True if the nationality is not in the list of countries, false otherwise
     */
    function isNationalityOut(string[] memory countryList, bytes calldata committedInputs)
        external
        pure
        returns (bool)
    {
        return isCountryInOrOut(countryList, ProofType.NATIONALITY_EXCLUSION, committedInputs);
    }

    /**
     * @notice Checks if the issuing country is not in the list of countries
     * @param countryList The list of countries (needs to match exactly the list of countries in the proof)
     * Note: The list of countries must be sorted in alphabetical order
     * @param committedInputs The committed inputs
     * @return True if the issuing country is not in the list of countries, false otherwise
     */
    function isIssuingCountryOut(string[] memory countryList, bytes calldata committedInputs)
        external
        pure
        returns (bool)
    {
        return isCountryInOrOut(countryList, ProofType.ISSUING_COUNTRY_EXCLUSION, committedInputs);
    }

    /**
     * @notice Gets the data bound to the proof
     * @param committedInputs The committed inputs
     * @return boundData The data bound to the proof
     */
    function getBoundData(bytes calldata committedInputs) external pure returns (BoundData memory boundData) {
        bytes memory data = InputsExtractor.getBindProofInputs(committedInputs);
        (boundData.senderAddress, boundData.chainId, boundData.customData) = InputsExtractor.getBoundData(data);
    }

    /**
     * @notice Checks if the sanctions root is valid against the expected sanction list(s)
     * @param currentTimestamp The current timestamp (preferably from the proof rather than the block timestamp).
     * This is used to check the validity of the sanctions root at that specific time.
     * @param isStrict Whether the sanctions check was strict or not
     * @param committedInputs The committed inputs
     * @return True if the sanctions root is valid against the expected sanction list(s), false otherwise
     */
    function isSanctionsRootValid(uint256 currentTimestamp, bool isStrict, bytes calldata committedInputs)
        external
        view
        returns (bool)
    {
        return _isSanctionsRootValid(currentTimestamp, isStrict, committedInputs);
    }

    function _isSanctionsRootValid(uint256 currentTimestamp, bool isStrict, bytes calldata committedInputs)
        internal
        view
        returns (bool)
    {
        (bytes32 proofSanctionsRoot, bool retrievedIsStrict) = InputsExtractor.getSanctionsProofInputs(committedInputs);
        require(isStrict == retrievedIsStrict, "Invalid sanctions check mode");
        return rootRegistry.isRootValid(RegistryID.SANCTIONS, proofSanctionsRoot, currentTimestamp);
    }

    /**
     * @notice Enforces that the proof checks against the expected sanction list(s)
     * @param currentTimestamp The current timestamp (preferably from the proof rather than the block timestamp).
     * This is used to check the validity of the sanctions root at that specific time.
     * @param isStrict Whether the sanctions check was strict or not
     * @param committedInputs The committed inputs
     */
    function enforceSanctionsRoot(uint256 currentTimestamp, bool isStrict, bytes calldata committedInputs)
        external
        view
    {
        bool isValid = _isSanctionsRootValid(currentTimestamp, isStrict, committedInputs);
        require(isValid, "Invalid sanctions registry root");
    }

    /**
     * @notice Checks if the proof is tied to a FaceMatch verification
     * @dev Without a FaceMatch entry, a device attested ID entry (strict mode) is the face match evidence
     * @param faceMatchMode The FaceMatch mode expected to be used in the verification
     * @param os The operating system on which the proof should have been generated (Any (0), iOS (1), Android (2))
     * @param committedInputs The committed inputs
     * @return True if the proof is tied to a valid FaceMatch verification, false otherwise
     */
    function isFaceMatchVerified(FaceMatchMode faceMatchMode, OS os, bytes calldata committedInputs)
        external
        view
        returns (bool)
    {
        (
            bytes32 rootKeyHash,
            Environment environment,
            bytes32 appIdHash,
            bytes32 integrityPublicKeyHash,
            FaceMatchMode retrievedFaceMatchMode,
            bytes32 revocationRoot
        ) = !InputsExtractor.containsProofType(committedInputs, ProofType.FACEMATCH)
            && InputsExtractor.containsProofType(committedInputs, ProofType.ATTESTED_ID)
            ? InputsExtractor.getAttestedIdProofInputs(committedInputs)
            : InputsExtractor.getFacematchProofInputs(committedInputs);
        if (environment != Environment.PRODUCTION || retrievedFaceMatchMode != faceMatchMode) return false;
        bool isIosAppIdHash = appIdHash == AppAttest.IOS_APP_ID_HASH || appIdHash == AppAttest.IOS_APP_CLIP_APP_ID_HASH;
        bool isIos = rootKeyHash == AppAttest.APPLE_ROOT_KEY_HASH && isIosAppIdHash
            && integrityPublicKeyHash == bytes32(0) && revocationRoot == bytes32(0);
        if (isIos) return os == OS.IOS || os == OS.ANY;
        bool isAndroid =
            (rootKeyHash == AppAttest.GOOGLE_RSA_ROOT_KEY_HASH || rootKeyHash == AppAttest.GOOGLE_ECDSA_ROOT_KEY_HASH)
                && appIdHash == AppAttest.ANDROID_APP_ID_HASH
                && integrityPublicKeyHash == AppAttest.ANDROID_INTEGRITY_PUBLIC_KEY_HASH;
        if (!isAndroid || (os != OS.ANDROID && os != OS.ANY)) return false;
        return AttestationRevocation.isRootAccepted(rootRegistry, revocationRoot, block.timestamp);
    }

    /**
     * @notice Gets the address the proof discloses, once its evidence checks out (see getAddressVerificationMethod)
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return The address, its lines joined by "\n"
     */
    function getAddress(uint256 timestamp, bytes calldata committedInputs) external view returns (string memory) {
        AddressInputs memory inputs = _getCheckedAddressInputs(timestamp, committedInputs);
        require(inputs.isDisclosed, "Address not disclosed");
        return inputs.text;
    }

    /**
     * @notice Gets how the address was obtained, once its evidence checks out: a chip's (100) needs
     *         nothing more, an Aadhaar QR's (101) certificate registry root must be valid, and a device
     *         attestation (200-399) must be the ZKPassport app's in production, with an accepted
     *         revocation root on Android
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return The address's verification method, see lib/VerificationMethods.sol
     */
    function getAddressVerificationMethod(uint256 timestamp, bytes calldata committedInputs)
        public
        view
        returns (uint256)
    {
        return _getCheckedAddressInputs(timestamp, committedInputs).verificationMethod;
    }

    /**
     * @notice Gets how the address is tied to the ID that proves identity, once its evidence checks out
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return The same document, or another one linked by a strict face match against both portraits
     */
    function getAddressHolderLink(uint256 timestamp, bytes calldata committedInputs)
        external
        view
        returns (AddressHolderLink)
    {
        return _getCheckedAddressInputs(timestamp, committedInputs).holderLink;
    }

    /**
     * @notice Whether the address's verification method is in a list of accepted ones
     * @param allowedVerificationMethods Exact schemes and/or whole tiers, as isVerificationMethodAllowed
     *        takes them, plus tier 3 for an address the user entered. Empty means tier 1 only.
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return True if accepted, false otherwise
     */
    function isAddressVerificationMethodAllowed(
        uint256[] memory allowedVerificationMethods,
        uint256 timestamp,
        bytes calldata committedInputs
    ) public view returns (bool) {
        return VerificationMethods.isAddressAllowed(
            getAddressVerificationMethod(timestamp, committedInputs), allowedVerificationMethods
        );
    }

    /**
     * @notice Reverts unless the address's verification method is accepted, see isAddressVerificationMethodAllowed
     */
    function enforceAddressVerificationMethod(
        uint256[] memory allowedVerificationMethods,
        uint256 timestamp,
        bytes calldata committedInputs
    ) external view {
        require(
            isAddressVerificationMethodAllowed(allowedVerificationMethods, timestamp, committedInputs),
            "Address verification method not allowed"
        );
    }

    /**
     * @notice Checks if the address's country is in the list of countries
     * @param countryList The list of countries (needs to match exactly the list of countries in the proof)
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return True if the address's country is in the list of countries, false otherwise
     */
    function isAddressCountryIn(string[] memory countryList, uint256 timestamp, bytes calldata committedInputs)
        external
        view
        returns (bool)
    {
        AddressInputs memory inputs = _getCheckedAddressInputs(timestamp, committedInputs);
        return inputs.hasCountryInclusion && _isSameCountryList(countryList, inputs.countryInclusion);
    }

    /**
     * @notice Checks if the address's country is not in the list of countries
     * @param countryList The list of countries, sorted (needs to match exactly the list of countries in the proof)
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return True if the address's country is not in the list of countries, false otherwise
     */
    function isAddressCountryOut(string[] memory countryList, uint256 timestamp, bytes calldata committedInputs)
        external
        view
        returns (bool)
    {
        AddressInputs memory inputs = _getCheckedAddressInputs(timestamp, committedInputs);
        return inputs.hasCountryExclusion && _isSameCountryList(countryList, inputs.countryExclusion);
    }

    /**
     * @notice Gets the approximate location an address the user entered (tier 3) carries
     * @param timestamp The proof's timestamp, from getProofTimestamp, at which registry roots are checked
     * @param committedInputs The committed inputs
     * @return The location reading taken when the proof was made
     */
    function getAddressLocation(uint256 timestamp, bytes calldata committedInputs)
        external
        view
        returns (AddressLocation memory)
    {
        AddressInputs memory inputs = _getCheckedAddressInputs(timestamp, committedInputs);
        require(inputs.hasLocation, "Address has no location");
        return inputs.location;
    }

    // The address inputs, once the evidence behind them checks out for their verification method
    function _getCheckedAddressInputs(uint256 timestamp, bytes calldata committedInputs)
        private
        view
        returns (AddressInputs memory inputs)
    {
        inputs = InputsExtractor.getAddressInputs(committedInputs);
        uint256 method = inputs.verificationMethod;
        uint256 tier = VerificationMethods.addressTierOf(method);
        bool hasNoAttestation = inputs.environment == Environment.DEVELOPMENT && inputs.appIdHash == 0
            && inputs.integrityPublicKeyHash == 0 && inputs.revocationRoot == 0;

        if (method == VerificationMethod.ICAO_CHIP) {
            require(hasNoAttestation && inputs.anchor == 0, "Invalid chip address anchors");
        } else if (method == VerificationMethod.UIDAI_AADHAAR) {
            require(
                hasNoAttestation && rootRegistry.isRootValid(RegistryID.CERTIFICATE, inputs.anchor, timestamp),
                "Invalid Aadhaar address certificate root"
            );
        } else if (tier == VerificationTier.DEVICE_ATTESTED || tier == VerificationTier.SELF_DECLARED) {
            _checkAddressAttestation(method, inputs, timestamp);
        } else {
            revert("Address verification method not supported");
        }

        require(
            inputs.holderLink == AddressHolderLink.SAME_DOCUMENT || tier != VerificationTier.GOVERNMENT_SIGNED,
            "Invalid address holder link"
        );
        require(inputs.hasLocation == (tier == VerificationTier.SELF_DECLARED), "Invalid address location");
    }

    // A device attestation must be the ZKPassport app's in production, on the platform the method names
    function _checkAddressAttestation(uint256 method, AddressInputs memory inputs, uint256 timestamp) private view {
        require(
            FaceMatch.isGenuine(inputs.anchor, inputs.environment, inputs.appIdHash, inputs.integrityPublicKeyHash),
            "Invalid address attestation"
        );
        bool isIos = inputs.anchor == AppAttest.APPLE_ROOT_KEY_HASH;
        bool isIosMethod =
            method == VerificationMethod.ATTESTED_CAPTURE_IOS || method == VerificationMethod.SELF_DECLARED_IOS;
        bool isAndroidMethod =
            method == VerificationMethod.ATTESTED_CAPTURE_ANDROID || method == VerificationMethod.SELF_DECLARED_ANDROID;
        require(isIos ? isIosMethod : isAndroidMethod, "Address verification method not supported");
        require(
            isIos
                ? inputs.revocationRoot == 0
                : AttestationRevocation.isRootAccepted(rootRegistry, inputs.revocationRoot, timestamp),
            "Invalid address attestation revocation root"
        );
    }

    function _isSameCountryList(string[] memory expected, string[] memory actual) private pure returns (bool) {
        if (expected.length != actual.length) {
            return false;
        }
        for (uint256 i = 0; i < actual.length; i++) {
            if (!StringUtils.equals(expected[i], actual[i])) {
                return false;
            }
        }
        return true;
    }

    /**
     * @notice Gets the timestamp the proof was generated at
     * @param publicInputs The public inputs of the proof
     * @return The timestamp the proof was generated at
     */
    function getProofTimestamp(bytes32[] calldata publicInputs) external pure returns (uint256) {
        return uint256(publicInputs[PublicInput.CURRENT_DATE_INDEX]);
    }

    /**
     * @notice Gets the nullifier type the proof was generated with
     * @param publicInputs The public inputs of the proof
     * @return The nullifier type of the proof
     */
    function getNullifierType(bytes32[] calldata publicInputs) public pure returns (NullifierType) {
        return NullifierType(uint256(publicInputs[publicInputs.length - PublicInput.NULLIFIER_TYPE_OFFSET_FROM_END]));
    }

    /**
     * @notice Enforces that the proof was generated with the expected nullifier type
     * @dev A mock type matches its real counterpart, as mock proofs are only accepted in dev mode
     * @param expectedNullifierType The expected nullifier type
     * @param publicInputs The public inputs of the proof
     */
    function enforceNullifierType(NullifierType expectedNullifierType, bytes32[] calldata publicInputs) external pure {
        require(_realNullifierType(publicInputs) == expectedNullifierType, "Invalid nullifier type");
    }

    function _realNullifierType(bytes32[] calldata publicInputs) private pure returns (NullifierType) {
        NullifierType nullifierType = getNullifierType(publicInputs);
        if (nullifierType == NullifierType.SALTED_MOCK_NULLIFIER) {
            return NullifierType.SALTED_NULLIFIER;
        }
        if (nullifierType == NullifierType.NON_SALTED_MOCK_NULLIFIER) {
            // Mock IDs keep their mock type even when the nullifier is hidden
            bool hasNullifier =
                publicInputs[publicInputs.length - PublicInput.SCOPED_NULLIFIER_OFFSET_FROM_END] != bytes32(0);
            return hasNullifier ? NullifierType.NON_SALTED_NULLIFIER : NullifierType.NONE_NULLIFIER;
        }
        return nullifierType;
    }

    /**
     * @notice Gets the verification method the ID was verified with, see lib/VerificationMethods.sol
     * @param publicInputs The public inputs of the proof
     * @return The verification method
     */
    function getVerificationMethod(bytes32[] calldata publicInputs) public pure returns (uint256) {
        return uint256(publicInputs[publicInputs.length - PublicInput.VERIFICATION_METHOD_OFFSET_FROM_END]);
    }

    /**
     * @notice Whether the proof's verification method is in a list of accepted ones
     * @param allowedVerificationMethods Exact schemes (e.g. 201) and/or whole tiers (an entry below 100,
     *        e.g. 1 for every issuer-signed scheme), so [1, 201] accepts tier 1 and Android camera reads.
     *        Empty means tier 1 only.
     * @param publicInputs The public inputs of the proof
     * @return True if accepted, false otherwise
     */
    function isVerificationMethodAllowed(uint256[] memory allowedVerificationMethods, bytes32[] calldata publicInputs)
        public
        pure
        returns (bool)
    {
        return VerificationMethods.isAllowed(getVerificationMethod(publicInputs), allowedVerificationMethods);
    }

    /**
     * @notice Reverts unless the proof's verification method is accepted, see isVerificationMethodAllowed
     * @param allowedVerificationMethods Exact schemes and/or whole tiers; empty means tier 1 only
     * @param publicInputs The public inputs of the proof
     */
    function enforceVerificationMethod(uint256[] memory allowedVerificationMethods, bytes32[] calldata publicInputs)
        external
        pure
    {
        require(
            isVerificationMethodAllowed(allowedVerificationMethods, publicInputs), "Verification method not allowed"
        );
    }

    /**
     * @notice Verifies that the proof was generated for the given scope (domain) and subscope (service scope)
     * @param publicInputs The public inputs of the proof
     * @param scope The scope (domain) to check against
     * @param subscope The subscope (service scope) to check against
     * @return True if valid, false otherwise
     */
    function verifyScopes(bytes32[] calldata publicInputs, string calldata scope, string calldata subscope)
        external
        pure
        returns (bool)
    {
        // One byte is dropped at the end
        // What we call scope internally is derived from the domain
        bytes32 scopeHash = StringUtils.isEmpty(scope) ? bytes32(0) : sha256(abi.encodePacked(scope)) >> 8;
        // What we call the subscope internally is the service scope specified manually in the SDK
        bytes32 subscopeHash = StringUtils.isEmpty(subscope) ? bytes32(0) : sha256(abi.encodePacked(subscope)) >> 8;
        return
            publicInputs[PublicInput.SCOPE_INDEX] == scopeHash
                && publicInputs[PublicInput.SUBSCOPE_INDEX] == subscopeHash;
    }
}
