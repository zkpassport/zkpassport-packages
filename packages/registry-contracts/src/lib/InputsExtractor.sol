// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
/*
 ______ _     _  _____  _______ _______ _______  _____   _____   ______ _______
  ____/ |____/  |_____] |_____| |______ |______ |_____] |     | |_____/    |
 /_____ |    \_ |       |     | ______| ______| |       |_____| |    \_    |

*/

pragma solidity ^0.8.30;

import {
    MRZIndex,
    MRZLength,
    CommittedInputLen,
    AddressRecord,
    COUNTRY_LIST_LENGTH,
    BOUND_DATA_LENGTH,
    TIMESTAMP_LENGTH
} from "./Constants.sol";
import {
    DisclosedData,
    ProofType,
    FaceMatchMode,
    Environment,
    BoundDataIdentifier,
    AddressHolderLink,
    AddressLocation
} from "./Types.sol";

// What an address proof commits to, read from its committed inputs' sub-records
struct AddressInputs {
    uint256 verificationMethod;
    AddressHolderLink holderLink;
    // A device attestation's root key hash for methods 200-399, the certificate registry root for an
    // Aadhaar QR (101), zero for a chip (100)
    bytes32 anchor;
    // The rest of a device attestation's anchors, zero for any other method
    Environment environment;
    bytes32 appIdHash;
    bytes32 integrityPublicKeyHash;
    bytes32 revocationRoot;
    bool isDisclosed;
    string text;
    bool hasCountryInclusion;
    string[] countryInclusion;
    bool hasCountryExclusion;
    string[] countryExclusion;
    bool hasLocation;
    AddressLocation location;
}

/**
 * @title InputsExtractor
 * @dev Utility functions for extracting inputs from committed inputs
 */
library InputsExtractor {
    function getDisclosedData(bytes calldata discloseBytes, bool isIDCard)
        public
        pure
        returns (DisclosedData memory disclosedData)
    {
        if (!isIDCard) {
            disclosedData.name = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_NAME_INDEX:MRZIndex.PASSPORT_MRZ_NAME_INDEX
                            + MRZLength.PASSPORT_MRZ_NAME_LENGTH
                ]
            );
            disclosedData.issuingCountry = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_ISSUING_COUNTRY_INDEX:MRZIndex.PASSPORT_MRZ_ISSUING_COUNTRY_INDEX
                            + MRZLength.PASSPORT_MRZ_ISSUING_COUNTRY_LENGTH
                ]
            );
            disclosedData.nationality = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_NATIONALITY_INDEX:MRZIndex.PASSPORT_MRZ_NATIONALITY_INDEX
                            + MRZLength.PASSPORT_MRZ_NATIONALITY_LENGTH
                ]
            );
            disclosedData.gender = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_GENDER_INDEX:MRZIndex.PASSPORT_MRZ_GENDER_INDEX
                            + MRZLength.PASSPORT_MRZ_GENDER_LENGTH
                ]
            );
            disclosedData.birthDate = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_BIRTHDATE_INDEX:MRZIndex.PASSPORT_MRZ_BIRTHDATE_INDEX
                            + MRZLength.PASSPORT_MRZ_BIRTHDATE_LENGTH
                ]
            );
            disclosedData.expiryDate = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_EXPIRY_DATE_INDEX:MRZIndex.PASSPORT_MRZ_EXPIRY_DATE_INDEX
                            + MRZLength.PASSPORT_MRZ_EXPIRY_DATE_LENGTH
                ]
            );
            disclosedData.documentNumber = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_DOCUMENT_NUMBER_INDEX:MRZIndex.PASSPORT_MRZ_DOCUMENT_NUMBER_INDEX
                            + MRZLength.PASSPORT_MRZ_DOCUMENT_NUMBER_LENGTH
                ]
            );
            disclosedData.documentType = string(
                discloseBytes[MRZIndex.PASSPORT_MRZ_DOCUMENT_TYPE_INDEX:MRZIndex.PASSPORT_MRZ_DOCUMENT_TYPE_INDEX
                            + MRZLength.PASSPORT_MRZ_DOCUMENT_TYPE_LENGTH
                ]
            );
        } else {
            disclosedData.name = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_NAME_INDEX:MRZIndex.ID_CARD_MRZ_NAME_INDEX
                            + MRZLength.ID_CARD_MRZ_NAME_LENGTH
                ]
            );
            disclosedData.issuingCountry = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_ISSUING_COUNTRY_INDEX:MRZIndex.ID_CARD_MRZ_ISSUING_COUNTRY_INDEX
                            + MRZLength.ID_CARD_MRZ_ISSUING_COUNTRY_LENGTH
                ]
            );
            disclosedData.nationality = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_NATIONALITY_INDEX:MRZIndex.ID_CARD_MRZ_NATIONALITY_INDEX
                            + MRZLength.ID_CARD_MRZ_NATIONALITY_LENGTH
                ]
            );
            disclosedData.gender = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_GENDER_INDEX:MRZIndex.ID_CARD_MRZ_GENDER_INDEX
                            + MRZLength.ID_CARD_MRZ_GENDER_LENGTH
                ]
            );
            disclosedData.birthDate = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_BIRTHDATE_INDEX:MRZIndex.ID_CARD_MRZ_BIRTHDATE_INDEX
                            + MRZLength.ID_CARD_MRZ_BIRTHDATE_LENGTH
                ]
            );
            disclosedData.expiryDate = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_EXPIRY_DATE_INDEX:MRZIndex.ID_CARD_MRZ_EXPIRY_DATE_INDEX
                            + MRZLength.ID_CARD_MRZ_EXPIRY_DATE_LENGTH
                ]
            );
            disclosedData.documentNumber = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_DOCUMENT_NUMBER_INDEX:MRZIndex.ID_CARD_MRZ_DOCUMENT_NUMBER_INDEX
                            + MRZLength.ID_CARD_MRZ_DOCUMENT_NUMBER_LENGTH
                ]
            );
            disclosedData.documentType = string(
                discloseBytes[MRZIndex.ID_CARD_MRZ_DOCUMENT_TYPE_INDEX:MRZIndex.ID_CARD_MRZ_DOCUMENT_TYPE_INDEX
                            + MRZLength.ID_CARD_MRZ_DOCUMENT_TYPE_LENGTH
                ]
            );
        }
    }

    function getDiscloseProofInputs(bytes calldata committedInputs)
        public
        pure
        returns (bytes memory discloseMask, bytes memory discloseBytes)
    {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType proofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (proofType == ProofType.DISCLOSE && length == CommittedInputLen.DISCLOSE_BYTES) {
                discloseMask = committedInputs[offset:offset + MRZLength.MRZ_MAX_LENGTH];
                discloseBytes = committedInputs[offset + MRZLength.MRZ_MAX_LENGTH:offset + MRZLength.MRZ_MAX_LENGTH * 2];
                foundCount++;
            }
            offset += length;
        }
        require(foundCount > 0, "Disclose proof inputs not found");
        require(foundCount == 1, "Found multiple disclose proofs, the proof should only have one");
    }

    function getDateProofInputs(bytes calldata committedInputs, ProofType proofType)
        public
        pure
        returns (uint256 minDate, uint256 maxDate)
    {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (proofType == retrievedProofType && length == CommittedInputLen.COMPARE_EXPIRY) {
                // Get rid of the padding 0s bytes as the timestamp is contained within the first 64 bits
                // i.e. 256 - 64 = 192
                minDate = uint256(bytes32(committedInputs[offset:offset + TIMESTAMP_LENGTH])) >> 192;
                maxDate =
                    uint256(bytes32(committedInputs[offset + TIMESTAMP_LENGTH:offset + TIMESTAMP_LENGTH * 2])) >> 192;
                foundCount++;
            }
            offset += length;
        }
        if (proofType == ProofType.BIRTHDATE) {
            require(foundCount > 0, "Compare birthdate proof inputs not found");
            require(foundCount == 1, "Found multiple compare birthdate proofs, the proof should only have one");
        } else {
            require(foundCount > 0, "Compare expiry date proof inputs not found");
            require(foundCount == 1, "Found multiple compare expiry date proofs, the proof should only have one");
        }
    }

    function getAgeProofInputs(bytes calldata committedInputs) public pure returns (uint8 minAge, uint8 maxAge) {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (retrievedProofType == ProofType.AGE && length == CommittedInputLen.COMPARE_AGE) {
                minAge = uint8(committedInputs[offset]);
                maxAge = uint8(committedInputs[offset + 1]);
                foundCount++;
            }
            offset += length;
        }
        require(foundCount > 0, "Compare age proof inputs not found");
        require(foundCount == 1, "Found multiple compare age proofs, the proof should only have one");
    }

    function getCountryListLength(bytes calldata committedInputs, ProofType proofType)
        public
        pure
        returns (uint256 countryListLength)
    {
        uint256 offset = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (proofType == retrievedProofType && length == CommittedInputLen.INCL_NATIONALITY) {
                for (uint256 j = 0; j < COUNTRY_LIST_LENGTH; j++) {
                    // The circuit constrains that once we've reached the first `0`,
                    // we won't encounter any further nonzero values.
                    // We don't need to include the padding bytes
                    if (committedInputs[offset] == 0) return j;
                    offset += 3;
                }
                offset += length - COUNTRY_LIST_LENGTH * 3;
            } else {
                offset += length;
            }
        }
    }

    function getCountryProofInputs(bytes calldata committedInputs, ProofType proofType)
        public
        pure
        returns (string[] memory countryList, uint256 countryListLength)
    {
        require(
            proofType == ProofType.NATIONALITY_INCLUSION || proofType == ProofType.ISSUING_COUNTRY_INCLUSION
                || proofType == ProofType.NATIONALITY_EXCLUSION || proofType == ProofType.ISSUING_COUNTRY_EXCLUSION,
            "Invalid proof type"
        );
        uint256 offset = 0;
        uint256 foundCount = 0;
        countryListLength = getCountryListLength(committedInputs, proofType);
        countryList = new string[](countryListLength);
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (proofType == retrievedProofType && length == CommittedInputLen.INCL_NATIONALITY) {
                for (uint256 j = 0; j < countryListLength; j++) {
                    countryList[j] = string(committedInputs[offset:offset + 3]);
                    offset += 3;
                }
                offset += length - countryListLength * 3;
                foundCount++;
            } else {
                offset += length;
            }
        }
        if (proofType == ProofType.ISSUING_COUNTRY_INCLUSION) {
            require(foundCount > 0, "Inclusion country proof inputs not found");
            require(foundCount == 1, "Found multiple inclusion country proofs, the proof should only have one");
        } else if (proofType == ProofType.ISSUING_COUNTRY_EXCLUSION) {
            require(foundCount > 0, "Exclusion country proof inputs not found");
            require(foundCount == 1, "Found multiple exclusion country proofs, the proof should only have one");
        } else if (proofType == ProofType.NATIONALITY_INCLUSION) {
            require(foundCount > 0, "Inclusion nationality proof inputs not found");
            require(foundCount == 1, "Found multiple inclusion nationality proofs, the proof should only have one");
        } else if (proofType == ProofType.NATIONALITY_EXCLUSION) {
            require(foundCount > 0, "Exclusion nationality proof inputs not found");
            require(foundCount == 1, "Found multiple exclusion nationality proofs, the proof should only have one");
        }
    }

    function getBindProofInputs(bytes calldata committedInputs) public pure returns (bytes memory data) {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (retrievedProofType == ProofType.BIND && length == CommittedInputLen.BIND) {
                data = committedInputs[offset:offset + BOUND_DATA_LENGTH];
                foundCount++;
            }
            offset += length;
        }
        require(foundCount > 0, "Bind data proof inputs not found");
        require(foundCount == 1, "Found multiple bind data proofs, the proof should only have one");
    }

    function getSanctionsProofInputs(bytes calldata committedInputs)
        public
        pure
        returns (bytes32 sanctionsTreesCommitment, bool isStrict)
    {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (retrievedProofType == ProofType.SANCTIONS && length == CommittedInputLen.SANCTIONS) {
                sanctionsTreesCommitment = bytes32(committedInputs[offset:offset + 32]);
                isStrict = uint8(committedInputs[offset + 32]) == 1;
                foundCount++;
            }
            offset += length;
        }
        require(foundCount > 0, "Sanctions proof inputs not found");
        require(foundCount == 1, "Found multiple sanctions proofs, the proof should only have one");
    }

    function getBoundData(bytes calldata data)
        public
        pure
        returns (address senderAddress, uint256 chainId, string memory customData)
    {
        uint256 offset = 0;
        while (offset < BOUND_DATA_LENGTH) {
            if (data[offset] == bytes1(uint8(BoundDataIdentifier.USER_ADDRESS))) {
                uint16 addressLength = uint16(bytes2(data[offset + 1:offset + 3]));
                senderAddress = address(bytes20(data[offset + 3:offset + 3 + addressLength]));
                offset += 2 + addressLength + 1;
            } else if (data[offset] == bytes1(uint8(BoundDataIdentifier.CHAIN_ID))) {
                uint16 chainIdLength = uint16(bytes2(data[offset + 1:offset + 3]));
                require(chainIdLength <= 32, "Chain id length too long");
                // bytes32 right pads while we want to left pad
                // so we shift the bytes to the right by 256 - (chainIdLength * 8)
                chainId = uint256(bytes32(data[offset + 3:offset + 3 + chainIdLength]) >> (256 - (chainIdLength * 8)));
                offset += 2 + chainIdLength + 1;
            } else if (data[offset] == bytes1(uint8(BoundDataIdentifier.CUSTOM_DATA))) {
                uint16 customDataLength = uint16(bytes2(data[offset + 1:offset + 3]));
                customData = string(data[offset + 3:offset + 3 + customDataLength]);
                offset += 2 + customDataLength + 1;
            } else {
                // Check that the data length is valid
                require(offset > 0 && offset <= BOUND_DATA_LENGTH, "Invalid data length");
                // Check that the padding is valid
                for (uint256 i = offset; i < BOUND_DATA_LENGTH; i++) {
                    require(data[i] == 0, "Invalid padding");
                }
                break;
            }
        }
    }

    function getFacematchProofInputs(bytes calldata committedInputs)
        public
        pure
        returns (
            bytes32 rootKeyHash,
            Environment environment,
            bytes32 appIdHash,
            bytes32 integrityPublicKeyHash,
            FaceMatchMode facematchMode,
            bytes32 revocationRoot
        )
    {
        return readFacematchProofInputs(committedInputs);
    }

    /// @notice Internal, so contracts can call it without linking this library
    function readFacematchProofInputs(bytes calldata committedInputs)
        internal
        pure
        returns (
            bytes32 rootKeyHash,
            Environment environment,
            bytes32 appIdHash,
            bytes32 integrityPublicKeyHash,
            FaceMatchMode facematchMode,
            bytes32 revocationRoot
        )
    {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            ProofType retrievedProofType = ProofType(uint8(committedInputs[offset]));
            uint16 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            offset += 3;
            if (retrievedProofType == ProofType.FACEMATCH && length == CommittedInputLen.FACEMATCH) {
                rootKeyHash = bytes32(committedInputs[offset:offset + 32]);
                environment = Environment(uint8(committedInputs[offset + 32]));
                appIdHash = bytes32(committedInputs[offset + 33:offset + 65]);
                integrityPublicKeyHash = bytes32(committedInputs[offset + 65:offset + 97]);
                facematchMode = FaceMatchMode(uint8(committedInputs[offset + 97]));
                revocationRoot = bytes32(committedInputs[offset + 98:offset + 130]);
                foundCount++;
            }
            offset += length;
        }
        require(foundCount > 0, "Facematch proof inputs not found");
        require(foundCount == 1, "Found multiple facematch proofs, the proof should only have one");
    }

    /**
     * @notice Reads the parameters of the attested ID proof, which must be the first committed input entry
     */
    function getAttestedIdProofInputs(bytes calldata committedInputs)
        internal
        pure
        returns (
            bytes32 rootKeyHash,
            Environment environment,
            bytes32 appIdHash,
            bytes32 integrityPublicKeyHash,
            FaceMatchMode facematchMode,
            bytes32 revocationRoot
        )
    {
        require(
            committedInputs.length >= 3 && uint8(committedInputs[0]) == uint8(ProofType.ATTESTED_ID),
            "Attested ID proof inputs not found"
        );
        require(
            uint16(bytes2(committedInputs[1:3])) == CommittedInputLen.ATTESTED_ID
                && committedInputs.length >= 3 + CommittedInputLen.ATTESTED_ID,
            "Invalid attested ID proof inputs length"
        );
        rootKeyHash = bytes32(committedInputs[3:35]);
        environment = Environment(uint8(committedInputs[35]));
        appIdHash = bytes32(committedInputs[36:68]);
        integrityPublicKeyHash = bytes32(committedInputs[68:100]);
        facematchMode = FaceMatchMode(uint8(committedInputs[100]));
        revocationRoot = bytes32(committedInputs[101:133]);
    }

    /**
     * @notice Whether any committed input entry is of the given proof type
     */
    function containsProofType(bytes calldata committedInputs, ProofType proofType) internal pure returns (bool) {
        uint256 offset = 0;
        while (offset < committedInputs.length) {
            if (uint8(committedInputs[offset]) == uint8(proofType)) {
                return true;
            }
            offset += 3 + uint16(bytes2(committedInputs[offset + 1:offset + 3]));
        }
        return false;
    }

    /**
     * @notice Reads the address proof's committed inputs. Refuses an unknown or repeated sub-record, a
     *         sub-record of the wrong length, a missing core or anything but zeros after the last
     *         sub-record, so inputs carrying a sub-record this version does not know fail closed.
     */
    function getAddressInputs(bytes calldata committedInputs) internal pure returns (AddressInputs memory inputs) {
        uint256 start = _findAddressEntry(committedInputs);
        uint256 end = start + CommittedInputLen.ADDRESS;
        bool[6] memory seen;

        uint256 offset = start;
        while (offset < end && committedInputs[offset] != 0) {
            uint8 tag = uint8(committedInputs[offset]);
            require(tag >= AddressRecord.CORE && tag <= AddressRecord.LOCATION && !seen[tag], "Invalid address record");
            seen[tag] = true;
            uint256 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            require(length == _addressRecordLength(tag) && offset + 3 + length <= end, "Invalid address record length");
            bytes calldata value = committedInputs[offset + 3:offset + 3 + length];
            if (tag == AddressRecord.CORE) {
                _readAddressCore(value, inputs);
            } else if (tag == AddressRecord.DISCLOSE) {
                inputs.isDisclosed = true;
                inputs.text = _readCanonicalAddress(value);
            } else if (tag == AddressRecord.COUNTRY_INCLUSION) {
                inputs.hasCountryInclusion = true;
                inputs.countryInclusion = _readCountryList(value);
            } else if (tag == AddressRecord.COUNTRY_EXCLUSION) {
                inputs.hasCountryExclusion = true;
                inputs.countryExclusion = _readCountryList(value);
            } else {
                inputs.hasLocation = true;
                inputs.location = _readLocation(value);
            }
            offset += 3 + length;
        }
        require(seen[AddressRecord.CORE], "Address core not found");
        require(_isZero(committedInputs[offset:end]), "Unexpected bytes after the address records");
    }

    function _findAddressEntry(bytes calldata committedInputs) private pure returns (uint256 start) {
        uint256 offset = 0;
        uint256 foundCount = 0;
        while (offset < committedInputs.length) {
            uint256 length = uint16(bytes2(committedInputs[offset + 1:offset + 3]));
            if (uint8(committedInputs[offset]) == uint8(ProofType.ADDRESS) && length == CommittedInputLen.ADDRESS) {
                start = offset + 3;
                foundCount++;
            }
            offset += 3 + length;
        }
        require(foundCount > 0, "Address proof inputs not found");
        require(foundCount == 1, "Found multiple address proofs, the proof should only have one");
    }

    function _addressRecordLength(uint8 tag) private pure returns (uint256) {
        if (tag == AddressRecord.CORE) return AddressRecord.CORE_LENGTH;
        if (tag == AddressRecord.DISCLOSE) return AddressRecord.DISCLOSE_LENGTH;
        if (tag == AddressRecord.LOCATION) return AddressRecord.LOCATION_LENGTH;
        return AddressRecord.COUNTRIES_LENGTH;
    }

    function _readAddressCore(bytes calldata value, AddressInputs memory inputs) private pure {
        inputs.verificationMethod = uint16(bytes2(value[0:2]));
        uint8 holderLink = uint8(value[2]);
        require(
            holderLink == uint8(AddressHolderLink.SAME_DOCUMENT) || holderLink == uint8(AddressHolderLink.FACE_MATCH),
            "Invalid address holder link"
        );
        inputs.holderLink = AddressHolderLink(holderLink);
        inputs.anchor = bytes32(value[3:35]);
        require(uint8(value[35]) <= uint8(Environment.PRODUCTION), "Invalid address environment");
        inputs.environment = Environment(uint8(value[35]));
        inputs.appIdHash = bytes32(value[36:68]);
        inputs.integrityPublicKeyHash = bytes32(value[68:100]);
        inputs.revocationRoot = bytes32(value[100:132]);
    }

    // The text of a canonical address: its version byte, then UTF-8 text up to the zero padding
    function _readCanonicalAddress(bytes calldata value) private pure returns (string memory) {
        require(uint8(value[0]) == AddressRecord.CANONICAL_ADDRESS_VERSION, "Unknown canonical address version");
        uint256 end = value.length;
        while (end > 1 && value[end - 1] == 0) {
            end--;
        }
        return string(value[1:end]);
    }

    // Alpha-3 codes up to the first zero, which the circuit follows with zeros only
    function _readCountryList(bytes calldata value) private pure returns (string[] memory countries) {
        uint256 count = 0;
        while (count < COUNTRY_LIST_LENGTH && value[count * 3] != 0) {
            count++;
        }
        countries = new string[](count);
        for (uint256 i = 0; i < count; i++) {
            countries[i] = string(value[i * 3:i * 3 + 3]);
        }
    }

    function _readLocation(bytes calldata value) private pure returns (AddressLocation memory) {
        require(uint8(value[0]) == 1, "Invalid address location");
        return AddressLocation({
            latitude: int32(uint32(bytes4(value[1:5]))),
            longitude: int32(uint32(bytes4(value[5:9]))),
            accuracyMeters: uint32(bytes4(value[9:13])),
            timestamp: uint64(bytes8(value[13:21]))
        });
    }

    function _isZero(bytes calldata value) private pure returns (bool) {
        uint256 i = 0;
        for (; i + 32 <= value.length; i += 32) {
            if (bytes32(value[i:i + 32]) != 0) return false;
        }
        for (; i < value.length; i++) {
            if (value[i] != 0) return false;
        }
        return true;
    }
}
