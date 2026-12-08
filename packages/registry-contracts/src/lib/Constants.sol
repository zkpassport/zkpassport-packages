// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 ZKPassport
/*
 ______ _     _  _____  _______ _______ _______  _____   _____   ______ _______
  ____/ |____/  |_____] |_____| |______ |______ |_____] |     | |_____/    |
 /_____ |    \_ |       |     | ______| ______| |       |_____| |    \_    |

*/

pragma solidity ^0.8.30;

uint256 constant SECONDS_BETWEEN_1900_AND_1970 = 2208988800;
uint256 constant COUNTRY_LIST_LENGTH = 200;
uint256 constant BOUND_DATA_LENGTH = 509;
uint256 constant TIMESTAMP_LENGTH = 8;

// Registry IDs
library RegistryID {
    bytes32 constant CERTIFICATE = bytes32(0x0000000000000000000000000000000000000000000000000000000000000001);
    bytes32 constant CIRCUIT = bytes32(0x0000000000000000000000000000000000000000000000000000000000000002);
    bytes32 constant SANCTIONS = bytes32(0x0000000000000000000000000000000000000000000000000000000000000003);
    bytes32 constant ATTESTATION_REVOCATION =
        bytes32(0x0000000000000000000000000000000000000000000000000000000000000004);
}

// The lengths of the preimages of the `param_commitments` of the various disclosure circuits.
// Note: this is excluding the 3 bytes for the proof type and length
library CommittedInputLen {
    uint256 constant COMPARE_AGE = 2;
    uint256 constant COMPARE_BIRTHDATE = 16;
    uint256 constant COMPARE_EXPIRY = 16;
    uint256 constant DISCLOSE_BYTES = 180;
    uint256 constant INCL_ISSUING_COUNTRY = 600;
    uint256 constant EXCL_ISSUING_COUNTRY = 600;
    uint256 constant INCL_NATIONALITY = 600;
    uint256 constant EXCL_NATIONALITY = 600;
    uint256 constant BIND = 509;
    uint256 constant SANCTIONS = 33;
    uint256 constant FACEMATCH = 130;
    uint256 constant ATTESTED_ID = 130;
    uint256 constant ADDRESS = 2048;
}

// The sub-records of an address proof's committed inputs: a tag, a 2-byte length and the value
library AddressRecord {
    uint8 constant CORE = 1;
    uint8 constant DISCLOSE = 2;
    uint8 constant COUNTRY_INCLUSION = 3;
    uint8 constant COUNTRY_EXCLUSION = 4;
    uint8 constant LOCATION = 5;
    // Method (2), holder link (1), then the anchors: 32, 1, 32, 32 and 32 bytes, as a face match's
    uint256 constant CORE_LENGTH = 132;
    // The canonical address: a version byte, then UTF-8 text, zero-padded
    uint256 constant DISCLOSE_LENGTH = 256;
    uint256 constant COUNTRIES_LENGTH = 600;
    // A present flag, latitude, longitude, accuracy and time
    uint256 constant LOCATION_LENGTH = 21;
    uint8 constant CANONICAL_ADDRESS_VERSION = 1;
}

// Gather all the public input indices in one place
library PublicInput {
    uint256 constant CERTIFICATE_REGISTRY_ROOT_INDEX = 0;
    uint256 constant CIRCUIT_REGISTRY_ROOT_INDEX = 1;
    uint256 constant CURRENT_DATE_INDEX = 2;
    uint256 constant SCOPE_INDEX = 3;
    uint256 constant SUBSCOPE_INDEX = 4;
    uint256 constant PARAM_COMMITMENTS_INDEX = 5;
    // The length of the public inputs excluding the param commitments
    uint256 constant PUBLIC_INPUTS_EXCLUDING_PARAM_COMMITMENTS_LENGTH = 9;
    // The trailing public inputs, counted from the end
    uint256 constant NULLIFIER_TYPE_OFFSET_FROM_END = 4;
    uint256 constant SCOPED_NULLIFIER_OFFSET_FROM_END = 3;
    uint256 constant OPRF_PK_HASH_OFFSET_FROM_END = 2;
    uint256 constant VERIFICATION_METHOD_OFFSET_FROM_END = 1;
}

// Gather all the MRZ indices in one place
library MRZIndex {
    // Index for the country of issuance of the passport
    uint256 constant PASSPORT_MRZ_ISSUING_COUNTRY_INDEX = 2;
    // Index for the three letter code of the country of citizenship
    // Note that the first three letter code (index 2) in the MRZ is the country of issuance
    // not citizenship. It is important to keep in mind for residence permits
    // where the issuing country differs from the citizenship country
    uint256 constant PASSPORT_MRZ_NATIONALITY_INDEX = 54;
    // Index for the gender of the passport holder (M, F or < if unspecified)
    uint256 constant PASSPORT_MRZ_GENDER_INDEX = 64;
    // Index for the date of expiry (YYMMDD)
    uint256 constant PASSPORT_MRZ_EXPIRY_DATE_INDEX = 65;
    // Index for the date of birth (YYMMDD) in TD1 (i.e. passport) MRZ
    uint256 constant PASSPORT_MRZ_BIRTHDATE_INDEX = 57;
    // Index for the document number in the MRZ
    uint256 constant PASSPORT_MRZ_DOCUMENT_NUMBER_INDEX = 44;
    // Index for the document type in the MRZ
    uint256 constant PASSPORT_MRZ_DOCUMENT_TYPE_INDEX = 0;
    // Index for the name of the passport holder
    uint256 constant PASSPORT_MRZ_NAME_INDEX = 5;

    // Index for the country of issuance of the ID card
    uint256 constant ID_CARD_MRZ_ISSUING_COUNTRY_INDEX = 2;
    // Note that the first three letter code (index 2) in the MRZ is the country of issuance
    // not citizenship. It is important to keep in mind for residence permits
    // where the issuing country differs from the citizenship country
    uint256 constant ID_CARD_MRZ_NATIONALITY_INDEX = 45;
    // Index for the gender of the passport holder (M, F or < if unspecified)
    uint256 constant ID_CARD_MRZ_GENDER_INDEX = 37;
    // Index for the date of expiry (YYMMDD)
    uint256 constant ID_CARD_MRZ_EXPIRY_DATE_INDEX = 38;
    // Index for the date of birth (YYMMDD) in TD3 (i.e. ID cards) MRZ
    uint256 constant ID_CARD_MRZ_BIRTHDATE_INDEX = 30;
    // Index for the document number in the MRZ
    uint256 constant ID_CARD_MRZ_DOCUMENT_NUMBER_INDEX = 5;
    // Index for the document type in the MRZ
    uint256 constant ID_CARD_MRZ_DOCUMENT_TYPE_INDEX = 0;
    // Index for the name of the passport holder
    uint256 constant ID_CARD_MRZ_NAME_INDEX = 60;
}

// Gather all the MRZ field lengths in one place
library MRZLength {
    uint256 constant PASSPORT_MRZ_LENGTH = 88;
    uint256 constant ID_CARD_MRZ_LENGTH = 90;
    uint256 constant MRZ_MAX_LENGTH = 90;
    uint256 constant PASSPORT_MRZ_ISSUING_COUNTRY_LENGTH = 3;
    uint256 constant ID_CARD_MRZ_ISSUING_COUNTRY_LENGTH = 3;
    uint256 constant PASSPORT_MRZ_NATIONALITY_LENGTH = 3;
    uint256 constant ID_CARD_MRZ_NATIONALITY_LENGTH = 3;
    uint256 constant PASSPORT_MRZ_GENDER_LENGTH = 1;
    uint256 constant ID_CARD_MRZ_GENDER_LENGTH = 1;
    uint256 constant PASSPORT_MRZ_BIRTHDATE_LENGTH = 6;
    uint256 constant ID_CARD_MRZ_BIRTHDATE_LENGTH = 6;
    uint256 constant PASSPORT_MRZ_EXPIRY_DATE_LENGTH = 6;
    uint256 constant ID_CARD_MRZ_EXPIRY_DATE_LENGTH = 6;
    uint256 constant PASSPORT_MRZ_DOCUMENT_NUMBER_LENGTH = 9;
    uint256 constant ID_CARD_MRZ_DOCUMENT_NUMBER_LENGTH = 9;
    uint256 constant PASSPORT_MRZ_DOCUMENT_TYPE_LENGTH = 2;
    uint256 constant ID_CARD_MRZ_DOCUMENT_TYPE_LENGTH = 2;
    uint256 constant PASSPORT_MRZ_NAME_LENGTH = 39;
    uint256 constant ID_CARD_MRZ_NAME_LENGTH = 30;
    uint256 constant PASSPORT_MRZ_YEAR_OF_BIRTH_LENGTH = 2;
    uint256 constant ID_CARD_MRZ_YEAR_OF_BIRTH_LENGTH = 2;
}

library AppAttest {
    // ZKPassport iOS App ID hash
    // Little-endian packed and poseidon2 hash of `YL5MS3Z639.app.zkpassport.zkpassport`
    bytes32 constant IOS_APP_ID_HASH = 0x1fa73686cf510f8f85757b0602de0dd72a13e68ae2092462be8b72662e7f179b;
    // ZKPassport iOS App Clip App ID hash
    // Little-endian packed and poseidon2 hash of `YL5MS3Z639.app.zkpassport.zkpassport.clip`
    bytes32 constant IOS_APP_CLIP_APP_ID_HASH = 0x1409355f7733451c37093c8aac68611b102c0f270c9961d74ef6cfa6f888d3f0;
    // ZKPassport Android App ID hash
    // Little-endian packed and poseidon2 hash of `app.zkpassport.zkpassport`
    bytes32 constant ANDROID_APP_ID_HASH = 0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d;
    // The hash of Apple's root certificate public key
    bytes32 constant APPLE_ROOT_KEY_HASH = 0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b;
    // The hash of Google's RSA root certificate public key
    bytes32 constant GOOGLE_RSA_ROOT_KEY_HASH = 0x16700a2d9168a194fc85f237af5829b5a2be05b8ae8ac4879ada34cf54a9c211;
    // The hash of Google's ECDSA (P384) root certificate public key
    bytes32 constant GOOGLE_ECDSA_ROOT_KEY_HASH = 0x0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0;
    // Root of the Android attestation revocation tree with no revoked serials, accepted only while
    // the attestation revocation registry has no root
    bytes32 constant EMPTY_REVOCATION_ROOT = 0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525;
    // The hash of the Android integrity public key
    bytes32 constant ANDROID_INTEGRITY_PUBLIC_KEY_HASH = 0x12e3dc7cc8fec0205b51ff21825630865028f3be5bc64a6eec9ee5e71221319f;
}
