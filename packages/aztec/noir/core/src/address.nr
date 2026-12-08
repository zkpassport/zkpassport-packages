//! An address proof's committed inputs: 2,048 bytes of sub-records, each a tag, a two-byte length
//! and its value, then zeros. The core comes first; then the disclosed address, the country
//! inclusion list and the country exclusion list, each when the request asks for it; then a
//! location reading, exactly for a self-declared address.

use crate::app_attest::{
    ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_PUBLIC_KEY_HASH, APPLE_ROOT_KEY_HASH,
    GOOGLE_ECDSA_ROOT_KEY_HASH, GOOGLE_RSA_ROOT_KEY_HASH, IOS_APP_CLIP_APP_ID_HASH, IOS_APP_ID_HASH,
};
use crate::constants::{
    APP_ATTEST_ENV_PRODUCTION, COUNTRY_LIST_LENGTH, PROOF_TYPE_ADDRESS,
    VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID, VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    VERIFICATION_METHOD_ICAO_CHIP, VERIFICATION_METHOD_SELF_DECLARED_ANDROID,
    VERIFICATION_METHOD_SELF_DECLARED_IOS, VERIFICATION_METHOD_UIDAI_AADHAAR,
    VERIFICATION_TIER_DEVICE_ATTESTED, VERIFICATION_TIER_GOVERNMENT_SIGNED,
    VERIFICATION_TIER_SELF_DECLARED,
};
use poseidon::poseidon2::Poseidon2;
use utils::pack_be_bytes_into_fields;
use utils::types::Alpha3CountryCode;

pub global ADDRESS_COMMITTED_INPUTS_LENGTH: u32 = 2048;
pub global ADDRESS_TEXT_MAX_LENGTH: u32 = 255;
pub global ADDRESS_COUNTRY_LIST_BYTES: u32 = COUNTRY_LIST_LENGTH * 3;

/// The address comes from the document that proves the identity
pub global ADDRESS_HOLDER_LINK_SAME_DOCUMENT: u8 = 1;
/// The address comes from another document, whose portrait matched the holder's face
pub global ADDRESS_HOLDER_LINK_FACE_MATCH: u8 = 2;

global RECORD_CORE: u8 = 1;
global RECORD_DISCLOSE: u8 = 2;
global RECORD_COUNTRY_INCLUSION: u8 = 3;
global RECORD_COUNTRY_EXCLUSION: u8 = 4;
global RECORD_LOCATION: u8 = 5;

global HEADER_LENGTH: u32 = 3;
global CORE_LENGTH: u32 = 132;
global DISCLOSE_LENGTH: u32 = 256;
global LOCATION_LENGTH: u32 = 21;
global CANONICAL_ADDRESS_VERSION: u8 = 1;

/// A location reading the holder's device took when they declared the address, in 1e-5 degrees,
/// meters and Unix seconds
pub struct AddressLocation {
    pub latitude: i32,
    pub longitude: i32,
    pub accuracy_meters: u32,
    pub timestamp: u64,
}

/// What the address proof shows, once its anchors are checked
pub struct Address {
    /// How the address was verified, a VERIFICATION_METHOD_*: 100 or 101 for an address its issuer
    /// signed, 200 or 201 for one the app read by camera, 300 or 301 for one the holder typed
    pub verification_method: Field,
    /// ADDRESS_HOLDER_LINK_SAME_DOCUMENT or ADDRESS_HOLDER_LINK_FACE_MATCH
    pub holder_link: u8,
    /// The address's UTF-8 text, its lines joined by "\n", when the request discloses it
    pub text: Option<BoundedVec<u8, ADDRESS_TEXT_MAX_LENGTH>>,
    /// The location reading, some exactly for a self-declared address
    pub location: Option<AddressLocation>,
}

/// The sub-records a request asks for, beside the core and a self-declared address's location
#[derive(Eq)]
pub struct AddressRequest {
    pub disclose: bool,
    pub country_inclusion: Option<[u8; ADDRESS_COUNTRY_LIST_BYTES]>,
    pub country_exclusion: Option<[u8; ADDRESS_COUNTRY_LIST_BYTES]>,
}

impl AddressRequest {
    pub fn new() -> Self {
        AddressRequest {
            disclose: false,
            country_inclusion: Option::none(),
            country_exclusion: Option::none(),
        }
    }
}

/// The core's anchors: what the address's evidence chains to
pub struct AddressAnchors {
    /// The attestation root key's hash, or an Aadhaar address's certificate registry root
    pub root: Field,
    pub environment: u8,
    pub app_id_hash: Field,
    pub integrity_public_key_hash: Field,
    pub revocation_root: Field,
}

/// An address proof's committed inputs, as the address capsule (`ADDRESS_CAPSULE_SLOT`) carries
/// them, one byte per field
pub struct AddressInputs {
    bytes: [u8; ADDRESS_COMMITTED_INPUTS_LENGTH],
}

impl AddressInputs {
    /// Reads the capsule's payload, range-checking each byte
    pub fn from_payload(payload: [Field; ADDRESS_COMMITTED_INPUTS_LENGTH]) -> Self {
        let mut bytes = [0; ADDRESS_COMMITTED_INPUTS_LENGTH];
        for i in 0..ADDRESS_COMMITTED_INPUTS_LENGTH {
            let byte = payload[i] as u8;
            assert(byte as Field == payload[i], "address byte out of range");
            bytes[i] = byte;
        }
        AddressInputs { bytes }
    }

    /// The address's parameter commitment, as the proof carries it: Poseidon2 over the proof
    /// type, the field count and the inputs in 31-byte fields
    pub fn commitment(self) -> Field {
        let packed: [Field; (ADDRESS_COMMITTED_INPUTS_LENGTH + 30) / 31] =
            pack_be_bytes_into_fields::<ADDRESS_COMMITTED_INPUTS_LENGTH, _, 31>(self.bytes);
        let mut params = [0; 2 + (ADDRESS_COMMITTED_INPUTS_LENGTH + 30) / 31];
        params[0] = PROOF_TYPE_ADDRESS as Field;
        params[1] = packed.len() as Field;
        for i in 0..packed.len() {
            params[i + 2] = packed[i];
        }
        Poseidon2::hash(params, params.len())
    }

    /// Reads the sub-records `request` asks for, failing on any other content. The anchors are
    /// returned unchecked, for `assert_address_anchors`.
    pub fn read(self, request: AddressRequest) -> (Address, AddressAnchors) {
        let bytes = self.bytes;
        self.assert_header(0, RECORD_CORE, CORE_LENGTH);
        let verification_method = self.read_be(HEADER_LENGTH, 2);
        let holder_link = bytes[HEADER_LENGTH + 2];
        assert(
            (holder_link == ADDRESS_HOLDER_LINK_SAME_DOCUMENT)
                | (holder_link == ADDRESS_HOLDER_LINK_FACE_MATCH),
            "invalid address holder link",
        );
        let environment = bytes[HEADER_LENGTH + 35];
        assert(environment <= APP_ATTEST_ENV_PRODUCTION, "invalid address environment");
        let anchors = AddressAnchors {
            root: self.read_be(HEADER_LENGTH + 3, 32),
            environment,
            app_id_hash: self.read_be(HEADER_LENGTH + 36, 32),
            integrity_public_key_hash: self.read_be(HEADER_LENGTH + 68, 32),
            revocation_root: self.read_be(HEADER_LENGTH + 100, 32),
        };

        let mut offset = HEADER_LENGTH + CORE_LENGTH;
        let text = if request.disclose {
            self.assert_header(offset, RECORD_DISCLOSE, DISCLOSE_LENGTH);
            let text = self.read_text(offset + HEADER_LENGTH);
            offset += HEADER_LENGTH + DISCLOSE_LENGTH;
            Option::some(text)
        } else {
            Option::none()
        };
        if request.country_inclusion.is_some() {
            self.assert_country_list(
                offset,
                RECORD_COUNTRY_INCLUSION,
                request.country_inclusion.unwrap(),
            );
            offset += HEADER_LENGTH + ADDRESS_COUNTRY_LIST_BYTES;
        }
        if request.country_exclusion.is_some() {
            self.assert_country_list(
                offset,
                RECORD_COUNTRY_EXCLUSION,
                request.country_exclusion.unwrap(),
            );
            offset += HEADER_LENGTH + ADDRESS_COUNTRY_LIST_BYTES;
        }

        let location = if address_verification_tier(verification_method)
            == VERIFICATION_TIER_SELF_DECLARED {
            self.assert_header(offset, RECORD_LOCATION, LOCATION_LENGTH);
            let value = offset + HEADER_LENGTH;
            assert(bytes[value] == 1, "invalid address location");
            offset += HEADER_LENGTH + LOCATION_LENGTH;
            Option::some(
                AddressLocation {
                    latitude: self.read_be(value + 1, 4) as u32 as i32,
                    longitude: self.read_be(value + 5, 4) as u32 as i32,
                    accuracy_meters: self.read_be(value + 9, 4) as u32,
                    timestamp: self.read_be(value + 13, 8) as u64,
                },
            )
        } else {
            Option::none()
        };

        for i in 0..ADDRESS_COMMITTED_INPUTS_LENGTH {
            if i >= offset {
                assert(bytes[i] == 0, "unexpected bytes after the address records");
            }
        }

        (Address { verification_method, holder_link, text, location }, anchors)
    }

    fn assert_header(self, offset: u32, tag: u8, length: u32) {
        assert(self.bytes[offset] == tag, "address record not the one the request asks for");
        assert(self.read_be(offset + 1, 2) == length as Field, "invalid address record length");
    }

    fn assert_country_list(self, offset: u32, tag: u8, expected: [u8; ADDRESS_COUNTRY_LIST_BYTES]) {
        self.assert_header(offset, tag, ADDRESS_COUNTRY_LIST_BYTES);
        for i in 0..ADDRESS_COUNTRY_LIST_BYTES {
            assert(
                self.bytes[offset + HEADER_LENGTH + i] == expected[i],
                "address country list not the requested one",
            );
        }
    }

    // A canonical address: its version byte, then UTF-8 text up to the zero padding
    fn read_text(self, offset: u32) -> BoundedVec<u8, ADDRESS_TEXT_MAX_LENGTH> {
        assert(
            self.bytes[offset] == CANONICAL_ADDRESS_VERSION,
            "unknown canonical address version",
        );
        let mut storage = [0; ADDRESS_TEXT_MAX_LENGTH];
        let mut length = 0;
        for i in 0..ADDRESS_TEXT_MAX_LENGTH {
            let byte = self.bytes[offset + 1 + i];
            storage[i] = byte;
            if byte != 0 {
                length = i + 1;
            }
        }
        BoundedVec::from_parts(storage, length)
    }

    fn read_be(self, offset: u32, length: u32) -> Field {
        let mut value = 0;
        for i in 0..length {
            value = value * 256 + self.bytes[offset + i] as Field;
        }
        value
    }
}

/// The tier of an address's verification method, tier 3 included; 0 for any other value
pub fn address_verification_tier(method: Field) -> Field {
    let small = method as u32;
    let exact = small as Field == method;
    if exact & (small >= 100) & (small < 200) {
        VERIFICATION_TIER_GOVERNMENT_SIGNED
    } else if exact & (small >= 200) & (small < 300) {
        VERIFICATION_TIER_DEVICE_ATTESTED
    } else if exact & (small >= 300) & (small < 400) {
        VERIFICATION_TIER_SELF_DECLARED
    } else {
        0
    }
}

/// Fails unless the L1 VerifierHelper would accept `address`'s evidence, short of the registry's
/// checks of an Aadhaar certificate root and an Android revocation root: a chip address has no
/// anchors; an Aadhaar address only its certificate root; an attested or self-declared address was
/// attested in production by ZKPassport's app on the platform its method names. Only an address
/// read by camera or typed may come from another document than the identity's.
pub fn assert_address_anchors(address: Address, anchors: AddressAnchors) {
    let method = address.verification_method;
    let tier = address_verification_tier(method);
    let no_attestation = (anchors.environment == 0)
        & (anchors.app_id_hash == 0)
        & (anchors.integrity_public_key_hash == 0)
        & (anchors.revocation_root == 0);

    if method == VERIFICATION_METHOD_ICAO_CHIP {
        assert(no_attestation & (anchors.root == 0), "invalid chip address anchors");
    } else if method == VERIFICATION_METHOD_UIDAI_AADHAAR {
        assert(no_attestation, "invalid Aadhaar address anchors");
    } else {
        assert(
            (tier == VERIFICATION_TIER_DEVICE_ATTESTED) | (tier == VERIFICATION_TIER_SELF_DECLARED),
            "address verification method not supported",
        );
        assert(
            anchors.environment == APP_ATTEST_ENV_PRODUCTION,
            "address attestation not made in production",
        );
        if anchors.root == APPLE_ROOT_KEY_HASH {
            assert(
                (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS)
                    | (method == VERIFICATION_METHOD_SELF_DECLARED_IOS),
                "address verification method not supported",
            );
            assert(
                (anchors.app_id_hash == IOS_APP_ID_HASH)
                    | (anchors.app_id_hash == IOS_APP_CLIP_APP_ID_HASH),
                "address attestation app id not ZKPassport's iOS app or App Clip",
            );
            assert(
                anchors.integrity_public_key_hash == 0,
                "iOS address attestation commits an integrity key",
            );
            assert(
                anchors.revocation_root == 0,
                "iOS address attestation commits a revocation root",
            );
        } else {
            assert(
                (anchors.root == GOOGLE_RSA_ROOT_KEY_HASH)
                    | (anchors.root == GOOGLE_ECDSA_ROOT_KEY_HASH),
                "address attestation root key not Apple's or Google's attestation root key",
            );
            assert(
                (method == VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID)
                    | (method == VERIFICATION_METHOD_SELF_DECLARED_ANDROID),
                "address verification method not supported",
            );
            assert(
                anchors.app_id_hash == ANDROID_APP_ID_HASH,
                "address attestation app id not ZKPassport's Android app",
            );
            assert(
                anchors.integrity_public_key_hash == ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
                "Android address attestation not under ZKPassport's Play Integrity key",
            );
        }
    }

    assert(
        (address.holder_link == ADDRESS_HOLDER_LINK_SAME_DOCUMENT)
            | (tier != VERIFICATION_TIER_GOVERNMENT_SIGNED),
        "invalid address holder link",
    );
}

/// Whether the anchors name an Android attestation, whose revocation root the registry checks
pub fn is_android_attestation(anchors: AddressAnchors) -> bool {
    (anchors.root == GOOGLE_RSA_ROOT_KEY_HASH) | (anchors.root == GOOGLE_ECDSA_ROOT_KEY_HASH)
}

/// A country list as an address record carries it: alpha-3 codes in the order given, then zeros
pub fn address_country_list<let N: u32>(
    countries: [Alpha3CountryCode; N],
) -> [u8; ADDRESS_COUNTRY_LIST_BYTES] {
    std::static_assert(N != 0, "empty address country list");
    std::static_assert(N <= COUNTRY_LIST_LENGTH, "too many countries");
    let mut bytes = [0; ADDRESS_COUNTRY_LIST_BYTES];
    for i in 0..N {
        let country = countries[i].as_bytes();
        for j in 0..3 {
            assert((country[j] >= 65) & (country[j] <= 90), "not an alpha-3 country code");
            bytes[i * 3 + j] = country[j];
        }
    }
    bytes
}

/// An exclusion list as an address record carries it: sorted, so a circuit shows absence with one
/// neighbour check
pub fn address_exclusion_list<let N: u32>(
    countries: [Alpha3CountryCode; N],
) -> [u8; ADDRESS_COUNTRY_LIST_BYTES] {
    let sorted = countries.sort_via(|a: Alpha3CountryCode, b: Alpha3CountryCode| {
        country_value(a) <= country_value(b)
    });
    for i in 1..N {
        assert(
            country_value(sorted[i - 1]) != country_value(sorted[i]),
            "repeated country in address exclusion list",
        );
    }
    address_country_list(sorted)
}

fn country_value(country: Alpha3CountryCode) -> u32 {
    let bytes = country.as_bytes();
    (bytes[0] as u32) * 0x10000 + (bytes[1] as u32) * 0x100 + (bytes[2] as u32)
}

mod test {
    use crate::address::{
        Address, ADDRESS_COMMITTED_INPUTS_LENGTH, address_country_list, address_exclusion_list,
        ADDRESS_HOLDER_LINK_FACE_MATCH, ADDRESS_HOLDER_LINK_SAME_DOCUMENT, AddressInputs,
        AddressRequest, assert_address_anchors,
    };
    use crate::app_attest::IOS_APP_CLIP_APP_ID_HASH;
    use crate::constants::{
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS, VERIFICATION_METHOD_ICAO_CHIP,
        VERIFICATION_METHOD_SELF_DECLARED_ANDROID, VERIFICATION_METHOD_SELF_DECLARED_IOS,
        VERIFICATION_METHOD_UIDAI_AADHAAR,
    };
    use crate::fixtures::{
        address::{
            address_core, address_location, AddressWriter, android_address_anchors,
            chip_disclosed_address, ios_address_anchors, no_address_anchors,
            self_declared_android_address,
        },
        ADDRESS_CHIP_DISCLOSED_COMMITMENT,
        ADDRESS_SELF_DECLARED_ANDROID_COMMITMENT,
    };

    fn chip_disclosed() -> AddressInputs {
        AddressInputs::from_payload(chip_disclosed_address())
    }

    fn self_declared_android_address_anchors() -> AddressInputs {
        AddressInputs::from_payload(self_declared_android_address())
    }

    fn disclosed() -> AddressRequest {
        let mut request = AddressRequest::new();
        request.disclose = true;
        request
    }

    fn with_countries() -> AddressRequest {
        let mut request = AddressRequest::new();
        request.country_inclusion = Option::some(address_country_list(["FRA", "DEU"]));
        request.country_exclusion = Option::some(address_exclusion_list(["CAN", "USA"]));
        request
    }

    fn attested(method: Field) -> Address {
        Address {
            verification_method: method,
            holder_link: ADDRESS_HOLDER_LINK_SAME_DOCUMENT,
            text: Option::none(),
            location: Option::none(),
        }
    }

    #[test]
    fn commitments_match_the_conformance_anchors() {
        assert(chip_disclosed().commitment() == ADDRESS_CHIP_DISCLOSED_COMMITMENT);
        assert(
            self_declared_android_address_anchors().commitment()
                == ADDRESS_SELF_DECLARED_ANDROID_COMMITMENT,
        );
    }

    #[test]
    fn reads_a_disclosed_chip_address() {
        let (address, anchors) = chip_disclosed().read(disclosed());
        assert(address.verification_method == VERIFICATION_METHOD_ICAO_CHIP);
        assert(address.holder_link == ADDRESS_HOLDER_LINK_SAME_DOCUMENT);
        assert(
            address.text.unwrap()
                == BoundedVec::from_array("HEIDESTRASSE 17\n51147 KÖLN".as_bytes()),
        );
        assert(address.location.is_none());
        assert_address_anchors(address, anchors);
    }

    #[test]
    fn reads_a_self_declared_address_its_countries_and_its_location() {
        let (address, anchors) = self_declared_android_address_anchors().read(with_countries());
        assert(address.holder_link == ADDRESS_HOLDER_LINK_FACE_MATCH);
        assert(address.text.is_none());
        let location = address.location.unwrap();
        assert(location.latitude == 5093753);
        assert(location.longitude == -696028);
        assert(location.accuracy_meters == 3932);
        assert(location.timestamp == 1796256000);
        assert_address_anchors(address, anchors);
    }

    #[test(should_fail_with = "unexpected bytes after the address records")]
    fn refuses_an_address_the_request_does_not_disclose() {
        let _ = chip_disclosed().read(AddressRequest::new());
    }

    #[test(should_fail_with = "address record not the one the request asks for")]
    fn refuses_a_disclosure_the_proof_does_not_carry() {
        let _ = self_declared_android_address_anchors().read(disclosed());
    }

    #[test(should_fail_with = "address country list not the requested one")]
    fn refuses_another_country_list() {
        let mut request = with_countries();
        request.country_inclusion = Option::some(address_country_list(["DEU", "FRA"]));
        let _ = self_declared_android_address_anchors().read(request);
    }

    #[test(should_fail_with = "unexpected bytes after the address records")]
    fn refuses_bytes_after_the_records() {
        let mut bytes = AddressWriter::new()
            .record(
                1,
                address_core(
                    VERIFICATION_METHOD_ICAO_CHIP,
                    ADDRESS_HOLDER_LINK_SAME_DOCUMENT,
                    no_address_anchors(),
                ),
            )
            .bytes;
        bytes[2047] = 1;
        let _ = AddressInputs::from_payload(bytes.map(|byte: u8| byte as Field)).read(
            AddressRequest::new(),
        );
    }

    #[test(should_fail_with = "address record not the one the request asks for")]
    fn refuses_a_self_declared_address_without_a_location() {
        let _ = AddressInputs::from_payload(AddressWriter::new()
            .record(
                1,
                address_core(
                    VERIFICATION_METHOD_SELF_DECLARED_IOS,
                    ADDRESS_HOLDER_LINK_SAME_DOCUMENT,
                    ios_address_anchors(),
                ),
            )
            .payload())
            .read(AddressRequest::new());
    }

    #[test(should_fail_with = "unexpected bytes after the address records")]
    fn refuses_a_location_on_an_address_not_self_declared() {
        let _ = AddressInputs::from_payload(AddressWriter::new()
            .record(
                1,
                address_core(
                    VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
                    ADDRESS_HOLDER_LINK_SAME_DOCUMENT,
                    ios_address_anchors(),
                ),
            )
            .record(5, address_location(0, 0, 0, 0))
            .payload())
            .read(AddressRequest::new());
    }

    #[test(should_fail_with = "invalid address record length")]
    fn refuses_a_record_of_the_wrong_length() {
        let mut payload = chip_disclosed_address();
        payload[2] = 0x85;
        let _ = AddressInputs::from_payload(payload).read(disclosed());
    }

    #[test(should_fail_with = "address byte out of range")]
    fn refuses_a_payload_field_that_is_not_a_byte() {
        let mut payload = [0; ADDRESS_COMMITTED_INPUTS_LENGTH];
        payload[0] = 256;
        let _ = AddressInputs::from_payload(payload);
    }

    #[test]
    fn accepts_an_ios_app_clip_attestation() {
        let mut anchors = ios_address_anchors();
        anchors.app_id_hash = IOS_APP_CLIP_APP_ID_HASH;
        assert_address_anchors(attested(VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS), anchors);
    }

    #[test(should_fail_with = "address attestation not made in production")]
    fn refuses_a_development_attestation() {
        let mut anchors = ios_address_anchors();
        anchors.environment = 0;
        assert_address_anchors(attested(VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS), anchors);
    }

    #[test(should_fail_with = "address verification method not supported")]
    fn refuses_an_attestation_from_another_platform_than_the_method_names() {
        assert_address_anchors(
            attested(VERIFICATION_METHOD_SELF_DECLARED_ANDROID),
            ios_address_anchors(),
        );
    }

    #[test(should_fail_with = "address attestation root key not Apple's or Google's attestation root key")]
    fn refuses_another_root_key() {
        let mut anchors = android_address_anchors();
        anchors.root = 0x99;
        assert_address_anchors(attested(VERIFICATION_METHOD_SELF_DECLARED_ANDROID), anchors);
    }

    #[test(should_fail_with = "invalid chip address anchors")]
    fn refuses_a_chip_address_with_anchors() {
        let mut anchors = no_address_anchors();
        anchors.root = 1;
        assert_address_anchors(attested(VERIFICATION_METHOD_ICAO_CHIP), anchors);
    }

    #[test(should_fail_with = "invalid Aadhaar address anchors")]
    fn refuses_an_aadhaar_address_with_an_attestation() {
        let mut anchors = no_address_anchors();
        anchors.root = 0xa0a0;
        anchors.environment = 1;
        assert_address_anchors(attested(VERIFICATION_METHOD_UIDAI_AADHAAR), anchors);
    }

    #[test(should_fail_with = "invalid address holder link")]
    fn refuses_a_signed_address_from_another_document() {
        let mut address = attested(VERIFICATION_METHOD_ICAO_CHIP);
        address.holder_link = ADDRESS_HOLDER_LINK_FACE_MATCH;
        assert_address_anchors(address, no_address_anchors());
    }

    #[test(should_fail_with = "address verification method not supported")]
    fn refuses_a_method_no_address_circuit_proves() {
        assert_address_anchors(attested(102), no_address_anchors());
    }

    #[test(should_fail_with = "repeated country in address exclusion list")]
    fn refuses_a_repeated_excluded_country() {
        let _ = address_exclusion_list(["USA", "USA"]);
    }
}
