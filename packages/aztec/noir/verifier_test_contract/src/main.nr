mod test;

use aztec::macros::aztec;

/// Verifies the age fixture's proof, with its commitments swapped as each test needs, through one
/// function per kind of query. Only the workspace's TXE tests use it.
#[aztec]
pub contract VerifierTest {
    use aztec::{macros::functions::external, protocol::address::AztecAddress};
    use zkpassport_aztec_verifier::constants::{
        NULLIFIER_TYPE_SALTED, VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
        VERIFICATION_METHOD_ICAO_CHIP, VERIFICATION_TIER_DEVICE_ATTESTED,
        VERIFICATION_TIER_SELF_DECLARED,
    };
    use zkpassport_aztec_verifier::query::Query;
    use zkpassport_aztec_verifier::verify::{
        emit_custom_uniqueness_nullifier, emit_uniqueness_nullifier, ServiceConfig,
        UniqueIdentifier, verify_device_attested_proof_for_user, verify_zkpassport_proof,
        verify_zkpassport_proof_for_user,
    };

    global SERVICE: ServiceConfig = ServiceConfig::new("example.com");

    // An app that requires salted unique identifiers, which the ZKPassport SDK only makes with a
    // strict face match
    global SALTED_SERVICE: ServiceConfig =
        ServiceConfig::new("example.com").unique_identifier_type(NULLIFIER_TYPE_SALTED);

    global CLAIM_DOMAIN: Field = 0xc1a1;

    // An app that accepts chips but not Aadhaar
    global CHIP_SERVICE: ServiceConfig =
        ServiceConfig::new("example.com").allow_method(VERIFICATION_METHOD_ICAO_CHIP);

    // Apps that accept IDs read by the camera of ZKPassport's app on either platform, and on iPhones
    // only
    global CAMERA_SERVICE: ServiceConfig =
        ServiceConfig::new("example.com").allow_tier(VERIFICATION_TIER_DEVICE_ATTESTED);
    global IPHONE_CAMERA_SERVICE: ServiceConfig =
        ServiceConfig::new("example.com").allow_method(VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS);

    // An app that accepts addresses the holder typed, as well as tier 1 addresses
    global SELF_DECLARED_ADDRESS_SERVICE: ServiceConfig = ServiceConfig::new("example.com")
        .allow_address_tier(1)
        .allow_address_tier(VERIFICATION_TIER_SELF_DECLARED);

    // The unique identifier and verification method of a camera-read ID's proof of age
    #[external("private")]
    fn verify_attested_age(user: AztecAddress) -> [Field; 2] {
        let query = Query::new().age_min(18);
        let verified = verify_device_attested_proof_for_user(
            self.context,
            self.msg_sender(),
            user,
            CAMERA_SERVICE,
            query,
        );
        [verified.unique_identifier.value, verified.verification_method]
    }

    #[external("private")]
    fn verify_attested_age_on_iphones(user: AztecAddress) -> Field {
        let query = Query::new().age_min(18);
        verify_device_attested_proof_for_user(
            self.context,
            self.msg_sender(),
            user,
            IPHONE_CAMERA_SERVICE,
            query,
        )
            .unique_identifier
            .value
    }

    // The attested ID commitment of the face match a strict face match query reads
    #[external("private")]
    fn verify_attested_age_with_strict_face_match(user: AztecAddress) -> Field {
        let query = Query::new().age_min(18).strict_face_match();
        verify_device_attested_proof_for_user(
            self.context,
            self.msg_sender(),
            user,
            CAMERA_SERVICE,
            query,
        )
            .face_match
            .unwrap()
            .attested_id_commitment()
    }

    #[external("private")]
    fn verify_age(user: AztecAddress) -> UniqueIdentifier {
        let query = Query::new().age_min(18).bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).unique_identifier
    }

    // As a verifier contract an app calls: the capsules are delivered to this contract under the
    // scope the app passes, since the app is this call's msg_sender
    #[external("private")]
    fn verify_age_for(capsule_scope: AztecAddress, user: AztecAddress) -> UniqueIdentifier {
        let query = Query::new().age_min(18);
        verify_zkpassport_proof_for_user(self.context, capsule_scope, user, SERVICE, query)
            .unique_identifier
    }

    #[external("private")]
    fn claim_age(user: AztecAddress) {
        let query = Query::new().age_min(18);
        let verified =
            verify_zkpassport_proof_for_user(self.context, self.msg_sender(), user, SERVICE, query);
        emit_uniqueness_nullifier(self.context, verified.unique_identifier);
    }

    #[external("private")]
    fn claim_age_with_component(user: AztecAddress, component: Field) {
        let query = Query::new().age_min(18);
        let verified =
            verify_zkpassport_proof_for_user(self.context, self.msg_sender(), user, SERVICE, query);
        emit_custom_uniqueness_nullifier(
            self.context,
            verified.unique_identifier,
            [CLAIM_DOMAIN, component],
        );
    }

    #[external("private")]
    fn claim_age_with_component_through_a_verifier(user: AztecAddress, component: Field) {
        let unique_identifier =
            self.call(VerifierTest::at(self.address).verify_age_for(self.msg_sender(), user));
        emit_custom_uniqueness_nullifier(
            self.context,
            unique_identifier,
            [CLAIM_DOMAIN, component],
        );
    }

    #[external("private")]
    fn verify_age_for_user(user: AztecAddress) -> UniqueIdentifier {
        let query = Query::new().age_min(18);
        verify_zkpassport_proof_for_user(self.context, self.msg_sender(), user, SERVICE, query)
            .unique_identifier
    }

    // An app that only accepts proofs from circuits releases of `min_version` or later
    #[external("private")]
    fn verify_age_from(user: AztecAddress, min_version: Field) -> UniqueIdentifier {
        let config = SERVICE.min_version(min_version);
        let query = Query::new().age_min(18).bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), config, query).unique_identifier
    }

    #[external("private")]
    fn verify_age_with_custom_data(user: AztecAddress, custom_data: str<8>) -> UniqueIdentifier {
        let query = Query::new().age_min(18).bind_user_address(user).bind_custom_data(custom_data);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).unique_identifier
    }

    #[external("private")]
    fn verify_age_with_custom_data_alone(custom_data: str<8>) -> UniqueIdentifier {
        let query = Query::new().age_min(18).bind_custom_data(custom_data);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).unique_identifier
    }

    #[external("private")]
    fn verify_nationality(user: AztecAddress) -> [u8; 3] {
        let query = Query::new().disclose_nationality().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).nationality()
    }

    #[external("private")]
    fn verify_full_name(user: AztecAddress) -> [u8; 39] {
        let query = Query::new().disclose_full_name().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).name().storage()
    }

    #[external("private")]
    fn verify_sanctions(user: AztecAddress) -> Field {
        let query = Query::new().sanctions().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .sanctions_root
            .unwrap()
    }

    // The unique identifier, and the commitment of the face match the proof returns
    #[external("private")]
    fn verify_salted_strict_face_match(user: AztecAddress) -> [Field; 2] {
        let query = Query::new().strict_face_match().bind_user_address(user);
        let verified =
            verify_zkpassport_proof(self.context, self.msg_sender(), SALTED_SERVICE, query);
        [verified.unique_identifier.value, verified.face_match.unwrap().commitment()]
    }

    // The verification method, and the commitment of the face match the proof returns
    #[external("private")]
    fn verify_strict_face_match(user: AztecAddress) -> [Field; 2] {
        let query = Query::new().strict_face_match().bind_user_address(user);
        let verified = verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query);
        [verified.verification_method, verified.face_match.unwrap().commitment()]
    }

    #[external("private")]
    fn verify_strict_face_match_from_chips(user: AztecAddress) -> UniqueIdentifier {
        let query = Query::new().strict_face_match().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), CHIP_SERVICE, query)
            .unique_identifier
    }

    #[external("private")]
    fn verify_nationality_with_strict_face_match() -> [u8; 3] {
        let query = Query::new().disclose_nationality().strict_face_match();
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).nationality()
    }

    #[external("private")]
    fn verify_nationality_in_with_strict_face_match() -> UniqueIdentifier {
        let query = Query::new().nationality_in(["IND"]).strict_face_match();
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).unique_identifier
    }

    #[external("private")]
    fn verify_nationality_out_with_strict_face_match() -> UniqueIdentifier {
        let query = Query::new().nationality_out(["PRK"]).strict_face_match();
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query).unique_identifier
    }

    #[external("private")]
    fn verify_face_match(user: AztecAddress) -> Field {
        let query = Query::new().face_match().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .face_match
            .unwrap()
            .commitment()
    }

    #[external("private")]
    fn verify_non_strict_sanctions(user: AztecAddress) -> Field {
        let query = Query::new().non_strict_sanctions().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .sanctions_root
            .unwrap()
    }

    // The address's verification method
    #[external("private")]
    fn verify_address(user: AztecAddress) -> Field {
        let query = Query::new().address().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .address
            .unwrap()
            .verification_method
    }

    #[external("private")]
    fn verify_disclosed_address(user: AztecAddress) -> [u8; 255] {
        let query = Query::new().disclose_address().bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .address
            .unwrap()
            .text
            .unwrap()
            .storage()
    }

    // The verification method, holder link and location accuracy of an address in France or
    // Germany and not in the US or Canada
    #[external("private")]
    fn verify_self_declared_address(user: AztecAddress) -> [Field; 3] {
        let query = Query::new()
            .address_country_in(["FRA", "DEU"])
            .address_country_out(["USA", "CAN"])
            .bind_user_address(user);
        let address = verify_zkpassport_proof(
            self.context,
            self.msg_sender(),
            SELF_DECLARED_ADDRESS_SERVICE,
            query,
        )
            .address
            .unwrap();
        [
            address.verification_method,
            address.holder_link as Field,
            address.location.unwrap().accuracy_meters as Field,
        ]
    }

    #[external("private")]
    fn verify_self_declared_address_by_default(user: AztecAddress) -> Field {
        let query = Query::new()
            .address_country_in(["FRA", "DEU"])
            .address_country_out(["USA", "CAN"])
            .bind_user_address(user);
        verify_zkpassport_proof(self.context, self.msg_sender(), SERVICE, query)
            .address
            .unwrap()
            .verification_method
    }
}
