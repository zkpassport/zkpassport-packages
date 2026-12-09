// TXE no-ops the recursion opcode, so these tests cover what verify_zkpassport_proof does with the
// capsules a sender's PXE hands it, not proof validity: test-harness covers that.
use crate::VerifierTest;
use aztec::{
    oracle::capsules,
    protocol::{address::AztecAddress, traits::FromField},
    test::helpers::test_environment::TestEnvironment,
};
use zkpassport::address::{
    ADDRESS_COMMITTED_INPUTS_LENGTH, ADDRESS_HOLDER_LINK_FACE_MATCH,
    ADDRESS_HOLDER_LINK_SAME_DOCUMENT, AddressInputs,
};
use zkpassport::app_attest::{
    ANDROID_APP_ID_HASH, ANDROID_INTEGRITY_PUBLIC_KEY_HASH, APPLE_ROOT_KEY_HASH,
    EMPTY_REVOCATION_ROOT, GOOGLE_ECDSA_ROOT_KEY_HASH, GOOGLE_RSA_ROOT_KEY_HASH,
    IOS_APP_CLIP_APP_ID_HASH, IOS_APP_ID_HASH,
};
use zkpassport::commitments::{
    age_commitment, bind_commitment, disclose_commitment, nationality_exclusion_commitment,
    nationality_inclusion_commitment, sanctions_commitment,
};
use zkpassport::constants::{
    ADDRESS_CAPSULE_SLOT, APP_ATTEST_ENV_PRODUCTION, ATTESTED_ID_CAPSULE_SLOT,
    DISCLOSE_CAPSULE_SLOT, FACE_MATCH_CAPSULE_SLOT, FACE_MATCH_MODE_REGULAR, FACE_MATCH_MODE_STRICT,
    NULLIFIER_TYPE_SALTED, PI_PARAMS_START, PROOF_CAPSULE_SLOT, PROOF_FIELDS,
    SANCTIONS_CAPSULE_SLOT, VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
    VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS, VERIFICATION_METHOD_ICAO_CHIP,
    VERIFICATION_METHOD_SELF_DECLARED_ANDROID, VERIFICATION_METHOD_UIDAI_AADHAAR, VK_FIELDS,
};
use zkpassport::face_match::FaceMatch;
use zkpassport::fixtures::{
    address::{
        address_core, AddressWriter, chip_disclosed_address, no_address_anchors,
        self_declared_android_address,
    },
    proof::{
        AGE_FIXTURE_BIND_ADDRESS, AGE_FIXTURE_BLOB, AGE_FIXTURE_CERT_ROOT, AGE_FIXTURE_CIRCUIT_ROOT,
        AGE_FIXTURE_CIRCUIT_VERSION, AGE_FIXTURE_CURRENT_DATE, AGE_FIXTURE_VK_HASH,
    },
    txe::{age_fixture_blob_for_txe, TXE_CHAIN_ID},
};
use zkpassport::version::{
    circuit_version, SUPPORTED_CIRCUITS_MAJOR, SUPPORTED_CIRCUITS_MINOR, unpack_circuit_version,
};
use zkpassport_registry_contract::{
    local_network_registry::{
        deploy_local_network_registry, LOCAL_NETWORK_REGISTRY_ADDRESS, LOCAL_NETWORK_REGISTRY_ADMIN,
        LOCAL_NETWORK_REGISTRY_OPERATOR, seed_local_network_registry,
    },
    types::{REGISTRY_ATTESTATION_REVOCATION, REGISTRY_SANCTIONS},
    ZKPassportRegistry,
};

global DAY: u64 = 86400;
global SANCTIONS_ROOT: Field = 0x5a5a;
global OLD_SANCTIONS_ROOT: Field = 0x5b5b;
global OPRF_PK_HASH: Field = 0x6f707266;
global REVOCATION_ROOT: Field = 0x7e01;

// The age fixture's public inputs end at the end of its blob, before the circuits version
global FIXTURE_PUBLIC_INPUTS_END: u32 = VK_FIELDS + PROOF_FIELDS + 11;

// The registry with the fixture's roots and vk, an OPRF key hash, and `sanctions_roots` as
// (root, valid from) in publishing order, then the test contract. Time ends a day and a second
// after the proof's date, past the registry's delay and inside the proof's validity period.
unconstrained fn setup<let N: u32>(
    sanctions_roots: [(Field, u64); N],
) -> (TestEnvironment, AztecAddress) {
    setup_enabling(sanctions_roots, [])
}

// `setup`, with each of `versions` enabled in the registry too, without accepting any vk under it
unconstrained fn setup_enabling<let N: u32, let M: u32>(
    sanctions_roots: [(Field, u64); N],
    versions: [Field; M],
) -> (TestEnvironment, AztecAddress) {
    setup_with(sanctions_roots, [], versions)
}

// `setup`, with `revocation_roots` as (root, valid from) published to the attestation revocation
// registry in order
unconstrained fn setup_with_revocation_roots<let N: u32>(
    revocation_roots: [(Field, u64); N],
) -> (TestEnvironment, AztecAddress) {
    setup_with([], revocation_roots, [])
}

unconstrained fn setup_with<let N: u32, let R: u32, let M: u32>(
    sanctions_roots: [(Field, u64); N],
    revocation_roots: [(Field, u64); R],
    versions: [Field; M],
) -> (TestEnvironment, AztecAddress) {
    let mut env = TestEnvironment::new();
    let _ =
        deploy_local_network_registry(&mut env, "@zkpassport_registry_contract/ZKPassportRegistry");
    seed_local_network_registry(
        &mut env,
        AGE_FIXTURE_CIRCUIT_VERSION,
        AGE_FIXTURE_CERT_ROOT,
        AGE_FIXTURE_CIRCUIT_ROOT,
        AGE_FIXTURE_VK_HASH,
        AGE_FIXTURE_CURRENT_DATE - 100,
    );

    publish_roots(&mut env, REGISTRY_SANCTIONS, sanctions_roots);
    publish_roots(&mut env, REGISTRY_ATTESTATION_REVOCATION, revocation_roots);
    let registry = ZKPassportRegistry::at(LOCAL_NETWORK_REGISTRY_ADDRESS);
    let _ = env.call_public(LOCAL_NETWORK_REGISTRY_ADMIN, registry.set_oprf_pk_hash(OPRF_PK_HASH));
    for version in versions {
        let _ = env.call_public(
            LOCAL_NETWORK_REGISTRY_ADMIN,
            registry.set_version_status(version, true),
        );
    }

    env.mine_block_at(AGE_FIXTURE_CURRENT_DATE + DAY + 1);

    let verifier = env.deploy("VerifierTest").without_initializer();
    (env, verifier)
}

// Publishes `roots` as (root, valid from) to the local network registry's `registry_id`, in order
unconstrained fn publish_roots<let N: u32>(
    env: &mut TestEnvironment,
    registry_id: Field,
    roots: [(Field, u64); N],
) {
    let registry = ZKPassportRegistry::at(LOCAL_NETWORK_REGISTRY_ADDRESS);
    let mut current_root = 0;
    for i in 0..N {
        let (root, valid_from) = roots[i];
        let _ = env.call_public(
            LOCAL_NETWORK_REGISTRY_OPERATOR,
            registry.update_root(registry_id, root, current_root, valid_from),
        );
        current_root = root;
    }
}

// The age fixture is a real outer_count_5 proof of {age(18, 0), bind}. Swapping its age commitment
// for another gives a proof of {that, bind} with the fixture's roots, date, vk and bound address.
fn fixture_with(commitment: Field) -> [Field; 585] {
    let mut blob = age_fixture_blob_for_txe();
    let params_start = VK_FIELDS + PROOF_FIELDS + PI_PARAMS_START;
    for i in params_start..params_start + 2 {
        if blob[i] == age_commitment(18, 0) {
            blob[i] = commitment;
        }
    }
    blob
}

// The age fixture with its bind commitment swapped for one that also covers `custom_data`, with or
// without the fixture's address. TXE doesn't verify the recursion, so the swap is enough.
fn fixture_bound_to<let N: u32>(account: Option<Field>, custom_data: str<N>) -> [Field; 585] {
    let fixture_bind = bind_commitment(
        Option::some(AGE_FIXTURE_BIND_ADDRESS),
        TXE_CHAIN_ID,
        Option::none(),
    );
    let bind = bind_commitment(
        account,
        TXE_CHAIN_ID,
        Option::some(BoundedVec::from_array(custom_data.as_bytes())),
    );

    let mut blob = age_fixture_blob_for_txe();
    let params_start = VK_FIELDS + PROOF_FIELDS + PI_PARAMS_START;
    for i in params_start..params_start + 2 {
        if blob[i] == fixture_bind {
            blob[i] = bind;
        }
    }
    blob
}

// A passport's disclosure of its document type and of `field` at `index`, nothing else
fn passport_disclosure<let N: u32>(index: u32, field: [u8; N]) -> ([bool; 90], [u8; 90]) {
    let mut mask = [false; 90];
    let mut bytes = [0 as u8; 90];
    for i in 0..2 {
        mask[i] = true;
        bytes[i] = "P<".as_bytes()[i];
    }
    for i in 0..N {
        mask[index + i] = true;
        bytes[index + i] = field[i];
    }
    (mask, bytes)
}

// The disclose capsule's layout: mask ‖ bytes, one value per Field
fn disclose_payload(mask: [bool; 90], bytes: [u8; 90]) -> [Field; 180] {
    let mut payload = [0; 180];
    for i in 0..90 {
        payload[i] = mask[i] as Field;
        payload[90 + i] = bytes[i] as Field;
    }
    payload
}

// Stores the capsules the sender's PXE hands the verifier, scoped to the sender
unconstrained fn deliver(
    env: &mut TestEnvironment,
    verifier: AztecAddress,
    sender: AztecAddress,
    blob: Option<[Field; 585]>,
    disclose_payload: Option<[Field; 180]>,
    sanctions_root: Option<Field>,
) {
    env.utility_context_at(verifier, |_| {
        if blob.is_some() {
            capsules::store(verifier, PROOF_CAPSULE_SLOT, blob.unwrap(), sender);
        }
        if disclose_payload.is_some() {
            capsules::store(
                verifier,
                DISCLOSE_CAPSULE_SLOT,
                disclose_payload.unwrap(),
                sender,
            );
        }
        if sanctions_root.is_some() {
            capsules::store(
                verifier,
                SANCTIONS_CAPSULE_SLOT,
                sanctions_root.unwrap(),
                sender,
            );
        }
    });
}

#[test]
unconstrained fn verifies_an_age_proof() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    assert(env.call_private(sender, VerifierTest::at(verifier).verify_age(user)).value != 0);
}

#[test]
unconstrained fn verifies_an_age_proof_for_the_user_it_is_bound_to() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    assert(
        env.call_private(sender, VerifierTest::at(verifier).verify_age_for_user(user)).value != 0,
    );
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_an_age_proof_for_a_user_it_is_not_bound_to() {
    let (mut env, verifier) = setup([]);
    let other_user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS + 1);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age_for_user(other_user));
}

// The test contract with the age fixture delivered to it, the proof's user, and the sender
unconstrained fn setup_claim() -> (TestEnvironment, AztecAddress, AztecAddress, AztecAddress) {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );
    (env, verifier, user, sender)
}

#[test(should_fail_with = "duplicate nullifiers")]
unconstrained fn rejects_a_second_claim_with_the_same_components() {
    let (env, verifier, user, sender) = setup_claim();

    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 7));
    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 7));
}

#[test]
unconstrained fn accepts_a_claim_with_other_components() {
    let (env, verifier, user, sender) = setup_claim();

    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 7));
    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 8));
}

#[test]
unconstrained fn a_custom_uniqueness_nullifier_is_not_the_plain_one() {
    let (env, verifier, user, sender) = setup_claim();

    env.call_private(sender, VerifierTest::at(verifier).claim_age(user));
    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 7));
}

#[test(should_fail_with = "duplicate nullifiers")]
unconstrained fn a_claim_through_a_verifier_call_shares_the_direct_claims_nullifier() {
    let (env, verifier, user, sender) = setup_claim();

    env.call_private(
        sender,
        VerifierTest::at(verifier).claim_age_with_component_through_a_verifier(user, 7),
    );
    env.call_private(sender, VerifierTest::at(verifier).claim_age_with_component(user, 7));
}

// The release after the age fixture's, in the same family
fn next_patch_release() -> Field {
    let (major, minor, patch) = unpack_circuit_version(AGE_FIXTURE_CIRCUIT_VERSION);
    circuit_version(major, minor, patch + 1)
}

// The age fixture's capsule, claiming another circuits release
fn fixture_claiming(version: Field) -> [Field; 585] {
    let mut blob = age_fixture_blob_for_txe();
    blob[584] = version;
    blob
}

unconstrained fn verify_age_claiming<let M: u32>(version: Field, enabled_versions: [Field; M]) {
    let (mut env, verifier) = setup_enabling([], enabled_versions);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_claiming(version)),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(user));
}

#[test(should_fail_with = "unsupported circuits version")]
unconstrained fn rejects_a_proof_claiming_an_older_layout() {
    verify_age_claiming(
        circuit_version(SUPPORTED_CIRCUITS_MAJOR, SUPPORTED_CIRCUITS_MINOR - 1, 0),
        [],
    );
}

#[test(should_fail_with = "unsupported circuits version")]
unconstrained fn rejects_a_proof_claiming_a_newer_layout() {
    verify_age_claiming(
        circuit_version(SUPPORTED_CIRCUITS_MAJOR, SUPPORTED_CIRCUITS_MINOR + 1, 0),
        [],
    );
}

// The registry accepts the fixture's vk under the fixture's release only, so claiming another
// release the library parses still fails: the registry authenticates the version
#[test(should_fail_with = "version not enabled")]
unconstrained fn rejects_a_proof_claiming_a_release_the_registry_does_not_accept() {
    verify_age_claiming(next_patch_release(), []);
}

// Even with that release enabled, the registry accepts the fixture's vk under the fixture's only
#[test(should_fail_with = "vk not accepted")]
unconstrained fn rejects_a_proof_claiming_a_release_its_vk_is_not_accepted_under() {
    verify_age_claiming(next_patch_release(), [next_patch_release()]);
}

#[test(should_fail_with = "circuits version older than the service accepts")]
unconstrained fn rejects_a_proof_older_than_the_services_minimum() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_age_from(user, next_patch_release()),
    );
}

#[test(should_fail_with = "missing zkpassport proof capsule")]
unconstrained fn rejects_a_missing_proof_capsule() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(user));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_proof_bound_to_another_address() {
    let (mut env, verifier) = setup([]);
    let other_user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS + 1);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(other_user));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_proof_bound_to_another_network() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(AGE_FIXTURE_BLOB),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(user));
}

#[test]
unconstrained fn verifies_a_proof_bound_to_custom_data() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let blob = fixture_bound_to(Option::some(AGE_FIXTURE_BIND_ADDRESS), "order-42");

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(blob),
        Option::none(),
        Option::none(),
    );

    let verifier = VerifierTest::at(verifier);
    assert(
        env.call_private(sender, verifier.verify_age_with_custom_data(user, "order-42")).value != 0,
    );
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_proof_bound_to_other_custom_data() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let blob = fixture_bound_to(Option::some(AGE_FIXTURE_BIND_ADDRESS), "order-42");

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(blob),
        Option::none(),
        Option::none(),
    );

    let verifier = VerifierTest::at(verifier);
    let _ = env.call_private(sender, verifier.verify_age_with_custom_data(user, "order-43"));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_proof_bound_without_the_custom_data_asked_for() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(age_fixture_blob_for_txe()),
        Option::none(),
        Option::none(),
    );

    let verifier = VerifierTest::at(verifier);
    let _ = env.call_private(sender, verifier.verify_age_with_custom_data(user, "order-42"));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_proof_bound_to_custom_data_the_query_does_not_ask_for() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let blob = fixture_bound_to(Option::some(AGE_FIXTURE_BIND_ADDRESS), "order-42");

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(blob),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(user));
}

#[test]
unconstrained fn verifies_a_proof_bound_to_custom_data_without_an_address() {
    let (mut env, verifier) = setup([]);
    let sender = env.create_light_account();
    let blob = fixture_bound_to(Option::none(), "order-42");

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(blob),
        Option::none(),
        Option::none(),
    );

    let verifier = VerifierTest::at(verifier);
    assert(
        env.call_private(sender, verifier.verify_age_with_custom_data_alone("order-42")).value != 0,
    );
}

#[test]
unconstrained fn reads_a_disclosed_nationality() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let (mask, bytes) = passport_disclosure(54, "FRA".as_bytes());
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(mask, bytes))),
        Option::some(disclose_payload(mask, bytes)),
        Option::none(),
    );

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_nationality(user)),
        "FRA".as_bytes(),
    );
}

#[test(should_fail_with = "missing disclose capsule")]
unconstrained fn rejects_a_missing_disclose_capsule() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let (mask, bytes) = passport_disclosure(54, "FRA".as_bytes());
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(mask, bytes))),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_nationality(user));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_disclose_payload_other_than_the_proofs() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let (proven_mask, proven_bytes) = passport_disclosure(54, "DEU".as_bytes());
    let (mask, bytes) = passport_disclosure(54, "FRA".as_bytes());
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(proven_mask, proven_bytes))),
        Option::some(disclose_payload(mask, bytes)),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_nationality(user));
}

#[test(should_fail_with = "document type not disclosed")]
unconstrained fn rejects_a_nationality_without_the_document_type() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let (mut mask, mut bytes) = passport_disclosure(54, "FRA".as_bytes());
    mask[0] = false;
    bytes[0] = 0;
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(mask, bytes))),
        Option::some(disclose_payload(mask, bytes)),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_nationality(user));
}

#[test]
unconstrained fn reads_a_disclosed_full_name() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let full_name = "ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<".as_bytes();
    let (mask, bytes) = passport_disclosure(5, full_name);
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(mask, bytes))),
        Option::some(disclose_payload(mask, bytes)),
        Option::none(),
    );

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_full_name(user)),
        full_name,
    );
}

#[test(should_fail_with = "full name not disclosed")]
unconstrained fn rejects_a_partial_name_for_a_full_name_query() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let (mask, bytes) = passport_disclosure(5, "ERIKSSON<<".as_bytes());
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(disclose_commitment(mask, bytes))),
        Option::some(disclose_payload(mask, bytes)),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_full_name(user));
}

#[test]
unconstrained fn accepts_a_latest_sanctions_root() {
    let (mut env, verifier) = setup([(SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - DAY)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(SANCTIONS_ROOT, true))),
        Option::none(),
        Option::some(SANCTIONS_ROOT),
    );

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user)),
        SANCTIONS_ROOT,
    );
}

#[test(should_fail_with = "invalid sanctions registry root")]
unconstrained fn rejects_a_sanctions_root_the_registry_does_not_have() {
    let (mut env, verifier) = setup([(SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - DAY)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(OLD_SANCTIONS_ROOT, true))),
        Option::none(),
        Option::some(OLD_SANCTIONS_ROOT),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user));
}

#[test(should_fail_with = "invalid sanctions registry root")]
unconstrained fn rejects_a_sanctions_root_replaced_more_than_a_window_before_the_proof() {
    let (mut env, verifier) = setup([
        (OLD_SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - 3 * DAY),
        (SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - 2 * DAY),
    ]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(OLD_SANCTIONS_ROOT, true))),
        Option::none(),
        Option::some(OLD_SANCTIONS_ROOT),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user));
}

// Valid at the proof's date, but replaced more than a window before the anchor block
#[test]
unconstrained fn accepts_a_sanctions_root_replaced_after_the_proof_was_made() {
    let (mut env, verifier) = setup([
        (OLD_SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - 3 * DAY),
        (SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE),
    ]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(OLD_SANCTIONS_ROOT, true))),
        Option::none(),
        Option::some(OLD_SANCTIONS_ROOT),
    );

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user)),
        OLD_SANCTIONS_ROOT,
    );
}

#[test(should_fail_with = "missing sanctions capsule")]
unconstrained fn rejects_a_missing_sanctions_capsule() {
    let (mut env, verifier) = setup([(SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - DAY)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(SANCTIONS_ROOT, true))),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user));
}

// Both roots are valid at the proof's date; the capsule carries the one the proof didn't use
#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_sanctions_root_other_than_the_proofs() {
    let (mut env, verifier) = setup([
        (OLD_SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - 3 * DAY),
        (SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE),
    ]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(SANCTIONS_ROOT, true))),
        Option::none(),
        Option::some(OLD_SANCTIONS_ROOT),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_non_strict_sanctions_proof_for_a_strict_query() {
    let (mut env, verifier) = setup([(SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - DAY)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(SANCTIONS_ROOT, false))),
        Option::none(),
        Option::some(SANCTIONS_ROOT),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_sanctions(user));
}

#[test]
unconstrained fn accepts_a_non_strict_sanctions_proof_for_a_non_strict_query() {
    let (mut env, verifier) = setup([(SANCTIONS_ROOT, AGE_FIXTURE_CURRENT_DATE - DAY)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(sanctions_commitment(SANCTIONS_ROOT, false))),
        Option::none(),
        Option::some(SANCTIONS_ROOT),
    );

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_non_strict_sanctions(user)),
        SANCTIONS_ROOT,
    );
}

// A face match from ZKPassport's iOS app, as its proof commits it
fn ios_face_match(mode: u8) -> FaceMatch {
    FaceMatch {
        root_key_leaf: APPLE_ROOT_KEY_HASH,
        environment: APP_ATTEST_ENV_PRODUCTION,
        app_id_hash: IOS_APP_ID_HASH,
        integrity_public_key_hash: 0,
        mode,
        revocation_root: 0,
    }
}

// A strict face match from ZKPassport's Android app, under Google's RSA root key
fn android_face_match() -> FaceMatch {
    FaceMatch {
        root_key_leaf: GOOGLE_RSA_ROOT_KEY_HASH,
        environment: APP_ATTEST_ENV_PRODUCTION,
        app_id_hash: ANDROID_APP_ID_HASH,
        integrity_public_key_hash: ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
        mode: FACE_MATCH_MODE_STRICT,
        revocation_root: EMPTY_REVOCATION_ROOT,
    }
}

// The face match capsule's layout: the parameters in the order the proof commits them
fn face_match_payload(face_match: FaceMatch) -> [Field; 6] {
    [
        face_match.root_key_leaf,
        face_match.environment as Field,
        face_match.app_id_hash,
        face_match.integrity_public_key_hash,
        face_match.mode as Field,
        face_match.revocation_root,
    ]
}

// The age fixture made a salted proof of {face match, bind}: its age commitment swapped for the
// face match's, its nullifier type for a salted one and its OPRF key hash for the registry's. TXE
// doesn't verify the recursion, so swapping these public inputs stands for a real salted proof.
fn salted_fixture_with(face_match: FaceMatch) -> [Field; 585] {
    let mut blob = fixture_with(face_match.commitment());
    blob[FIXTURE_PUBLIC_INPUTS_END - 4] = NULLIFIER_TYPE_SALTED as Field;
    blob[FIXTURE_PUBLIC_INPUTS_END - 2] = OPRF_PK_HASH;
    blob
}

// A salted proof that commits `proven`, verified with a strict face match query, its face match
// capsule holding `delivered`
unconstrained fn verify_salted_strict_face_match(
    proven: FaceMatch,
    delivered: Option<FaceMatch>,
) -> [Field; 2] {
    verify_salted_strict_face_match_under([], proven, delivered)
}

// `verify_salted_strict_face_match`, with `revocation_roots` as (root, valid from) published to
// the attestation revocation registry
unconstrained fn verify_salted_strict_face_match_under<let N: u32>(
    revocation_roots: [(Field, u64); N],
    proven: FaceMatch,
    delivered: Option<FaceMatch>,
) -> [Field; 2] {
    let (mut env, verifier) = setup_with_revocation_roots(revocation_roots);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(salted_fixture_with(proven)),
        Option::none(),
        Option::none(),
    );
    if delivered.is_some() {
        let payload = face_match_payload(delivered.unwrap());
        env.utility_context_at(verifier, |_| {
            capsules::store(verifier, FACE_MATCH_CAPSULE_SLOT, payload, sender);
        });
    }

    env.call_private(sender, VerifierTest::at(verifier).verify_salted_strict_face_match(user))
}

#[test]
unconstrained fn verifies_a_salted_proof_with_a_strict_face_match_from_the_ios_app() {
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);

    let result = verify_salted_strict_face_match(face_match, Option::some(face_match));

    assert_eq(result[0], AGE_FIXTURE_BLOB[FIXTURE_PUBLIC_INPUTS_END - 3]);
    assert_eq(result[1], face_match.commitment());
}

#[test]
unconstrained fn verifies_a_face_match_from_the_app_clip() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let mut face_match = ios_face_match(FACE_MATCH_MODE_REGULAR);
    face_match.app_id_hash = IOS_APP_CLIP_APP_ID_HASH;
    let payload = face_match_payload(face_match);
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(fixture_with(face_match.commitment())),
        Option::none(),
        Option::none(),
    );
    env.utility_context_at(verifier, |_| {
        capsules::store(verifier, FACE_MATCH_CAPSULE_SLOT, payload, sender);
    });

    assert_eq(
        env.call_private(sender, VerifierTest::at(verifier).verify_face_match(user)),
        face_match.commitment(),
    );
}

#[test(should_fail_with = "missing face match capsule")]
unconstrained fn rejects_a_missing_face_match_capsule() {
    let _ = verify_salted_strict_face_match(ios_face_match(FACE_MATCH_MODE_STRICT), Option::none());
}

// Each face match below is the one the proof commits, so only the face match policy rejects it
#[test(should_fail_with = "face match app id not ZKPassport's iOS app or App Clip")]
unconstrained fn rejects_a_face_match_from_another_app() {
    let mut face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    face_match.app_id_hash = 0x067041deed02d9d2df216a420b50404bdf5bcb0026db2602a4142e380a9d6e2a;

    let _ = verify_salted_strict_face_match(face_match, Option::some(face_match));
}

#[test]
unconstrained fn verifies_a_salted_proof_with_a_strict_face_match_from_the_android_app() {
    let face_match = android_face_match();

    let result = verify_salted_strict_face_match(face_match, Option::some(face_match));

    assert_eq(result[0], AGE_FIXTURE_BLOB[FIXTURE_PUBLIC_INPUTS_END - 3]);
    assert_eq(result[1], face_match.commitment());
}

#[test]
unconstrained fn verifies_an_android_face_match_under_the_registrys_revocation_root() {
    let mut face_match = android_face_match();
    face_match.root_key_leaf = GOOGLE_ECDSA_ROOT_KEY_HASH;
    face_match.revocation_root = REVOCATION_ROOT;

    let result = verify_salted_strict_face_match_under(
        [(REVOCATION_ROOT, AGE_FIXTURE_CURRENT_DATE - 100)],
        face_match,
        Option::some(face_match),
    );

    assert_eq(result[1], face_match.commitment());
}

#[test(should_fail_with = "empty revocation root no longer accepted")]
unconstrained fn rejects_an_android_face_match_under_the_empty_root_once_a_root_is_published() {
    let face_match = android_face_match();

    let _ = verify_salted_strict_face_match_under(
        [(REVOCATION_ROOT, AGE_FIXTURE_CURRENT_DATE - 100)],
        face_match,
        Option::some(face_match),
    );
}

#[test(should_fail_with = "invalid attestation revocation root")]
unconstrained fn rejects_an_android_face_match_under_a_revocation_root_the_registry_lacks() {
    let mut face_match = android_face_match();
    face_match.revocation_root = REVOCATION_ROOT;

    let _ = verify_salted_strict_face_match(face_match, Option::some(face_match));
}

#[test(should_fail_with = "Android face match not under ZKPassport's Play Integrity key")]
unconstrained fn rejects_an_android_face_match_without_the_integrity_key() {
    let mut face_match = android_face_match();
    face_match.integrity_public_key_hash = 0;

    let _ = verify_salted_strict_face_match(face_match, Option::some(face_match));
}

#[test(should_fail_with = "face match mode not the requested one")]
unconstrained fn rejects_a_regular_face_match_for_a_strict_query() {
    let face_match = ios_face_match(FACE_MATCH_MODE_REGULAR);

    let _ = verify_salted_strict_face_match(face_match, Option::some(face_match));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_face_match_other_than_the_proofs() {
    let mut delivered = ios_face_match(FACE_MATCH_MODE_STRICT);
    delivered.app_id_hash = IOS_APP_CLIP_APP_ID_HASH;

    let _ = verify_salted_strict_face_match(
        ios_face_match(FACE_MATCH_MODE_STRICT),
        Option::some(delivered),
    );
}

// The age fixture as an Aadhaar's proof of {`first`, `second`}: an outer_aadhaar_count_3 proof has
// the layout of the fixture's outer_count_5, so its param commitments and verification method are
// all a test needs to change
fn aadhaar_fixture(first: Field, second: Field) -> [Field; 585] {
    let mut blob = age_fixture_blob_for_txe();
    let params_start = VK_FIELDS + PROOF_FIELDS + PI_PARAMS_START;
    blob[params_start] = first;
    blob[params_start + 1] = second;
    blob[FIXTURE_PUBLIC_INPUTS_END - 1] = VERIFICATION_METHOD_UIDAI_AADHAAR;
    blob
}

fn fixture_bind() -> Field {
    bind_commitment(
        Option::some(AGE_FIXTURE_BIND_ADDRESS),
        TXE_CHAIN_ID,
        Option::none(),
    )
}

// Delivers an Aadhaar's proof capsule, its face match capsule and, when some, its disclose capsule
unconstrained fn deliver_aadhaar(
    env: &mut TestEnvironment,
    verifier: AztecAddress,
    sender: AztecAddress,
    blob: [Field; 585],
    face_match: FaceMatch,
    disclose_payload: Option<[Field; 180]>,
) {
    deliver(
        env,
        verifier,
        sender,
        Option::some(blob),
        disclose_payload,
        Option::none(),
    );
    let payload = face_match_payload(face_match);
    env.utility_context_at(verifier, |_| {
        capsules::store(verifier, FACE_MATCH_CAPSULE_SLOT, payload, sender);
    });
}

#[test]
unconstrained fn verifies_an_aadhaar_with_a_strict_face_match() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(face_match.commitment(), fixture_bind()),
        face_match,
        Option::none(),
    );

    let result =
        env.call_private(sender, VerifierTest::at(verifier).verify_strict_face_match(user));

    assert_eq(result[0], VERIFICATION_METHOD_UIDAI_AADHAAR);
    assert_eq(result[1], face_match.commitment());
}

#[test]
unconstrained fn verifies_a_chip_read_with_a_strict_face_match() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    let mut blob = aadhaar_fixture(face_match.commitment(), fixture_bind());
    blob[FIXTURE_PUBLIC_INPUTS_END - 1] = VERIFICATION_METHOD_ICAO_CHIP;
    deliver_aadhaar(&mut env, verifier, sender, blob, face_match, Option::none());

    let result =
        env.call_private(sender, VerifierTest::at(verifier).verify_strict_face_match(user));

    assert_eq(result[0], VERIFICATION_METHOD_ICAO_CHIP);
}

// A face match without liveness checks could be passed with the photo the QR code carries
#[test(should_fail_with = "an Aadhaar needs a strict face match")]
unconstrained fn rejects_an_aadhaar_with_a_regular_face_match() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_REGULAR);
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(face_match.commitment(), fixture_bind()),
        face_match,
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_face_match(user));
}

#[test(should_fail_with = "an Aadhaar needs a strict face match")]
unconstrained fn rejects_an_aadhaar_without_a_face_match() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    deliver(
        &mut env,
        verifier,
        sender,
        Option::some(aadhaar_fixture(age_commitment(18, 0), fixture_bind())),
        Option::none(),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age(user));
}

#[test(should_fail_with = "verification method not allowed")]
unconstrained fn rejects_an_aadhaar_for_an_app_that_accepts_chips_only() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(face_match.commitment(), fixture_bind()),
        face_match,
        Option::none(),
    );

    let _ = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_strict_face_match_from_chips(user),
    );
}

#[test(should_fail_with = "an Aadhaar proves no nationality")]
unconstrained fn rejects_an_aadhaar_for_a_nationality_in_a_list() {
    let (mut env, verifier) = setup([]);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(
            nationality_inclusion_commitment(["IND"]),
            face_match.commitment(),
        ),
        face_match,
        Option::none(),
    );

    let _ = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_nationality_in_with_strict_face_match(),
    );
}

#[test(should_fail_with = "an Aadhaar proves no nationality")]
unconstrained fn rejects_an_aadhaar_asked_to_disclose_its_nationality() {
    let (mut env, verifier) = setup([]);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    let (mask, bytes) = passport_disclosure(54, "XXX".as_bytes());
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(disclose_commitment(mask, bytes), face_match.commitment()),
        face_match,
        Option::some(disclose_payload(mask, bytes)),
    );

    let _ = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_nationality_with_strict_face_match(),
    );
}

#[test]
unconstrained fn verifies_an_aadhaar_for_a_nationality_not_in_a_list() {
    let (mut env, verifier) = setup([]);
    let sender = env.create_light_account();
    let face_match = ios_face_match(FACE_MATCH_MODE_STRICT);
    deliver_aadhaar(
        &mut env,
        verifier,
        sender,
        aadhaar_fixture(
            nationality_exclusion_commitment(["PRK"]),
            face_match.commitment(),
        ),
        face_match,
        Option::none(),
    );

    assert(
        env
            .call_private(
                sender,
                VerifierTest::at(verifier).verify_nationality_out_with_strict_face_match(),
            )
            .value
            != 0,
    );
}

// The age fixture as a camera-read ID's proof of {age, bind}: the attested ID commitment `proven`
// first among the param commitments, one more public input, and `method` as its verification
// method. TXE doesn't verify the recursion, so the public inputs are all a test needs to change.
fn attested_fixture(proven: Field, method: Field) -> [Field; 586] {
    let blob = age_fixture_blob_for_txe();
    let params_start = VK_FIELDS + PROOF_FIELDS + PI_PARAMS_START;
    let mut attested = [0; 586];
    for i in 0..params_start {
        attested[i] = blob[i];
    }
    attested[params_start] = proven;
    for i in params_start..585 {
        attested[i + 1] = blob[i];
    }
    attested[FIXTURE_PUBLIC_INPUTS_END] = method;
    attested
}

// Delivers a camera-read ID's proof capsule and, when some, its attested ID capsule
unconstrained fn deliver_attested<let N: u32>(
    env: &mut TestEnvironment,
    verifier: AztecAddress,
    sender: AztecAddress,
    blob: [Field; N],
    delivered: Option<FaceMatch>,
) {
    env.utility_context_at(verifier, |_| {
        capsules::store(verifier, PROOF_CAPSULE_SLOT, blob, sender);
        if delivered.is_some() {
            let payload = face_match_payload(delivered.unwrap());
            capsules::store(verifier, ATTESTED_ID_CAPSULE_SLOT, payload, sender);
        }
    });
}

// A camera-read ID's proof of age under `method`, committing `proven` and delivered with
// `delivered`, verified for an app that accepts tier 2, with `revocation_roots` as (root, valid
// from) in the attestation revocation registry
unconstrained fn verify_attested_age_under<let N: u32>(
    revocation_roots: [(Field, u64); N],
    proven: FaceMatch,
    method: Field,
    delivered: Option<FaceMatch>,
) -> [Field; 2] {
    let (mut env, verifier) = setup_with_revocation_roots(revocation_roots);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();

    let blob = attested_fixture(proven.attested_id_commitment(), method);
    deliver_attested(&mut env, verifier, sender, blob, delivered);

    env.call_private(sender, VerifierTest::at(verifier).verify_attested_age(user))
}

unconstrained fn verify_attested_age(
    proven: FaceMatch,
    method: Field,
    delivered: Option<FaceMatch>,
) -> [Field; 2] {
    verify_attested_age_under([], proven, method, delivered)
}

#[test]
unconstrained fn verifies_an_id_read_by_the_ios_apps_camera() {
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);

    let result = verify_attested_age(
        attestation,
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
        Option::some(attestation),
    );

    assert_eq(result[0], AGE_FIXTURE_BLOB[FIXTURE_PUBLIC_INPUTS_END - 3]);
    assert_eq(result[1], VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS);
}

#[test]
unconstrained fn verifies_an_id_read_by_the_android_apps_camera() {
    let attestation = android_face_match();

    let result = verify_attested_age(
        attestation,
        VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
        Option::some(attestation),
    );

    assert_eq(result[1], VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID);
}

#[test]
unconstrained fn verifies_an_android_attestation_under_the_registrys_revocation_root() {
    let mut attestation = android_face_match();
    attestation.root_key_leaf = GOOGLE_ECDSA_ROOT_KEY_HASH;
    attestation.revocation_root = REVOCATION_ROOT;

    let result = verify_attested_age_under(
        [(REVOCATION_ROOT, AGE_FIXTURE_CURRENT_DATE - 100)],
        attestation,
        VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
        Option::some(attestation),
    );

    assert_eq(result[1], VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID);
}

#[test(should_fail_with = "invalid attestation revocation root")]
unconstrained fn rejects_an_android_attestation_under_a_revocation_root_the_registry_lacks() {
    let mut attestation = android_face_match();
    attestation.revocation_root = REVOCATION_ROOT;

    let _ = verify_attested_age(
        attestation,
        VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
        Option::some(attestation),
    );
}

#[test(should_fail_with = "verification method not allowed")]
unconstrained fn rejects_an_android_camera_read_for_an_app_that_allows_iphones_only() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = android_face_match();
    let blob = attested_fixture(
        attestation.attested_id_commitment(),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID,
    );
    deliver_attested(&mut env, verifier, sender, blob, Option::some(attestation));

    let _ =
        env.call_private(sender, VerifierTest::at(verifier).verify_attested_age_on_iphones(user));
}

#[test]
unconstrained fn verifies_an_iphone_camera_read_for_an_app_that_allows_iphones_only() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    let blob = attested_fixture(
        attestation.attested_id_commitment(),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    );
    deliver_attested(&mut env, verifier, sender, blob, Option::some(attestation));

    let identifier =
        env.call_private(sender, VerifierTest::at(verifier).verify_attested_age_on_iphones(user));

    assert_eq(identifier, AGE_FIXTURE_BLOB[FIXTURE_PUBLIC_INPUTS_END - 3]);
}

#[test(should_fail_with = "Expected 586 but got 585")]
unconstrained fn rejects_a_chip_read_where_a_camera_read_is_expected() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    deliver_attested(
        &mut env,
        verifier,
        sender,
        age_fixture_blob_for_txe(),
        Option::some(attestation),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_attested_age(user));
}

#[test(should_fail_with = "Expected 585 but got 586")]
unconstrained fn rejects_a_camera_read_where_a_chip_read_is_expected() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    let blob = attested_fixture(
        attestation.attested_id_commitment(),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    );
    deliver_attested(&mut env, verifier, sender, blob, Option::some(attestation));

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_age_for_user(user));
}

#[test(should_fail_with = "not a device-attested proof")]
unconstrained fn rejects_a_camera_read_stating_the_chip_method() {
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);

    let _ = verify_attested_age(
        attestation,
        VERIFICATION_METHOD_ICAO_CHIP,
        Option::some(attestation),
    );
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_an_attestation_other_than_the_proofs() {
    let _ = verify_attested_age(
        ios_face_match(FACE_MATCH_MODE_STRICT),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
        Option::some(android_face_match()),
    );
}

// A face match commitment of the same parameters is not an attested ID entry
#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_a_face_match_commitment_in_place_of_the_attested_id() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    let blob = attested_fixture(
        attestation.commitment(),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    );
    deliver_attested(&mut env, verifier, sender, blob, Option::some(attestation));

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_attested_age(user));
}

#[test(should_fail_with = "attested ID app id not ZKPassport's iOS app")]
unconstrained fn rejects_an_attestation_from_the_app_clip() {
    let mut attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    attestation.app_id_hash = IOS_APP_CLIP_APP_ID_HASH;

    let _ = verify_attested_age(
        attestation,
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
        Option::some(attestation),
    );
}

#[test(should_fail_with = "missing attested ID capsule")]
unconstrained fn rejects_a_missing_attested_id_capsule() {
    let _ = verify_attested_age(
        ios_face_match(FACE_MATCH_MODE_STRICT),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
        Option::none(),
    );
}

#[test]
unconstrained fn meets_a_strict_face_match_with_the_attestation() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let attestation = ios_face_match(FACE_MATCH_MODE_STRICT);
    let blob = attested_fixture(
        attestation.attested_id_commitment(),
        VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS,
    );
    deliver_attested(&mut env, verifier, sender, blob, Option::some(attestation));

    let face_match = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_attested_age_with_strict_face_match(user),
    );

    assert_eq(face_match, attestation.attested_id_commitment());
}

// The age fixture made a proof of {address, bind}: its age commitment swapped for the commitment of
// `proven`, with `delivered` in the address capsule
unconstrained fn deliver_address(
    env: &mut TestEnvironment,
    verifier: AztecAddress,
    sender: AztecAddress,
    proven: [Field; ADDRESS_COMMITTED_INPUTS_LENGTH],
    delivered: Option<[Field; ADDRESS_COMMITTED_INPUTS_LENGTH]>,
) {
    let commitment = AddressInputs::from_payload(proven).commitment();
    deliver(
        env,
        verifier,
        sender,
        Option::some(fixture_with(commitment)),
        Option::none(),
        Option::none(),
    );
    if delivered.is_some() {
        env.utility_context_at(verifier, |_| {
            capsules::store(verifier, ADDRESS_CAPSULE_SLOT, delivered.unwrap(), sender);
        });
    }
}

// Committed inputs of a signed address with no attestation, whose root is `root`
fn signed_address(method: Field, root: Field) -> [Field; ADDRESS_COMMITTED_INPUTS_LENGTH] {
    let mut anchors = no_address_anchors();
    anchors.root = root;
    AddressWriter::new()
        .record(1, address_core(method, ADDRESS_HOLDER_LINK_SAME_DOCUMENT, anchors))
        .payload()
}

// The verification method of `payload`'s address, proven and delivered
unconstrained fn verify_address(payload: [Field; ADDRESS_COMMITTED_INPUTS_LENGTH]) -> Field {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    deliver_address(&mut env, verifier, sender, payload, Option::some(payload));
    env.call_private(sender, VerifierTest::at(verifier).verify_address(user))
}

#[test]
unconstrained fn verifies_a_chip_address() {
    assert_eq(
        verify_address(signed_address(VERIFICATION_METHOD_ICAO_CHIP, 0)),
        VERIFICATION_METHOD_ICAO_CHIP,
    );
}

#[test]
unconstrained fn verifies_an_aadhaar_address_under_a_certificate_root_the_registry_holds() {
    assert_eq(
        verify_address(
            signed_address(VERIFICATION_METHOD_UIDAI_AADHAAR, AGE_FIXTURE_CERT_ROOT),
        ),
        VERIFICATION_METHOD_UIDAI_AADHAAR,
    );
}

#[test(should_fail_with = "root not valid at timestamp")]
unconstrained fn rejects_an_aadhaar_address_under_a_root_the_registry_lacks() {
    let _ = verify_address(signed_address(VERIFICATION_METHOD_UIDAI_AADHAAR, 0xdead));
}

#[test]
unconstrained fn reads_a_disclosed_address() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let payload = chip_disclosed_address();
    deliver_address(&mut env, verifier, sender, payload, Option::some(payload));

    let text = env.call_private(sender, VerifierTest::at(verifier).verify_disclosed_address(user));

    let expected = "HEIDESTRASSE 17\n51147 KÖLN".as_bytes();
    for i in 0..expected.len() {
        assert_eq(text[i], expected[i]);
    }
    assert_eq(text[expected.len()], 0);
}

#[test(should_fail_with = "missing address capsule")]
unconstrained fn rejects_a_proof_without_its_address_capsule() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    deliver_address(
        &mut env,
        verifier,
        sender,
        signed_address(VERIFICATION_METHOD_ICAO_CHIP, 0),
        Option::none(),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_address(user));
}

#[test(should_fail_with = "param commitment mismatch")]
unconstrained fn rejects_an_address_the_proof_does_not_commit() {
    let (mut env, verifier) = setup([]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    deliver_address(
        &mut env,
        verifier,
        sender,
        signed_address(VERIFICATION_METHOD_ICAO_CHIP, 0),
        Option::some(
            signed_address(VERIFICATION_METHOD_UIDAI_AADHAAR, AGE_FIXTURE_CERT_ROOT),
        ),
    );

    let _ = env.call_private(sender, VerifierTest::at(verifier).verify_address(user));
}

// The self-declared Android address, its attestation's revocation root (0xb0b0) published as
// `revocation_roots`, verified for an app that accepts tier 3 addresses
unconstrained fn verify_self_declared_address<let N: u32>(
    revocation_roots: [(Field, u64); N],
) -> [Field; 3] {
    let (mut env, verifier) = setup_with_revocation_roots(revocation_roots);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let payload = self_declared_android_address();
    deliver_address(&mut env, verifier, sender, payload, Option::some(payload));
    env.call_private(sender, VerifierTest::at(verifier).verify_self_declared_address(user))
}

#[test]
unconstrained fn verifies_a_self_declared_address_in_the_requested_countries() {
    let result = verify_self_declared_address([(0xb0b0, AGE_FIXTURE_CURRENT_DATE - 100)]);

    assert_eq(
        result,
        [VERIFICATION_METHOD_SELF_DECLARED_ANDROID, ADDRESS_HOLDER_LINK_FACE_MATCH as Field, 3932],
    );
}

#[test(should_fail_with = "invalid attestation revocation root")]
unconstrained fn rejects_a_self_declared_address_under_a_revocation_root_the_registry_lacks() {
    let _ = verify_self_declared_address([]);
}

#[test(should_fail_with = "address verification method not allowed")]
unconstrained fn rejects_a_self_declared_address_by_default() {
    let (mut env, verifier) =
        setup_with_revocation_roots([(0xb0b0, AGE_FIXTURE_CURRENT_DATE - 100)]);
    let user = AztecAddress::from_field(AGE_FIXTURE_BIND_ADDRESS);
    let sender = env.create_light_account();
    let payload = self_declared_android_address();
    deliver_address(&mut env, verifier, sender, payload, Option::some(payload));

    let _ = env.call_private(
        sender,
        VerifierTest::at(verifier).verify_self_declared_address_by_default(user),
    );
}
