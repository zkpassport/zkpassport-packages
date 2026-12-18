// Run the `zkpassport` library against a REAL ZKPassport `outer_count_7` proof of strict
// sanctions, a strict face match, a nationality exclusion and a bind, with a salted unique
// identifier, under the Aztec v6.0.0 toolchain (nargo 1.0.0-rc.3, bb 6.0.0). As in
// recursive_verification, the recursion constraint is a no-op during witness generation, so the
// pass/fail signal is `bb prove` + `bb verify` on this circuit.
//
// - `verify_outer_proof_core` verifies the fixture's proof recursively, for its domain and scope;
// - the four param commitments, recomputed in-circuit from the fixture's parameters, match the
//   ones the real subproofs published;
// - the in-circuit poseidon2(vk) matches bb's own vk_hash for the same vk.
use zkpassport::commitments::{
    bind_commitment, face_match_commitment, nationality_exclusion_commitment, sanctions_commitment,
};
use zkpassport::verify::verify_outer_proof_core;

global K: u32 = 7;

fn main(
    verification_key: [Field; 115],
    proof: [Field; 458],
    public_inputs: pub [Field; K + 6],
    expected_vk_hash: pub Field,
    domain: Field,
    scope: Field,
    sanctions_root: Field,
    sanctions_strict: bool,
    face_match_root_key_leaf: Field,
    face_match_environment: u8,
    face_match_app_id_hash: Field,
    face_match_integrity_public_key_hash: Field,
    face_match_mode: u8,
    face_match_revocation_root: Field,
    excluded_nationalities: [str<3>; 1],
    bind_address: Field,
    bind_chain_id: Field,
) {
    let expected = [
        sanctions_commitment(sanctions_root, sanctions_strict),
        face_match_commitment(
            face_match_root_key_leaf,
            face_match_environment,
            face_match_app_id_hash,
            face_match_integrity_public_key_hash,
            face_match_mode,
            face_match_revocation_root,
        ),
        nationality_exclusion_commitment(excluded_nationalities),
        bind_commitment(Option::some(bind_address), bind_chain_id, Option::none()),
    ];
    let out = verify_outer_proof_core(
        verification_key,
        proof,
        public_inputs,
        domain,
        scope,
        false, // dev_mode -- the fixture's nullifier type is SALTED (1)
        expected,
    );
    // Cross-stack pin: the in-circuit poseidon2(vk) must equal bb's vk_hash from the fixture.
    assert(out.vk_hash == expected_vk_hash, "vk hash mismatch vs fixture");
}
