//! The face match made on the phone: the data the phone signs, and what the proof shows of it.

use crate::error::ZkPassportError;
use crate::id::IdData;
use crate::query::FacematchMode;
use base64::Engine;
use num_bigint::BigUint;
use serde_json::{json, Value};
use zkpassport_core::attested_id;
use zkpassport_core::commitments::IntegrityToDisclosureSalts;
use zkpassport_core::disclosure::{facematch_id_inputs, get_facematch_circuit_inputs, DisclosureInput};
use zkpassport_core::document::Document;
use zkpassport_core::facematch::{
    app_id_hash, facematch_attestation_inputs, AttestationType, FacematchAttestationInputs,
};
use zkpassport_core::facematch_android::{
    android_attestation_inputs, play_integrity_public_key_hash, AndroidAttestation, AndroidAttestationInputs,
};

/// How well the live face matched the ID's photo, as the phone measured it.
#[derive(uniffi::Record)]
pub struct FacematchResult {
    pub app_version: String,
    pub mode: FacematchMode,
    pub id: IdData,
    /// The faceprint of the ID's photo: 512 values.
    pub id_photo_faceprint: Vec<f32>,
    /// The cosine similarity of the two faceprints, and the least the face model accepts.
    pub similarity: f32,
    pub threshold: f32,
}

#[derive(uniffi::Record)]
pub struct FacematchClientData {
    pub client_data: Vec<u8>,
    /// iPhone: pass this to App Attest as the client data hash. Android: sign it with the hardware key.
    pub hash_to_attest: Vec<u8>,
}

/// A face match signed for the app that runs the SDK.
#[derive(Clone, uniffi::Enum)]
pub enum FaceScan {
    /// iPhone: signed by App Attest.
    AppAttest { attestation: Vec<u8>, client_data: Vec<u8> },
    /// Android: signed by a hardware key of the phone, with Play Integrity's verdict on the app and the phone.
    PlayIntegrity {
        client_data: Vec<u8>,
        /// The key's certificates as the keystore gives them: the key's own first, Google's root last (DER).
        key_certificates: Vec<Vec<u8>>,
        /// The key's signature over `hash_to_attest` (DER).
        signature: Vec<u8>,
        /// Play Integrity's verdict (JSON), in the exact bytes Google signed.
        integrity_token: Vec<u8>,
        /// Google's signature over the verdict: r then s, 64 bytes.
        integrity_token_signature: Vec<u8>,
    },
}

/// Android: the nonce of the Play Integrity request for a face match. It ties Google's verdict to the
/// hardware key's `signature` over `hash_to_attest`.
#[uniffi::export]
pub fn play_integrity_nonce(hash_to_attest: Vec<u8>, signature: Vec<u8>) -> Result<String, ZkPassportError> {
    let nonce = zkpassport_core::facematch_android::play_integrity_nonce(&hash_to_attest, &signature)
        .map_err(ZkPassportError::invalid_request)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce))
}

/// The data the phone signs for a face match.
#[uniffi::export]
pub fn facematch_client_data(result: FacematchResult) -> Result<FacematchClientData, ZkPassportError> {
    // The circuit proves only that the app signed the result, so the match is checked here
    if result.similarity < result.threshold {
        return Err(ZkPassportError::FaceDoesNotMatch);
    }
    let document = Document::resolve(&result.id.source()).map_err(ZkPassportError::unsupported_id)?;
    let attestation_type = match result.id {
        IdData::CameraRead { .. } => AttestationType::AttestedId,
        IdData::Chip { .. } | IdData::Aadhaar { .. } => AttestationType::FaceMatch,
    };
    let score = |cosine: f32| (cosine * 1e8).round() as i64;
    let data = zkpassport_core::facematch::facematch_client_data(
        attestation_type,
        &result.app_version,
        result.mode.circuit_value(),
        &document.dg2_hash,
        &result.id_photo_faceprint,
        score(result.similarity),
        Some(score(result.threshold)),
    )
    .map_err(ZkPassportError::invalid_request)?;
    Ok(FacematchClientData { client_data: data.client_data, hash_to_attest: data.client_data_hash })
}

/// A circuit that checks a face scan's attestation, with its inputs and what the proof shows.
pub(crate) struct AttestationCircuit {
    pub name: String,
    pub inputs: Value,
    /// The name the SDK's `verify()` reads `committed_inputs` under. The EVM proof of a face match adds `_evm`.
    pub committed_name: &'static str,
    /// The public parameters of the proof, in the form the SDK's `verify()` reads.
    pub committed_inputs: Value,
}

pub(crate) struct ProofContext<'a> {
    pub disclosure_input: &'a DisclosureInput<'a>,
    pub salts: &'a IntegrityToDisclosureSalts,
    pub nullifier_secret: &'a BigUint,
    pub service_scope: &'a BigUint,
    pub service_subscope: &'a BigUint,
    pub proof_time: u64,
}

// The hashes of App Attest's and of Android key attestation's root keys: a cross-repo contract
const APPLE_ROOT_KEY_LEAF: &str = "0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b";
const GOOGLE_RSA_ROOT_KEY_LEAF: &str = "0x16700a2d9168a194fc85f237af5829b5a2be05b8ae8ac4879ada34cf54a9c211";
const GOOGLE_ECDSA_ROOT_KEY_LEAF: &str = "0x0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0";

fn mode_name(circuit_value: u8) -> &'static str {
    let is_regular = circuit_value == FacematchMode::Regular.circuit_value();
    if is_regular { FacematchMode::Regular } else { FacematchMode::Strict }.wire_name()
}

fn to_hex(hash: Vec<u8>) -> String {
    format!("0x{}", hex::encode(hash))
}

fn app_attest_committed_inputs(attestation: &FacematchAttestationInputs) -> Value {
    json!({
        "rootKeyLeaf": APPLE_ROOT_KEY_LEAF,
        "environment": attestation.environment,
        "appIdHash": to_hex(app_id_hash(&attestation.app_id)),
        "integrityPubkeyHash": "0x0",
        "mode": mode_name(attestation.facematch_mode),
    })
}

fn play_integrity_committed_inputs(attestation: &AndroidAttestationInputs) -> Value {
    json!({
        "rootKeyLeaf": if attestation.is_rsa_root { GOOGLE_RSA_ROOT_KEY_LEAF } else { GOOGLE_ECDSA_ROOT_KEY_LEAF },
        "environment": if attestation.is_production { "production" } else { "development" },
        "appIdHash": to_hex(app_id_hash(&attestation.app_id)),
        "integrityPubkeyHash": to_hex(play_integrity_public_key_hash()),
        "mode": mode_name(attestation.facematch_mode),
        "revocationRoot": attestation.revocation_root,
    })
}

/// The base proof of an ID read by camera: the phone's attestation of the MRZ it read and of the photo the
/// face was matched against. Its name has no `_evm`.
pub(crate) fn attested_id_circuit(
    mrz: &str,
    portrait: &[u8],
    face_scan: &FaceScan,
    salts: &IntegrityToDisclosureSalts,
) -> Result<AttestationCircuit, String> {
    match face_scan {
        FaceScan::AppAttest { attestation, client_data } => {
            let attestation = facematch_attestation_inputs(attestation, client_data)?;
            Ok(AttestationCircuit {
                name: attested_id::IOS_CIRCUIT_NAME.into(),
                inputs: attested_id::ios_inputs(mrz, portrait, salts, &attestation)?,
                committed_name: "attested_id_ios",
                committed_inputs: app_attest_committed_inputs(&attestation),
            })
        }
        FaceScan::PlayIntegrity {
            client_data,
            key_certificates,
            signature,
            integrity_token,
            integrity_token_signature,
        } => {
            let attestation = android_attestation_inputs(
                &AndroidAttestation { key_certificates, signature, integrity_token, integrity_token_signature },
                client_data,
            )?;
            Ok(AttestationCircuit {
                name: attested_id::android_circuit_name(&attestation.chain_name),
                inputs: attested_id::android_inputs(mrz, portrait, salts, &attestation)?,
                committed_name: "attested_id_android",
                committed_inputs: play_integrity_committed_inputs(&attestation),
            })
        }
    }
}

pub(crate) fn circuit(face_scan: &FaceScan, context: &ProofContext) -> Result<AttestationCircuit, String> {
    let ProofContext { disclosure_input, salts, nullifier_secret, service_scope, service_subscope, proof_time } =
        *context;
    match face_scan {
        FaceScan::AppAttest { attestation, client_data } => {
            let inputs = get_facematch_circuit_inputs(
                disclosure_input, salts, nullifier_secret, service_scope, service_subscope, proof_time, attestation,
                client_data,
            )?;
            let attestation = facematch_attestation_inputs(attestation, client_data)?;
            Ok(AttestationCircuit {
                name: "facematch_ios".into(),
                inputs,
                committed_name: "facematch",
                committed_inputs: app_attest_committed_inputs(&attestation),
            })
        }
        FaceScan::PlayIntegrity {
            client_data,
            key_certificates,
            signature,
            integrity_token,
            integrity_token_signature,
        } => {
            let attestation = android_attestation_inputs(
                &AndroidAttestation { key_certificates, signature, integrity_token, integrity_token_signature },
                client_data,
            )?;
            let mut inputs = facematch_id_inputs(
                disclosure_input, salts, nullifier_secret, service_scope, service_subscope, proof_time,
            )?;
            let object = inputs.as_object_mut().ok_or("the face match inputs are not an object")?;
            object.extend(attestation.inputs.clone());
            object.insert("facematch_mode".into(), json!(attestation.facematch_mode));
            Ok(AttestationCircuit {
                name: format!("facematch_android_{}", attestation.chain_name),
                inputs,
                committed_name: "facematch",
                committed_inputs: play_integrity_committed_inputs(&attestation),
            })
        }
    }
}
