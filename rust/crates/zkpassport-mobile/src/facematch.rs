//! The face match made on the phone: the data App Attest signs, and what the proof shows of it.

use crate::error::ZkPassportError;
use crate::id::IdData;
use crate::query::FacematchMode;
use serde_json::{json, Value};
use zkpassport_core::document::Document;
use zkpassport_core::facematch::{app_id_hash, FacematchAttestationInputs};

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
    /// Pass this to App Attest as the client data hash.
    pub hash_to_attest: Vec<u8>,
}

/// A face match signed by App Attest for the app that runs the SDK.
#[derive(Clone, uniffi::Record)]
pub struct FaceScan {
    pub attestation: Vec<u8>,
    pub client_data: Vec<u8>,
}

/// The data App Attest signs for a face match.
#[uniffi::export]
pub fn facematch_client_data(result: FacematchResult) -> Result<FacematchClientData, ZkPassportError> {
    // The circuit proves only that the app signed the result, so the match is checked here
    if result.similarity < result.threshold {
        return Err(ZkPassportError::FaceDoesNotMatch);
    }
    let document = Document::resolve(&result.id.source()).map_err(ZkPassportError::unsupported_id)?;
    let score = |cosine: f32| (cosine * 1e8).round() as i64;
    let data = zkpassport_core::facematch::facematch_client_data(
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

/// The public parameters of a face match proof, in the form the SDK's `verify()` reads.
pub(crate) fn committed_inputs(attestation: &FacematchAttestationInputs) -> Value {
    let is_regular_mode = attestation.facematch_mode == FacematchMode::Regular.circuit_value();
    json!({
        // The hash of Apple's App Attest root key: a cross-repo contract
        "rootKeyLeaf": "0x2532418a107c5306fa8308c22255792cf77e4a290cbce8a840a642a3e591340b",
        "environment": if attestation.environment == "production" { "production" } else { "development" },
        "appIdHash": format!("0x{}", hex::encode(app_id_hash(&attestation.app_id))),
        "integrityPubkeyHash": "0x0",
        "mode": if is_regular_mode { "regular" } else { "strict" },
    })
}
