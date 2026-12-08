//! The secret that salts the unique identifier, from TACEO's OPRF nodes as they run today: `evaluateOPRF` of
//! `@zkpassport/utils` with `@taceo/oprf-client` 0.9.0.
//!
//! Demo shortcut: the client's app sees the secret, and it is the same for every website, so a dishonest app could
//! work out the user's unique id at other websites. TACEO's next version changes [`NodeAuth`], not the exchange.

use crate::downloads::host;
use crate::error::ZkPassportError;
use crate::platform::{HttpClient, HttpError, WebSocketConnection};
use ark_babyjubjub::{EdwardsAffine, Fq};
use ark_ff::PrimeField;
use ark_serde_compat::babyjubjub;
use futures_util::future::{join_all, try_join_all};
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use taceo_oprf_core::ddlog_equality::shamir::{
    DLogCommitmentsShamir, DLogProofShareShamir, PartialDLogCommitmentsShamir,
};
use taceo_oprf_core::oprf::client::{blind_query, finalize_query_and_verify_proof};
use taceo_oprf_core::oprf::{BlindedOprfResponse, BlindingFactor};
use uuid::Uuid;

const NODES: [&str; 3] = [
    "wss://eu.node0.zkp.oprf.taceo.network",
    "wss://eu.node1.zkp.oprf.taceo.network",
    "wss://eu.node2.zkp.oprf.taceo.network",
];
/// How many nodes must answer.
const THRESHOLD: usize = 2;
const CLIENT_VERSION: &str = "0.9.0";
const DOMAIN_SEPARATOR: u64 = 1_330_664_006;
/// The close code of a node whose checker refused the proofs, as for an app it does not accept.
const PROOFS_REFUSED: u16 = 4501;

/// What the nodes check before they answer.
struct NodeAuth {
    module: &'static str,
    auth: Value,
}

impl NodeAuth {
    /// Our checker verifies the proofs for the nodes: the ID's base proofs, a face match proof and an `oprf_auth`
    /// proof that the blinded query comes from the same ID.
    fn face_match(proofs: Vec<Value>) -> Self {
        Self { module: "face-match", auth: json!({ "proofs": proofs, "oprf_key_id": "1" }) }
    }
}

/// The secret that salts the unique identifier, and the nodes' proof of it.
pub(crate) struct SaltSecret {
    pub value: BigUint,
    /// The disclosure circuits' `oprf_proof` input.
    pub oprf_proof: Value,
}

pub(crate) fn random_blinding_factor() -> BlindingFactor {
    BlindingFactor::rand(&mut rand::rngs::OsRng)
}

/// The blinding factor as the `oprf_auth` circuit's `beta` input.
pub(crate) fn beta(blinding_factor: &BlindingFactor) -> BigUint {
    blinding_factor.beta().into_bigint().into()
}

/// Asks the nodes for the secret of the private nullifier, blinded with the same factor as in the `oprf_auth` proof.
pub(crate) async fn salt_secret(
    http: &dyn HttpClient,
    private_nullifier: &BigUint,
    blinding_factor: BlindingFactor,
    auth_proofs: Vec<Value>,
) -> Result<SaltSecret, ZkPassportError> {
    let query = Fq::from(private_nullifier.clone());
    let auth = NodeAuth::face_match(auth_proofs);
    let request_id = Uuid::new_v4();
    let blinded_query = blind_query(query, blinding_factor).blinded_query();
    let request = json!({
        "request_id": request_id.to_string(),
        "blinded_query": wire_point(&blinded_query),
        "auth": auth.auth,
    })
    .to_string();

    let sessions = open_sessions(http, auth.module, &request).await?;
    let result = finish_sessions(&sessions).await;
    sessions.iter().for_each(|session| session.socket.disconnect());
    let (challenge, proof_shares, public_key) = result?;

    let blinded_response = BlindedOprfResponse::new(challenge.blinded_response());
    let dlog_proof = challenge.combine_proofs(request_id, &proof_shares, public_key, blinded_query);
    let prepared = blinding_factor.prepare();
    let secret = finalize_query_and_verify_proof(
        public_key,
        query,
        &blinded_response,
        &dlog_proof,
        &prepared,
        Fq::from(DOMAIN_SEPARATOR),
    )
    .map_err(|_| ZkPassportError::Network { reason: "the OPRF nodes' proof does not verify".into() })?;
    let response = blinded_response.unblind_response(&prepared);
    Ok(SaltSecret {
        value: secret.into_bigint().into(),
        oprf_proof: json!({
            "pk": hex_point(&public_key),
            "dlog_e": hex(dlog_proof.e()),
            "dlog_s": hex(dlog_proof.s()),
            "response_blinded": hex_point(&blinded_response.response()),
            "response": hex_point(&response),
            "beta": hex(blinding_factor.beta()),
        }),
    })
}

#[derive(Deserialize)]
struct NodeResponse {
    commitments: PartialDLogCommitmentsShamir,
    party_id: u16,
    oprf_pub_key_with_epoch: PublicKeyWithEpoch,
}

#[derive(Deserialize)]
struct PublicKeyWithEpoch {
    #[serde(deserialize_with = "babyjubjub::deserialize_affine")]
    key: EdwardsAffine,
    epoch: u64,
}

struct Session {
    node: &'static str,
    socket: Arc<dyn WebSocketConnection>,
    response: NodeResponse,
}

/// Why a node did not answer.
struct NodeFailure {
    node: &'static str,
    error: HttpError,
}

impl std::fmt::Display for NodeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", host(self.node), self.error)
    }
}

/// Sends the request to every node and keeps the first [`THRESHOLD`] answers of one key epoch, by party id.
async fn open_sessions(http: &dyn HttpClient, module: &str, request: &str) -> Result<Vec<Session>, ZkPassportError> {
    let results = join_all(NODES.map(|node| open_session(http, node, module, request))).await;
    let mut by_epoch: BTreeMap<u64, Vec<Session>> = BTreeMap::new();
    let mut failures = Vec::new();
    for result in results {
        match result {
            Ok(session) => {
                let sessions = by_epoch.entry(session.response.oprf_pub_key_with_epoch.epoch).or_default();
                let is_new_party = sessions.iter().all(|other| other.response.party_id != session.response.party_id);
                if sessions.len() < THRESHOLD && is_new_party {
                    sessions.push(session);
                } else {
                    session.socket.disconnect();
                }
            }
            Err(failure) => failures.push(failure),
        }
    }
    let epoch = by_epoch.iter().find(|(_, sessions)| sessions.len() == THRESHOLD).map(|(epoch, _)| *epoch);
    let chosen = epoch.and_then(|epoch| by_epoch.remove(&epoch));
    by_epoch.values().flatten().for_each(|session| session.socket.disconnect());
    let mut sessions = chosen.ok_or_else(|| too_few_answers(&failures))?;
    sessions.sort_by_key(|session| session.response.party_id);
    Ok(sessions)
}

/// Refused proofs are no network problem: trying again fails the same way.
fn too_few_answers(failures: &[NodeFailure]) -> ZkPassportError {
    let reasons: Vec<String> = failures.iter().map(ToString::to_string).collect();
    let reason = format!("fewer than {THRESHOLD} OPRF nodes answered: {}", reasons.join("; "));
    let refused = failures.iter().any(|failure| matches!(failure.error, HttpError::Closed { code: PROOFS_REFUSED, .. }));
    if refused {
        ZkPassportError::InvalidRequest { reason }
    } else {
        ZkPassportError::Network { reason }
    }
}

async fn open_session(
    http: &dyn HttpClient,
    node: &'static str,
    module: &str,
    request: &str,
) -> Result<Session, NodeFailure> {
    let url = format!("{node}/api/{module}/oprf?version={CLIENT_VERSION}");
    let socket = http.open_web_socket(url);
    match exchange(&socket, request).await {
        Ok(response) => Ok(Session { node, socket, response }),
        Err(error) => {
            socket.disconnect();
            Err(NodeFailure { node, error })
        }
    }
}

/// Sends the combined commitments to the chosen nodes and returns their proof shares, with the nodes' public key.
async fn finish_sessions(
    sessions: &[Session],
) -> Result<(DLogCommitmentsShamir, Vec<DLogProofShareShamir>, EdwardsAffine), ZkPassportError> {
    let public_key = sessions[0].response.oprf_pub_key_with_epoch.key;
    if sessions.iter().any(|session| session.response.oprf_pub_key_with_epoch.key != public_key) {
        return Err(ZkPassportError::Network { reason: "the OPRF nodes gave different public keys".into() });
    }
    let commitments: Vec<PartialDLogCommitmentsShamir> =
        sessions.iter().map(|session| session.response.commitments.clone()).collect();
    let parties = sessions.iter().map(|session| session.response.party_id + 1).collect();
    let challenge = DLogCommitmentsShamir::combine_commitments(&commitments, parties);
    let challenge_text = serde_json::to_string(&challenge).expect("the commitments serialize");
    let challenge_text = challenge_text.as_str();
    let proof_shares = try_join_all(sessions.iter().map(|session| async move {
        exchange(&session.socket, challenge_text).await.map_err(|error| NodeFailure { node: session.node, error })
    }))
    .await
    .map_err(|failure| ZkPassportError::Network { reason: failure.to_string() })?;
    Ok((challenge, proof_shares, public_key))
}

/// Sends one message to a node and reads its answer.
async fn exchange<T: for<'de> Deserialize<'de>>(
    socket: &Arc<dyn WebSocketConnection>,
    message: &str,
) -> Result<T, HttpError> {
    socket.send(message.to_string()).await?;
    let answer = socket.receive().await?;
    serde_json::from_str(&answer).map_err(|error| HttpError::Failed { reason: format!("unexpected answer: {error}") })
}

fn wire_point(point: &EdwardsAffine) -> Value {
    babyjubjub::serialize_affine(point, serde_json::value::Serializer).expect("a point serializes")
}

fn hex(value: impl PrimeField) -> String {
    let value: BigUint = value.into_bigint().into();
    format!("0x{value:x}")
}

fn hex_point(point: &EdwardsAffine) -> Value {
    json!({ "x": hex(point.x), "y": hex(point.y) })
}
