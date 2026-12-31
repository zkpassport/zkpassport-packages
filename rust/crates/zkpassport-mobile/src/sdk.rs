use crate::consent::{consent, Consent};
use crate::downloads::Downloads;
use crate::error::ZkPassportError;
use crate::facematch::FaceScan;
use crate::flow::{self, Platform, AZTEC_TESTNET, ETHEREUM, SEPOLIA};
use crate::id::{IdData, IdType};
use crate::platform::{HttpClient, ProgressListener, Prover};
use crate::policy::fetch_policy;
use crate::query::{
    policy_wire_query, wire_query, AllowedVerificationMethod, Bind, FacematchMode, ProofMode, Query, RequestJson,
    Service, UniqueIdentifierType,
};
use futures_util::future::{AbortHandle, Abortable};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use zkpassport_core::aadhaar::is_nationality_condition_allowed;
use zkpassport_core::network::{Network, RegistryKind};

/// Entry point of the SDK: one for the client's domain.
#[derive(uniffi::Object)]
pub struct ZkPassport {
    domain: String,
    platform: Arc<Platform>,
}

#[uniffi::export]
impl ZkPassport {
    /// `domain` is the client's domain, the same as its server uses: proofs are bound to it.
    /// `cache_folder` is where the SDK keeps the prover's setup file and the sanctions list.
    #[uniffi::constructor]
    pub fn new(domain: String, http: Arc<dyn HttpClient>, prover: Arc<dyn Prover>, cache_folder: String) -> Self {
        let platform = Platform::new(Downloads::new(http, cache_folder.into()), prover);
        Self { domain, platform: Arc::new(platform) }
    }

    /// A proof request, built in the app. The client's server checks the proofs against its own
    /// copy of the query and service. Without a `mode`, the proofs are made in fast mode.
    #[uniffi::method(default(bind = None, purpose = None, mode = None))]
    pub fn create_request(
        &self,
        query: Query,
        service: Service,
        bind: Option<Bind>,
        purpose: Option<String>,
        mode: Option<ProofMode>,
    ) -> Result<Arc<Request>, ZkPassportError> {
        let wire_query = wire_query(&query, bind.as_ref())?;
        self.request(wire_query, service, bind, purpose, mode)
    }

    /// A request for a policy of the client's project in the ZKPassport dashboard. The policy holds the query,
    /// and the app cannot change it. Without a scope the policy's id is the scope, and without a purpose the
    /// policy's purpose is shown.
    #[uniffi::method(default(bind = None, purpose = None, mode = None))]
    pub async fn create_policy_request(
        &self,
        policy_id: String,
        service: Service,
        bind: Option<Bind>,
        purpose: Option<String>,
        mode: Option<ProofMode>,
    ) -> Result<Arc<Request>, ZkPassportError> {
        let policy = fetch_policy(&self.platform.downloads, &self.domain, &policy_id).await?;
        let wire_query = policy_wire_query(&policy.query, bind.as_ref())?;
        let scope = if service.scope.is_empty() { policy.id } else { service.scope.clone() };
        let purpose = purpose.or(policy.purpose.filter(|purpose| !purpose.is_empty()));
        self.request(wire_query, Service { scope, ..service }, bind, purpose, mode)
    }

    /// A request from JSON, for callers that cannot build the typed values, such as React Native:
    /// `{ "query": {...}, "service": {...}, "bind": {...}, "purpose": "...", "mode": "fast" }`, or with
    /// `"policyId": "..."` in place of the query. The fields are named as in the JavaScript SDK's
    /// `createRequest`; a date is written `"2007-12-31"`.
    pub async fn create_request_from_json(&self, json: String) -> Result<Arc<Request>, ZkPassportError> {
        let RequestJson { query, policy_id, service, bind, purpose, mode } =
            serde_json::from_str(&json).map_err(ZkPassportError::invalid_request)?;
        match (query, policy_id) {
            (Some(query), None) => self.create_request(query, service, bind, purpose, mode),
            (None, Some(policy_id)) => self.create_policy_request(policy_id, service, bind, purpose, mode).await,
            _ => Err(ZkPassportError::invalid_request("give either a query or a policyId")),
        }
    }

    /// The newest circuits root on Ethereum: a check that the SDK can reach the registry.
    pub async fn latest_circuits_root(&self) -> Result<String, ZkPassportError> {
        Ok(flow::latest_roots(&self.platform, ETHEREUM).await?.circuits)
    }
}

impl ZkPassport {
    fn request(
        &self,
        wire_query: Value,
        service: Service,
        bind: Option<Bind>,
        purpose: Option<String>,
        mode: Option<ProofMode>,
    ) -> Result<Arc<Request>, ZkPassportError> {
        let facematch = FacematchMode::of_wire_query(&wire_query)?;
        let salted = service.unique_identifier_type == UniqueIdentifierType::Salted;
        // As the JavaScript SDK: the OPRF nodes answer only after a strict face match
        let has_needed_facematch =
            if service.dev_mode { facematch.is_some() } else { facematch == Some(FacematchMode::Strict) };
        if salted && !has_needed_facematch {
            return Err(ZkPassportError::invalid_request("a salted unique identifier needs a strict face match"));
        }
        let accepted_id_types =
            accepted_id_types(&service.allowed_verification_methods, &wire_query, facematch, salted);
        if accepted_id_types.is_empty() {
            // Chips and Aadhaar are tier 1 and a camera read is tier 2, and an Aadhaar can't answer a request
            // about nationality
            return Err(ZkPassportError::invalid_request("no ID type the SDK reads is accepted for this request"));
        }
        Ok(Arc::new(Request {
            facematch,
            wire_query,
            accepted_id_types,
            platform: self.platform.clone(),
            domain: self.domain.clone(),
            scope: service.scope,
            dev_mode: service.dev_mode,
            unique_identifier_type: service.unique_identifier_type,
            purpose,
            mode: mode.unwrap_or(ProofMode::Fast),
            bound_chain_id: bind.and_then(|bind| bind.chain_id),
            running_proof: Mutex::default(),
        }))
    }
}

#[derive(uniffi::Object)]
pub struct Request {
    pub(crate) platform: Arc<Platform>,
    /// The query and bind in the form the circuits are planned from.
    pub(crate) wire_query: Value,
    pub(crate) accepted_id_types: Vec<IdType>,
    pub(crate) domain: String,
    pub(crate) scope: String,
    dev_mode: bool,
    pub(crate) unique_identifier_type: UniqueIdentifierType,
    purpose: Option<String>,
    pub(crate) mode: ProofMode,
    facematch: Option<FacematchMode>,
    bound_chain_id: Option<u64>,
    /// Stops the `prove` that is running, for `cancel`.
    running_proof: Mutex<Option<AbortHandle>>,
}

/// The proofs and the query result: `{ "proofs": [...], "queryResult": {...} }`, as the server
/// SDK's `verify()` takes them.
#[derive(uniffi::Record)]
pub struct ProofResult {
    pub json: String,
}

#[uniffi::export]
impl Request {
    /// What the consent screen shows before anything is scanned.
    pub fn consent(&self) -> Consent {
        consent(&self.domain, self.purpose.as_deref(), &self.wire_query)
    }

    /// The face scan `prove` needs for this ID, if any.
    pub fn facematch_mode(&self, id: IdData) -> Option<FacematchMode> {
        self.needed_facematch(&id)
    }

    /// The ID types the service accepts and that can answer this request, so the screens offer only these.
    pub fn accepted_id_types(&self) -> Vec<IdType> {
        self.accepted_id_types.clone()
    }

    /// Fails with `RequirementsNotMet` when this ID cannot pass the request, so that the user hears it before the face
    /// scan and the proofs. Sanctions are checked only when the proofs are made.
    pub fn check_requirements(&self, id: IdData) -> Result<(), ZkPassportError> {
        flow::check_requirements(self, &id)
    }

    /// Downloads what `prove` needs, such as the prover's setup file (64 MB on iOS, 128 MB on Android, once). Call it
    /// when the user accepts the request, so that the files arrive during the ID scan.
    pub async fn download_ahead(&self) {
        let chain_id = registry_chain_id(self.bound_chain_id, self.dev_mode, false);
        flow::download_ahead(&self.platform, chain_id, self.wire_query.get("sanctions").is_some()).await;
    }

    /// Makes the proofs. Run it off the main thread: building the inputs keeps the CPU busy.
    pub async fn prove(
        &self,
        id: IdData,
        face_scan: Option<FaceScan>,
        progress: Arc<dyn ProgressListener>,
    ) -> Result<ProofResult, ZkPassportError> {
        let (stopper, registration) = AbortHandle::new_pair();
        *self.running_proof.lock().unwrap() = Some(stopper);
        let proof = flow::prove(self, &id, face_scan.as_ref(), progress.as_ref());
        Abortable::new(proof, registration).await.unwrap_or(Err(ZkPassportError::Cancelled))
    }

    /// Stops `prove`, which then fails with `Cancelled`. A proof the phone is making finishes first.
    pub fn cancel(&self) {
        if let Some(running_proof) = self.running_proof.lock().unwrap().take() {
            running_proof.abort();
        }
    }
}

/// The ID types that the service accepts and that can answer the request. An Aadhaar records no nationality, so it
/// can pass an exclusion list and nothing else. A camera read is proven with a strict face match, and the SDK
/// makes one face scan, so it cannot answer a request for a regular one. As in the ZKPassport app, a camera read
/// gets no salted unique identifier.
fn accepted_id_types(
    allowed: &[AllowedVerificationMethod],
    wire_query: &Value,
    facematch: Option<FacematchMode>,
    salted: bool,
) -> Vec<IdType> {
    let allowed = if allowed.is_empty() { &[AllowedVerificationMethod::GovernmentSigned][..] } else { allowed };
    [IdType::Chip, IdType::Aadhaar, IdType::CameraRead]
        .into_iter()
        .filter(|id_type| allowed.iter().any(|entry| entry.accepts(id_type.verification_method())))
        .filter(|id_type| *id_type != IdType::Aadhaar || is_nationality_condition_allowed(wire_query))
        .filter(|id_type| *id_type != IdType::CameraRead || facematch != Some(FacematchMode::Regular))
        .filter(|id_type| *id_type != IdType::CameraRead || !salted)
        .collect()
}

impl Request {
    /// An Aadhaar gets a strict face match when the request asks for none: anyone with a copy of
    /// its QR code could otherwise prove with it. A camera read always gets one: it is all that ties
    /// the ID to the person.
    pub(crate) fn needed_facematch(&self, id: &IdData) -> Option<FacematchMode> {
        match id {
            IdData::Chip { .. } => self.facematch,
            IdData::Aadhaar { .. } | IdData::CameraRead { .. } => Some(self.facematch.unwrap_or(FacematchMode::Strict)),
        }
    }

    /// Whether a separate face match proof is made. A camera read's base proof already holds its face match.
    pub(crate) fn proves_facematch(&self, id: &IdData) -> bool {
        self.facematch.is_some() || matches!(id, IdData::Aadhaar { .. })
    }

    pub(crate) fn registry_chain_id(&self, id: &IdData) -> u64 {
        let is_test_document = matches!(id, IdData::Chip { is_test_document: true, .. });
        registry_chain_id(self.bound_chain_id, self.dev_mode, is_test_document)
    }
}

/// The chain whose registry the proofs are made against: the bound chain, as its verifier reads the
/// roots there, else Ethereum (Sepolia in dev mode). Test passports are only in test registries.
fn registry_chain_id(bound_chain_id: Option<u64>, dev_mode: bool, is_test_document: bool) -> u64 {
    if is_test_document {
        let bound_to_aztec = bound_chain_id
            .and_then(|chain_id| Network::of_chain(chain_id).ok())
            .is_some_and(|network| matches!(network.registry_kind, RegistryKind::Aztec));
        return if bound_to_aztec { AZTEC_TESTNET } else { SEPOLIA };
    }
    bound_chain_id.unwrap_or(if dev_mode { SEPOLIA } else { ETHEREUM })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 8453;
    const ROBINHOOD: u64 = 4663;
    const AZTEC: u64 = 2070860440;

    #[test]
    fn proofs_use_the_registry_of_the_bound_chain() {
        for chain_id in [ETHEREUM, BASE, ROBINHOOD, SEPOLIA, AZTEC, AZTEC_TESTNET] {
            assert_eq!(registry_chain_id(Some(chain_id), false, false), chain_id);
        }
        assert_eq!(registry_chain_id(None, false, false), ETHEREUM);
        assert_eq!(registry_chain_id(None, true, false), SEPOLIA);
    }

    #[test]
    fn a_test_passport_uses_the_test_registry_of_the_bound_network() {
        assert_eq!(registry_chain_id(Some(AZTEC), false, true), AZTEC_TESTNET);
        assert_eq!(registry_chain_id(Some(AZTEC_TESTNET), false, true), AZTEC_TESTNET);
        assert_eq!(registry_chain_id(Some(ETHEREUM), false, true), SEPOLIA);
        assert_eq!(registry_chain_id(None, false, true), SEPOLIA);
    }
}
