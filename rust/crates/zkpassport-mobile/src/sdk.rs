use crate::consent::{consent, Consent};
use crate::downloads::Downloads;
use crate::error::ZkPassportError;
use crate::facematch::FaceScan;
use crate::flow::{self, Platform, ETHEREUM, SEPOLIA};
use crate::id::{IdData, IdType};
use crate::platform::{HttpClient, ProgressListener, Prover};
use crate::query::{
    wire_query, AllowedVerificationMethod, Bind, FacematchMode, ProofMode, Query, RequestJson, Service,
    UniqueIdentifierType,
};
use serde_json::Value;
use std::sync::Arc;
use zkpassport_core::aadhaar::is_nationality_condition_allowed;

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
        let accepted_id_types = accepted_id_types(&service.allowed_verification_methods, &wire_query);
        if accepted_id_types.is_empty() {
            // Chips and Aadhaar are tier 1, and an Aadhaar can't answer a request about nationality
            return Err(ZkPassportError::invalid_request("no ID type the SDK reads is accepted for this request"));
        }
        Ok(Arc::new(Request {
            wire_query,
            accepted_id_types,
            platform: self.platform.clone(),
            domain: self.domain.clone(),
            scope: service.scope,
            dev_mode: service.dev_mode,
            hide_unique_identifier: service.unique_identifier_type == UniqueIdentifierType::None,
            purpose,
            mode: mode.unwrap_or(ProofMode::Fast),
            facematch: query.facematch,
            bound_chain_id: bind.and_then(|bind| bind.chain_id),
        }))
    }

    /// The same request from JSON, for callers that cannot build the typed values, such as React
    /// Native: `{ "query": {...}, "service": {...}, "bind": {...}, "purpose": "...", "mode": "fast" }`.
    /// The fields are named as in the JavaScript SDK's `createRequest`; a date is written `"2007-12-31"`.
    pub fn create_request_from_json(&self, json: String) -> Result<Arc<Request>, ZkPassportError> {
        let request: RequestJson = serde_json::from_str(&json).map_err(ZkPassportError::invalid_request)?;
        self.create_request(request.query, request.service, request.bind, request.purpose, request.mode)
    }

    /// The newest circuits root on Ethereum: a check that the SDK can reach the registry.
    pub async fn latest_circuits_root(&self) -> Result<String, ZkPassportError> {
        Ok(flow::latest_roots(&self.platform, ETHEREUM).await?.circuits)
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
    pub(crate) hide_unique_identifier: bool,
    purpose: Option<String>,
    pub(crate) mode: ProofMode,
    facematch: Option<FacematchMode>,
    bound_chain_id: Option<u64>,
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

    /// Makes the proofs. Run it off the main thread: building the inputs keeps the CPU busy.
    pub async fn prove(
        &self,
        id: IdData,
        face_scan: Option<FaceScan>,
        progress: Arc<dyn ProgressListener>,
    ) -> Result<ProofResult, ZkPassportError> {
        flow::prove(self, &id, face_scan.as_ref(), progress.as_ref()).await
    }
}

/// The ID types that the service accepts and that can answer the request. An Aadhaar records no nationality, so it
/// can pass an exclusion list and nothing else.
fn accepted_id_types(allowed: &[AllowedVerificationMethod], wire_query: &Value) -> Vec<IdType> {
    let allowed = if allowed.is_empty() { &[AllowedVerificationMethod::GovernmentSigned][..] } else { allowed };
    [IdType::Chip, IdType::Aadhaar]
        .into_iter()
        .filter(|id_type| allowed.iter().any(|entry| entry.accepts(id_type.verification_method())))
        .filter(|id_type| *id_type != IdType::Aadhaar || is_nationality_condition_allowed(wire_query))
        .collect()
}

impl Request {
    /// An Aadhaar gets a strict face match when the request asks for none: anyone with a copy of
    /// its QR code could otherwise prove with it.
    pub(crate) fn needed_facematch(&self, id: &IdData) -> Option<FacematchMode> {
        self.facematch.or(id.is_aadhaar().then_some(FacematchMode::Strict))
    }

    /// The chain whose registry the proofs are made against: the bound chain when it is Ethereum,
    /// Base or one of their test networks, else Ethereum.
    pub(crate) fn registry_chain_id(&self, id: &IdData) -> u64 {
        const BASE: u64 = 8453;
        const BASE_SEPOLIA: u64 = 84532;
        if matches!(id, IdData::Chip { is_test_document: true, .. }) {
            return SEPOLIA;
        }
        match self.bound_chain_id {
            Some(chain_id @ (ETHEREUM | BASE | SEPOLIA | BASE_SEPOLIA)) => chain_id,
            _ if self.dev_mode => SEPOLIA,
            _ => ETHEREUM,
        }
    }
}
