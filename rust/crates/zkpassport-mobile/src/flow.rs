//! The proof flow: from the data of an ID to the proofs the client's server checks.

use crate::downloads::{post_json, Downloads};
use crate::error::ZkPassportError;
use crate::facematch::{self, FaceScan};
use crate::id::{names_accepted_countries, IdData};
use crate::oprf::{self, SaltSecret};
use crate::platform::{CircuitToProve, ProgressListener, ProofProgress, Prover, ProverError};
use crate::query::UniqueIdentifierType;
use crate::sdk::{ProofResult, Request};
use base64::Engine;
use futures_util::future::{join, try_join, try_join_all};
use futures_util::lock::Mutex as AsyncMutex;
use num_bigint::BigUint;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zkpassport_core::commitments::IntegrityToDisclosureSalts;
use zkpassport_core::disclosure::{get_oprf_auth_circuit_inputs, get_sanctions_circuit_inputs};
use zkpassport_core::document::Document;
use zkpassport_core::dsc::PackagedCertsMeta;
use zkpassport_core::input_gen::{generate_inputs, scope_hash, InputGenSalts, InputsRequest};
use zkpassport_core::latest_roots::{latest_roots_step, LatestRoots, LatestRootsStep};
use zkpassport_core::network::Network;
use zkpassport_core::outer::{build_attested_outer_request, build_outer_request, Subproof};
use zkpassport_core::plan::{
    certificates_url, manifest_url_by_root, manifest_url_by_version, packaged_circuit_url, CircuitManifest,
};
use zkpassport_core::query::failing_check;
use zkpassport_core::registry::{PackagedCertificate, Revocation};
use zkpassport_core::sanctions::HOLDER_IS_LISTED;

/// The circuit release this SDK is built for.
const CIRCUIT_VERSION: &str = "0.23.0";
const CLOUD_PROVER_URL: &str = "https://cloud-prover.zkpassport.id/prove";
const RPC_TIMEOUT_SECONDS: u32 = 10;
// The circuit is several megabytes to send and the proof takes over a minute
const CLOUD_PROVER_TIMEOUT_SECONDS: u32 = 300;
// The prover accepts its setup data only once per app run, so it is set up for the largest circuit this platform
// proves on the phone, as in the ZKPassport app
#[cfg(target_os = "android")]
const PROVER_SETUP_CIRCUIT_SIZE: u32 = 1 << 21;
#[cfg(not(target_os = "android"))]
const PROVER_SETUP_CIRCUIT_SIZE: u32 = 1 << 20;
pub(crate) const ETHEREUM: u64 = 1;
pub(crate) const SEPOLIA: u64 = 11155111;
pub(crate) const AZTEC_TESTNET: u64 = 679261766;

pub(crate) struct Platform {
    pub downloads: Downloads,
    prover: Arc<dyn Prover>,
    /// The circuit size the prover's setup data is loaded for.
    srs_circuit_size: AsyncMutex<u32>,
}

impl Platform {
    pub fn new(downloads: Downloads, prover: Arc<dyn Prover>) -> Self {
        Self { downloads, prover, srs_circuit_size: AsyncMutex::new(0) }
    }

    async fn set_up_prover(&self, circuit_size: u32) -> Result<(), ZkPassportError> {
        let mut size_set_up = self.srs_circuit_size.lock().await;
        if *size_set_up >= circuit_size {
            return Ok(());
        }
        let size = circuit_size.max(PROVER_SETUP_CIRCUIT_SIZE);
        let srs_path = self.downloads.srs_file(size).await?;
        self.prover
            .set_up(srs_path.to_string_lossy().into_owned(), size)
            .await
            .map_err(|error| ZkPassportError::Prover { reason: format!("setup: {error}") })?;
        *size_set_up = size;
        Ok(())
    }
}

/// The registry's certificates file.
#[derive(Deserialize)]
struct CertificatesFile {
    version: u32,
    root: String,
    timestamp: u64,
    certificates: Vec<PackagedCertificate>,
    #[serde(default)]
    revocations: Vec<Revocation>,
    #[serde(default)]
    masterlists: Vec<String>,
}

/// The circuits to prove on the phone, in proving order, and the prover setup size they need.
#[derive(Deserialize)]
struct CircuitPlan {
    srs_size: u32,
    list: Vec<PlannedCircuit>,
}

#[derive(Deserialize)]
struct PlannedCircuit {
    name: String,
    url: String,
    size: u32,
}

#[derive(Deserialize)]
struct Disclosure {
    name: String,
    inputs: Value,
    #[serde(rename = "committedInputs")]
    committed_inputs: Value,
}

/// A circuit file of the registry, as far as the flow reads it.
#[derive(Deserialize)]
struct PackagedCircuit {
    vkey: String,
    vkey_hash: Option<String>,
}

/// One finished proof.
struct Proof {
    circuit_name: String,
    /// The public inputs, then the proof: hex.
    proof: String,
    vkey: Vec<u8>,
    vkey_hash: Option<String>,
    /// What the proof shows, under the name the verifier reads. A chip's and an Aadhaar's base proofs have none.
    committed_inputs: Option<Value>,
}

impl Proof {
    /// The proof as the server SDK's `verify()` and our checker read it.
    fn to_json(&self, version: &str) -> Value {
        let mut result = json!({ "proof": self.proof, "name": self.circuit_name, "version": version });
        if let Some(vkey_hash) = self.vkey_hash.as_ref().filter(|hash| !hash.is_empty()) {
            result["vkeyHash"] = json!(vkey_hash);
        }
        if let Some(committed_inputs) = &self.committed_inputs {
            result["committedInputs"] = committed_inputs.clone();
        }
        result
    }
}

/// Downloads the files `prove` needs for any ID. It does not load the setup file into the prover yet, to save memory
/// during the camera scans. `prove` tries a failed download again and reports the error.
pub(crate) async fn download_ahead(platform: &Platform, chain_id: u64, checks_sanctions: bool) {
    let registry_files = async {
        let roots = latest_roots(platform, chain_id).await?;
        certificates_and_manifest(platform, chain_id, &roots).await?;
        if checks_sanctions {
            platform.downloads.sanctions_tree_file(chain_id, &roots.sanctions).await?;
        }
        Ok::<_, ZkPassportError>(())
    };
    let _ = join(platform.downloads.srs_file(PROVER_SETUP_CIRCUIT_SIZE), registry_files).await;
}

pub(crate) fn check_requirements(request: &Request, id: &IdData) -> Result<(), ZkPassportError> {
    let document = Document::resolve(&id.source()).map_err(ZkPassportError::unsupported_id)?;
    match failing_check(&request.wire_query, &document.mrz, phone_time()) {
        Some(circuit) => Err(ZkPassportError::RequirementsNotMet { circuit: circuit.into() }),
        None => Ok(()),
    }
}

pub(crate) async fn prove(
    request: &Request,
    id: &IdData,
    face_scan: Option<&FaceScan>,
    progress: &dyn ProgressListener,
) -> Result<ProofResult, ZkPassportError> {
    let platform = &request.platform;
    if !request.accepted_id_types.contains(&id.id_type()) {
        return Err(ZkPassportError::IdNotAccepted {
            reason: format!("the request accepts only {:?}", request.accepted_id_types),
        });
    }
    if matches!(id, IdData::CameraRead { mrz, .. } if !names_accepted_countries(mrz)) {
        return Err(ZkPassportError::unsupported_id("an ID read by camera must name a listed issuer and nationality"));
    }
    check_requirements(request, id)?;
    let face_scan = match (request.needed_facematch(id), face_scan) {
        (Some(_), None) => return Err(ZkPassportError::invalid_request("this request needs a face scan for this ID")),
        (Some(_), face_scan) => face_scan,
        (None, _) => None,
    };
    let chain_id = request.registry_chain_id(id);
    let evm = request.mode.is_evm();

    progress.on_progress(ProofProgress::GettingReady);
    let roots = latest_roots(platform, chain_id).await?;
    let (certificates, manifest) = certificates_and_manifest(platform, chain_id, &roots).await?;

    progress.on_progress(ProofProgress::CheckingId);
    // One salt for all proofs, so that each proof's commitment matches the next proof's
    let salts = InputGenSalts::from_master(random_salt());
    // An on-chain verifier rejects a proof time ahead of its block time, and a phone's clock can run ahead
    let block_time = if evm { ethereum_block_time(platform).await } else { None };
    let proof_time = block_time.unwrap_or_else(phone_time);
    let no_nullifier_secret = BigUint::from(0u8);
    // An ID read by camera has one base proof, of the phone's attestation, whose circuit depends on the phone
    let attested_id = match id {
        IdData::CameraRead { mrz, portrait } => {
            let face_scan = face_scan.ok_or_else(|| ZkPassportError::invalid_request("this ID needs a face scan"))?;
            let circuit = facematch::attested_id_circuit(mrz, portrait, face_scan, &salts.disclosure)
                .map_err(ZkPassportError::invalid_request)?;
            Some(circuit)
        }
        IdData::Chip { .. } | IdData::Aadhaar { .. } => None,
    };
    let hide_unique_identifier = request.unique_identifier_type == UniqueIdentifierType::None;
    let attested_id_circuit = attested_id.as_ref().map(|circuit| circuit.name.clone());
    let inputs_request = InputsRequest {
        id: id.source(),
        certificates: Some(&certificates.certificates),
        certs_meta: &PackagedCertsMeta {
            version: certificates.version,
            root: &certificates.root,
            timestamp: certificates.timestamp,
            revocations: &certificates.revocations,
            masterlists: &certificates.masterlists,
        },
        csca: None,
        cert_leaves: None,
        query: &request.wire_query,
        evm,
        attested_id_circuit: attested_id_circuit.as_deref(),
        nullifier_secret: no_nullifier_secret.clone(),
        oprf_proof: None,
        hide_nullifier: hide_unique_identifier,
        service_scope: &request.domain,
        service_subscope: &request.scope,
        current_date_timestamp: proof_time,
        manifest: Some(&manifest),
        chain_id,
    };
    let inputs = generate_inputs(&inputs_request, &salts).map_err(ZkPassportError::unsupported_id)?;
    let plan = CircuitPlan::deserialize(&inputs["circuits"]).map_err(ZkPassportError::registry)?;
    let disclosures = Vec::<Disclosure>::deserialize(&inputs["disclosures"]).map_err(ZkPassportError::registry)?;

    // The plan lists the base circuits first, then one per disclosure
    let without_committed_inputs = |names: &[&str]| names.iter().map(|name| (inputs[*name].clone(), None)).collect();
    let base_inputs: Vec<(Value, Option<Value>)> = match id {
        IdData::Chip { .. } => without_committed_inputs(&["dsc", "id_data", "integrity"]),
        IdData::Aadhaar { .. } => without_committed_inputs(&["aadhaar_id"]),
        IdData::CameraRead { .. } => {
            let attested_id = attested_id.expect("built above for an ID read by camera");
            let name = attested_id.committed_name;
            vec![(attested_id.inputs, Some(json!({ name: attested_id.committed_inputs })))]
        }
    };
    let (base_circuits, disclosure_circuits) = plan.list.split_at(base_inputs.len());

    progress.on_progress(ProofProgress::Downloading);
    try_join(
        try_join_all(plan.list.iter().map(|circuit| platform.downloads.registry_file(&circuit.url))),
        platform.set_up_prover(plan.srs_size),
    )
    .await?;

    let mut proofs = Vec::new();
    let total = plan.list.len() as u32;
    for ((circuit, (inputs, committed_inputs)), number) in base_circuits.iter().zip(base_inputs).zip(1..) {
        progress.on_progress(ProofProgress::Proving { number, total });
        proofs.push(prove_on_phone(platform, circuit, &inputs, committed_inputs, Rejection::OfTheId).await?);
    }

    let document = Document::resolve(&id.source()).map_err(ZkPassportError::unsupported_id)?;
    // A salted unique identifier is asked for with a face match only
    let salt_secret = match face_scan.filter(|_| request.unique_identifier_type == UniqueIdentifierType::Salted) {
        Some(face_scan) => {
            progress.on_progress(ProofProgress::MatchingFace);
            let id_proofs =
                IdProofs { document: &document, salts: &salts.disclosure, base_proofs: &proofs, proof_time };
            Some(salt_secret(platform, &manifest, chain_id, face_scan, id_proofs).await?)
        }
        None => None,
    };
    let (nullifier_secret, oprf_proof) = match salt_secret {
        Some(SaltSecret { value, oprf_proof }) => (value, Some(oprf_proof)),
        None => (no_nullifier_secret.clone(), None),
    };
    let disclosures = if oprf_proof.is_some() {
        let salted_request =
            InputsRequest { nullifier_secret: nullifier_secret.clone(), oprf_proof: oprf_proof.clone(), ..inputs_request };
        let salted_inputs = generate_inputs(&salted_request, &salts).map_err(ZkPassportError::unsupported_id)?;
        Vec::<Disclosure>::deserialize(&salted_inputs["disclosures"]).map_err(ZkPassportError::registry)?
    } else {
        disclosures
    };
    for (circuit, disclosure) in disclosure_circuits.iter().zip(disclosures) {
        progress.on_progress(ProofProgress::Proving { number: proofs.len() as u32 + 1, total });
        let name = disclosure.name;
        let committed_inputs = Some(json!({ name: disclosure.committed_inputs }));
        let proof = prove_on_phone(platform, circuit, &disclosure.inputs, committed_inputs, Rejection::OfTheRequest);
        proofs.push(proof.await?);
    }

    let service_scope = scope_hash(&request.domain);
    let service_subscope = scope_hash(&request.scope);
    let circuit_variant = |name: &str| if evm { format!("{name}_evm") } else { name.to_string() };

    if let Some(sanctions) = request.wire_query.get("sanctions") {
        progress.on_progress(ProofProgress::CheckingSanctions);
        let is_strict = sanctions["strict"] == true;
        let circuit = manifest_circuit(&manifest, chain_id, circuit_variant("exclusion_check_sanctions"))?;
        // The list (about 36 MB) is freed before the proof needs the memory
        let sanctions_inputs = {
            let tree: Vec<Vec<String>> =
                serde_json::from_slice(&platform.downloads.sanctions_tree(chain_id, &roots.sanctions).await?)
                    .map_err(ZkPassportError::registry)?;
            get_sanctions_circuit_inputs(
                &document.disclosure_input(hide_unique_identifier),
                &tree,
                is_strict,
                &salts.disclosure,
                &nullifier_secret,
                &service_scope,
                &service_subscope,
                proof_time,
                oprf_proof,
                Some(&roots.sanctions),
            )
            .map_err(|reason| match reason.as_str() {
                HOLDER_IS_LISTED => ZkPassportError::RequirementsNotMet { circuit: circuit.name.clone() },
                _ => ZkPassportError::registry(reason),
            })?
        };
        let circuit_name = &circuit.name;
        let committed_inputs = json!({ circuit_name: { "rootHash": sanctions_inputs["root"], "isStrict": is_strict } });
        let proof =
            prove_on_phone(platform, &circuit, &sanctions_inputs, Some(committed_inputs), Rejection::OfTheRequest)
                .await?;
        proofs.push(proof);
    }

    if let Some(face_scan) = face_scan.filter(|_| request.proves_facematch(id)) {
        progress.on_progress(ProofProgress::MatchingFace);
        let facematch = facematch::circuit(
            face_scan,
            &facematch::ProofContext {
                disclosure_input: &document.disclosure_input(false),
                salts: &salts.disclosure,
                nullifier_secret: &no_nullifier_secret,
                service_scope: &service_scope,
                service_subscope: &service_subscope,
                proof_time,
            },
        )
        .map_err(ZkPassportError::invalid_request)?;
        // The circuit is too big for a phone, so our cloud prover makes this proof
        let circuit = manifest_circuit(&manifest, chain_id, circuit_variant(&facematch.name))?;
        let job = CloudJob {
            circuit_name: &circuit.name,
            circuit_url: &circuit.url,
            circuit_registry_root: &manifest.root,
            inputs: &facematch.inputs,
            recursive: request.mode.is_compressed(),
            evm: false,
        };
        let mut proof = prove_in_cloud(platform, job).await?;
        // The verifier reads these under a fixed name, not under the circuit's
        let committed_name = circuit_variant(facematch.committed_name);
        proof.committed_inputs = Some(json!({ committed_name: facematch.committed_inputs }));
        proofs.push(proof);
    }

    if request.mode.is_compressed() {
        progress.on_progress(ProofProgress::FinishingUp);
        let subproofs: Vec<Subproof> = proofs
            .iter()
            .map(|proof| Subproof { name: &proof.circuit_name, proof: &proof.proof, vkey: &proof.vkey })
            .collect();
        let outer = match id {
            IdData::CameraRead { .. } => {
                build_attested_outer_request(&subproofs, &manifest, evm, chain_id, &roots.certificates)
            }
            IdData::Chip { .. } | IdData::Aadhaar { .. } => build_outer_request(&subproofs, &manifest, evm, chain_id),
        }
        .map_err(ZkPassportError::registry)?;
        let job = CloudJob {
            circuit_name: &outer.circuit_name,
            circuit_url: &outer.outer_circuit_url,
            circuit_registry_root: &outer.circuit_registry_root,
            inputs: &outer.inputs,
            recursive: !evm,
            evm,
        };
        let mut outer_proof = prove_in_cloud(platform, job).await?;
        let all_committed_inputs: Map<String, Value> = proofs
            .into_iter()
            .filter_map(|proof| match proof.committed_inputs {
                Some(Value::Object(by_name)) => Some(by_name),
                _ => None,
            })
            .flatten()
            .collect();
        outer_proof.committed_inputs = Some(Value::Object(all_committed_inputs));
        proofs = vec![outer_proof];
    }

    let proofs: Vec<Value> = proofs.iter().map(|proof| proof.to_json(&manifest.version)).collect();
    Ok(ProofResult { json: json!({ "proofs": proofs, "queryResult": inputs["query_result"] }).to_string() })
}

/// What ties the face match and `oprf_auth` proofs to the ID's base proofs.
struct IdProofs<'a> {
    document: &'a Document,
    salts: &'a IntegrityToDisclosureSalts,
    base_proofs: &'a [Proof],
    proof_time: u64,
}

/// Asks TACEO's OPRF nodes for the secret that salts the unique identifier. As in the ZKPassport app, the face match
/// proof they get names no service: they cannot check one, and it would tell them which service the user uses.
async fn salt_secret(
    platform: &Platform,
    manifest: &CircuitManifest,
    chain_id: u64,
    face_scan: &FaceScan,
    id_proofs: IdProofs<'_>,
) -> Result<SaltSecret, ZkPassportError> {
    let zero = BigUint::from(0u8);
    let facematch = facematch::circuit(
        face_scan,
        &facematch::ProofContext {
            disclosure_input: &id_proofs.document.disclosure_input(false),
            salts: id_proofs.salts,
            nullifier_secret: &zero,
            service_scope: &zero,
            service_subscope: &zero,
            proof_time: id_proofs.proof_time,
        },
    )
    .map_err(ZkPassportError::invalid_request)?;
    let circuit = manifest_circuit(manifest, chain_id, facematch.name.to_string())?;
    let job = CloudJob {
        circuit_name: &circuit.name,
        circuit_url: &circuit.url,
        circuit_registry_root: &manifest.root,
        inputs: &facematch.inputs,
        recursive: false,
        evm: false,
    };
    let mut facematch_proof = prove_in_cloud(platform, job).await?;
    let committed_name = facematch.committed_name;
    facematch_proof.committed_inputs = Some(json!({ committed_name: facematch.committed_inputs }));

    let blinding_factor = oprf::random_blinding_factor();
    let (oprf_auth_inputs, private_nullifier) = get_oprf_auth_circuit_inputs(
        &id_proofs.document.disclosure_input(false),
        id_proofs.salts,
        &oprf::beta(&blinding_factor),
    )
    .map_err(ZkPassportError::unsupported_id)?;
    let oprf_auth_circuit = manifest_circuit(manifest, chain_id, "oprf_auth".into())?;
    platform.set_up_prover(oprf_auth_circuit.size).await?;
    let oprf_auth_proof =
        prove_on_phone(platform, &oprf_auth_circuit, &oprf_auth_inputs, None, Rejection::OfTheId).await?;

    let auth_proofs = id_proofs.base_proofs.iter().chain([&facematch_proof, &oprf_auth_proof]);
    let auth_proofs = auth_proofs.map(|proof| proof.to_json(&manifest.version)).collect();
    oprf::salt_secret(platform.downloads.http_client(), &private_nullifier, blinding_factor, auth_proofs).await
}

fn manifest_circuit(
    manifest: &CircuitManifest,
    chain_id: u64,
    name: String,
) -> Result<PlannedCircuit, ZkPassportError> {
    let entry =
        manifest.circuits.get(&name).ok_or_else(|| ZkPassportError::registry(format!("the manifest has no {name}")))?;
    let url = packaged_circuit_url(chain_id, &entry.hash).map_err(ZkPassportError::registry)?;
    Ok(PlannedCircuit { url, size: entry.size as u32, name })
}

pub(crate) async fn latest_roots(platform: &Platform, chain_id: u64) -> Result<LatestRoots, ZkPassportError> {
    let mut replies: Vec<String> = Vec::new();
    loop {
        let replies_so_far: Vec<&str> = replies.iter().map(String::as_str).collect();
        match latest_roots_step(chain_id, &replies_so_far).map_err(ZkPassportError::registry)? {
            LatestRootsStep::Roots(roots) => return Ok(roots),
            LatestRootsStep::Request(request) => {
                let rpc_call = post_json(request.url.to_string(), request.body.into_bytes(), RPC_TIMEOUT_SECONDS);
                let reply = platform.downloads.body(rpc_call).await?;
                replies.push(String::from_utf8_lossy(&reply).into_owned());
            }
        }
    }
}

/// The time of Ethereum's latest block, whatever chain the request is for.
async fn ethereum_block_time(platform: &Platform) -> Option<u64> {
    // getCurrentBlockTimestamp of the Multicall contract
    const CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0xcA11bde05977b3631167028862bE2a173976CA11","data":"0x0f28c97d"},"latest"]}"#;
    let rpc_url = Network::of_chain(ETHEREUM).ok()?.rpc_url;
    let rpc_call = post_json(rpc_url.to_string(), CALL.as_bytes().to_vec(), RPC_TIMEOUT_SECONDS);
    let reply: Value = serde_json::from_slice(&platform.downloads.body(rpc_call).await.ok()?).ok()?;
    u64::from_str_radix(reply["result"].as_str()?.strip_prefix("0x")?, 16).ok()
}

pub(crate) fn phone_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since_epoch| since_epoch.as_secs())
}

/// 31 bytes, so that the salt fits a BN254 field element.
fn random_salt() -> BigUint {
    let mut bytes = [0u8; 31];
    getrandom::getrandom(&mut bytes).expect("the system has a random source");
    BigUint::from_bytes_be(&bytes)
}

async fn certificates_and_manifest(
    platform: &Platform,
    chain_id: u64,
    roots: &LatestRoots,
) -> Result<(CertificatesFile, CircuitManifest), ZkPassportError> {
    let certificates_url = certificates_url(chain_id, &roots.certificates).map_err(ZkPassportError::registry)?;
    let (certificates_file, manifest) = try_join(
        platform.downloads.registry_file(&certificates_url),
        circuit_manifest(platform, chain_id, &roots.circuits),
    )
    .await?;
    let certificates = serde_json::from_slice(&certificates_file).map_err(ZkPassportError::registry)?;
    Ok((certificates, manifest))
}

/// The manifest of the newest circuit release when the SDK can use that release, else of the
/// release the SDK is built for. Only a patch release (same major and minor version) keeps the
/// circuits compatible.
async fn circuit_manifest(
    platform: &Platform,
    chain_id: u64,
    newest_circuits_root: &str,
) -> Result<CircuitManifest, ZkPassportError> {
    let read = |file: &[u8]| serde_json::from_slice::<CircuitManifest>(file).map_err(ZkPassportError::registry);
    let built_for_minor = CIRCUIT_VERSION.rsplit_once('.').map_or(CIRCUIT_VERSION, |(minor, _)| minor);
    let newest_url = manifest_url_by_root(chain_id, newest_circuits_root).map_err(ZkPassportError::registry)?;
    let newest = platform.downloads.registry_file(&newest_url).await;
    if let Ok(newest) = newest.and_then(|file| read(&file)) {
        let is_patch_release = newest.version.strip_prefix(built_for_minor).is_some_and(|patch| patch.starts_with('.'));
        if is_patch_release {
            return Ok(newest);
        }
    }
    let built_for_url = manifest_url_by_version(chain_id, CIRCUIT_VERSION).map_err(ZkPassportError::registry)?;
    read(&platform.downloads.registry_file(&built_for_url).await?)
}

/// What it means when a circuit refuses its inputs.
#[derive(Clone, Copy)]
enum Rejection {
    /// A base circuit: the ID's data does not hold.
    OfTheId,
    /// The ID does not meet what the request asks.
    OfTheRequest,
}

async fn prove_on_phone(
    platform: &Platform,
    circuit: &PlannedCircuit,
    inputs: &Value,
    committed_inputs: Option<Value>,
    rejection: Rejection,
) -> Result<Proof, ZkPassportError> {
    let packaged_circuit = platform.downloads.registry_file(&circuit.url).await?;
    let PackagedCircuit { vkey, vkey_hash } =
        serde_json::from_slice(&packaged_circuit).map_err(ZkPassportError::registry)?;
    let vkey = base64::engine::general_purpose::STANDARD.decode(vkey).map_err(ZkPassportError::registry)?;
    let proof = platform
        .prover
        .prove(CircuitToProve {
            name: circuit.name.clone(),
            packaged_circuit: packaged_circuit.to_vec(),
            size: circuit.size,
            inputs_json: inputs.to_string(),
            vkey: vkey.clone(),
        })
        .await
        .map_err(|error| match (error, rejection) {
            (ProverError::InputsRejected { .. }, Rejection::OfTheId) => {
                ZkPassportError::unsupported_id(format!("{} rejected the ID's data", circuit.name))
            }
            (ProverError::InputsRejected { .. }, Rejection::OfTheRequest) => {
                ZkPassportError::RequirementsNotMet { circuit: circuit.name.clone() }
            }
            (ProverError::Failed { reason }, _) => {
                ZkPassportError::Prover { reason: format!("{}: {reason}", circuit.name) }
            }
        })?;
    // The first 4 bytes hold the number of public inputs, which the verifier does not read
    let proof = proof.get(4..).ok_or_else(|| ZkPassportError::Prover {
        reason: format!("{}: the proof is too short", circuit.name),
    })?;
    Ok(Proof { circuit_name: circuit.name.clone(), proof: hex::encode(proof), vkey, vkey_hash, committed_inputs })
}

struct CloudJob<'a> {
    circuit_name: &'a str,
    circuit_url: &'a str,
    circuit_registry_root: &'a str,
    inputs: &'a Value,
    /// A proof that another proof can check.
    recursive: bool,
    /// A proof that a contract on an EVM chain can check.
    evm: bool,
}

async fn prove_in_cloud(platform: &Platform, job: CloudJob<'_>) -> Result<Proof, ZkPassportError> {
    #[derive(Deserialize)]
    struct CloudCircuit {
        bb_version: Value,
        bytecode: Value,
        abi: Value,
        hash: Value,
        vkey: String,
        vkey_hash: Option<String>,
    }
    #[derive(Deserialize)]
    struct CloudProof {
        proof: String,
        public_inputs: String,
    }

    let packaged_circuit = platform.downloads.registry_file(job.circuit_url).await?;
    let circuit: CloudCircuit = serde_json::from_slice(&packaged_circuit).map_err(ZkPassportError::registry)?;
    let body = json!({
        "bb_version": circuit.bb_version,
        "inputs": job.inputs,
        "vkey": circuit.vkey,
        "circuit_root": job.circuit_registry_root,
        "circuit_name": job.circuit_name,
        "recursive": job.recursive,
        "evm": job.evm,
        "disable_zk": job.evm,
        "circuit": { "bytecode": circuit.bytecode, "abi": circuit.abi, "hash": circuit.hash },
    });
    // A long upload is what a weak connection drops, so the body is sent compressed (zlib)
    let compressed_body = miniz_oxide::deflate::compress_to_vec_zlib(body.to_string().as_bytes(), 6);
    let mut upload = post_json(CLOUD_PROVER_URL.to_string(), compressed_body, CLOUD_PROVER_TIMEOUT_SECONDS);
    upload.headers.insert("Content-Encoding".into(), "deflate".into());
    let response = platform.downloads.send(upload).await?;
    if response.status != 200 {
        let message: String = String::from_utf8_lossy(&response.body).chars().take(400).collect();
        return Err(ZkPassportError::CloudProver { reason: format!("status {}: {message}", response.status) });
    }
    let CloudProof { proof, public_inputs } = serde_json::from_slice(&response.body)
        .map_err(|error| ZkPassportError::CloudProver { reason: format!("unexpected reply: {error}") })?;
    let without_prefix = |hex: &str| hex.strip_prefix("0x").unwrap_or(hex).to_string();
    Ok(Proof {
        circuit_name: job.circuit_name.to_string(),
        proof: without_prefix(&public_inputs) + &without_prefix(&proof),
        vkey: base64::engine::general_purpose::STANDARD.decode(circuit.vkey).map_err(ZkPassportError::registry)?,
        vkey_hash: circuit.vkey_hash,
        committed_inputs: None,
    })
}
