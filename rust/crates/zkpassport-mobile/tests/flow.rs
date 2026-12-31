//! The proof flow as Swift and Kotlin call it, on a fake phone: its HTTP client serves recorded
//! registry files, and its prover returns a proof of the right shape.

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use ark_serde_compat::babyjubjub;
use base64::Engine;
use futures_util::future::join;
use futures_util::FutureExt;
use num_bigint::BigUint;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use taceo_oprf_core::ddlog_equality::shamir::{DLogCommitmentsShamir, DLogSessionShamir, DLogShareShamir};
use taceo_oprf_core::oprf::client::{blind_query, finalize_query};
use taceo_oprf_core::oprf::{BlindedOprfResponse, BlindingFactor};
use taceo_oprf_core::shamir::single_lagrange_from_coeff;
use uuid::Uuid;
use zkpassport_mobile::{
    AgeBounds, AllowedVerificationMethod, CircuitToProve, Countries, FaceScan, FacematchMode, HttpClient, HttpError,
    HttpRequest, HttpResponse, IdData, IdType, ProgressListener, ProofMode, ProofProgress, Prover, ProverError,
    Query, Request, Service, UniqueIdentifierType, WebSocketConnection, ZkPassport, ZkPassportError,
};

const ETHEREUM_BLOCK_TIME: u64 = 1_790_000_000;
const CIRCUIT_VKEY: [u8; 64] = [7; 64];
const CIRCUIT_VKEY_HASH: &str = "0x1234";
const PROOF_FROM_PROVER: [u8; 384] = [0x11; 384];
const SRS_FILE_NAME: &str = "srs_g1_1048577.dat";
const SRS_FILE_LENGTH: u64 = 1_048_577 * 64;
const CHIP_BASE_CIRCUITS: [&str; 3] = [
    "sig_check_dsc_tbs_700_rsa_pkcs_2048_sha256",
    "sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256",
    "data_check_integrity_sa_sha256_dg_sha256",
];

fn fixture(path: &str) -> Value {
    let path = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn from_base64(text: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(text.as_str().unwrap()).unwrap()
}

fn manifest() -> Value {
    fixture("tests/fixtures/manifest-0.23.0.json")
}

fn sanctions_tree() -> Value {
    fixture("../zkpassport-core/tests/fixtures/sanctions-oracle.json")
}

fn test_passport() -> IdData {
    let vectors = fixture("../../vectors/vectors.json");
    let dg1 = vectors["idData"][0]["dg1"].as_array().unwrap().iter().map(|byte| byte.as_u64().unwrap() as u8);
    IdData::Chip { sod: from_base64(&vectors["sod"][0]["sod_base64"]), dg1: dg1.collect(), is_test_document: false }
}

fn test_aadhaar() -> (IdData, Value) {
    let case = fixture("../../vectors/aadhaar.json")["cases"][0].clone();
    let id = IdData::Aadhaar {
        signed_data: from_base64(&case["signed_data"]),
        signature: from_base64(&case["signature"]),
    };
    (id, case["certs"].clone())
}

fn app_attest_face_scan() -> FaceScan {
    let recorded = fixture("../zkpassport-core/tests/fixtures/facematch-attestation.json");
    FaceScan::AppAttest {
        attestation: from_base64(&recorded["attestation"]),
        client_data: from_base64(&recorded["client_data"]),
    }
}

fn age_18_or_older() -> Query {
    Query { age: Some(AgeBounds { min: Some(18), max: None }), ..Default::default() }
}

/// The registry, the RPC node, the cloud prover and TACEO's OPRF nodes.
struct FakeServers {
    certificates: Value,
    newest_circuit_version: Option<&'static str>,
    loses_every_connection: bool,
    requests: Mutex<Vec<HttpRequest>>,
    oprf_nodes: Arc<FakeOprfNodes>,
}

impl FakeServers {
    fn body(&self, request: &HttpRequest) -> Option<Vec<u8>> {
        let url = request.url.as_str();
        let json = if url.contains("alchemy.com") {
            let asks_block_time = String::from_utf8_lossy(request.body.as_ref()?).contains("0x0f28c97d");
            if asks_block_time {
                json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{ETHEREUM_BLOCK_TIME:064x}") })
            } else {
                json!([
                    { "id": 1, "result": format!("0x{}", "1".repeat(64)) },
                    { "id": 2, "result": manifest()["root"] },
                    { "id": 3, "result": sanctions_tree()["root"] },
                ])
            }
        } else if url.contains("certificates.zkpassport.id") {
            self.certificates.clone()
        } else if url.contains("/by-root/") {
            let mut newest_manifest = manifest();
            newest_manifest["version"] = json!(self.newest_circuit_version?);
            newest_manifest
        } else if url.contains("/by-version/0.23.0/") {
            manifest()
        } else if url.contains("/by-hash/") {
            json!({
                "vkey": base64::engine::general_purpose::STANDARD.encode(CIRCUIT_VKEY),
                "vkey_hash": CIRCUIT_VKEY_HASH,
                "bytecode": "bytecode", "abi": {}, "hash": "1", "bb_version": "1.0.0",
            })
        } else if url.contains("crs.aztec.network") {
            let last_byte: usize = request.headers["Range"].strip_prefix("bytes=0-")?.parse().ok()?;
            return Some(vec![0; last_byte + 1]);
        } else if url.contains("sanctions.zkpassport.id") {
            sanctions_tree()["serialized_tree"].clone()
        } else if url.contains("dashboard-api.zkpassport.id") {
            json!({
                "project": { "domain": "client.example" },
                "policies": [{ "id": "signup", "purpose": "Open an account", "query": { "age": { "gte": 18 } } }],
            })
        } else if url.contains("cloud-prover.zkpassport.id") {
            json!({ "proof": format!("0x{}", "ab".repeat(64)), "public_inputs": format!("0x{}", "cd".repeat(256)) })
        } else {
            return None;
        };
        Some(json.to_string().into_bytes())
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeServers {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.requests.lock().unwrap().push(request.clone());
        if self.loses_every_connection {
            return Err(HttpError::ConnectionLost);
        }
        Ok(match self.body(&request) {
            Some(body) => HttpResponse { status: 200, body },
            None => HttpResponse { status: 404, body: vec![] },
        })
    }

    async fn download(&self, request: HttpRequest, path: String) -> Result<u16, HttpError> {
        let response = self.send(request).await?;
        let_other_work_run().await;
        std::fs::write(path, response.body).unwrap();
        Ok(response.status)
    }

    fn open_web_socket(&self, url: String) -> Arc<dyn WebSocketConnection> {
        let party_id = url.strip_prefix("wss://eu.node").and_then(|rest| rest[..1].parse().ok()).unwrap();
        let nodes = self.oprf_nodes.clone();
        Arc::new(FakeOprfNode { nodes, url, party_id, session: Mutex::default(), answer: Mutex::default() })
    }
}

async fn let_other_work_run() {
    let mut has_waited = false;
    std::future::poll_fn(|context| {
        if has_waited {
            return Poll::Ready(());
        }
        has_waited = true;
        context.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// TACEO's three OPRF nodes. Each holds a share of one key, and any two shares make it.
struct FakeOprfNodes {
    key: Fr,
    /// As for an app the nodes' checker does not accept.
    refuse_the_proofs: bool,
    never_answer: bool,
    /// The first message each node got, with the node's address.
    requests: Mutex<Vec<(String, Value)>>,
    disconnects: Mutex<usize>,
}

impl Default for FakeOprfNodes {
    fn default() -> Self {
        Self {
            key: Fr::from(1234u64),
            refuse_the_proofs: false,
            never_answer: false,
            requests: Mutex::default(),
            disconnects: Mutex::default(),
        }
    }
}

impl FakeOprfNodes {
    fn public_key(&self) -> EdwardsAffine {
        (EdwardsAffine::generator() * self.key).into_affine()
    }

    /// The point at x = party id + 1 on the line key + 5x.
    fn share(&self, party_id: u16) -> DLogShareShamir {
        DLogShareShamir::from(self.key + Fr::from(5u64) * Fr::from(party_id + 1))
    }

    /// The secret as one party with the whole key would compute it.
    fn secret(&self, private_nullifier: &str, beta: &str) -> String {
        let field = |hex: &str| BigUint::parse_bytes(hex.trim_start_matches("0x").as_bytes(), 16).unwrap();
        let query = Fq::from(field(private_nullifier));
        let blinding_factor = BlindingFactor::from_scalar(Fr::from(field(beta))).unwrap();
        let blinded_query = blind_query(query, blinding_factor).blinded_query();
        let response = BlindedOprfResponse::new((blinded_query * self.key).into_affine());
        let secret = finalize_query(query, &response, &blinding_factor.prepare(), Fq::from(1_330_664_006u64));
        format!("0x{:x}", BigUint::from(secret.into_bigint()))
    }
}

/// One node's side: commitments for the blinded query, then its share of the proof for the challenge.
struct FakeOprfNode {
    nodes: Arc<FakeOprfNodes>,
    url: String,
    party_id: u16,
    session: Mutex<Option<(Uuid, DLogSessionShamir)>>,
    answer: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl WebSocketConnection for FakeOprfNode {
    async fn send(&self, text: String) -> Result<(), HttpError> {
        let message: Value = serde_json::from_str(&text).unwrap();
        let session = self.session.lock().unwrap().take();
        let answer = match session {
            None => {
                let blinded_query = babyjubjub::deserialize_affine(message["blinded_query"].clone()).unwrap();
                let request_id = message["request_id"].as_str().unwrap().parse().unwrap();
                let (session, commitments) = DLogSessionShamir::partial_commitments(
                    blinded_query,
                    self.nodes.share(self.party_id),
                    &mut rand::rngs::OsRng,
                );
                *self.session.lock().unwrap() = Some((request_id, session));
                self.nodes.requests.lock().unwrap().push((self.url.clone(), message));
                let public_key = babyjubjub::serialize_affine(&self.nodes.public_key(), serde_json::value::Serializer);
                json!({
                    "commitments": commitments,
                    "party_id": self.party_id,
                    "oprf_pub_key_with_epoch": { "key": public_key.unwrap(), "epoch": 0 },
                })
            }
            Some((request_id, session)) => {
                let challenge: DLogCommitmentsShamir = serde_json::from_value(message).unwrap();
                let lagrange = single_lagrange_from_coeff(self.party_id + 1, challenge.get_contributing_parties());
                let share = self.nodes.share(self.party_id);
                json!(session.challenge(request_id, share, self.nodes.public_key(), challenge, lagrange))
            }
        };
        *self.answer.lock().unwrap() = Some(answer.to_string());
        Ok(())
    }

    async fn receive(&self) -> Result<String, HttpError> {
        if self.nodes.refuse_the_proofs {
            return Err(HttpError::Closed { code: 4501, reason: "Proof verification failed".into() });
        }
        if self.nodes.never_answer {
            std::future::pending::<()>().await;
        }
        Ok(self.answer.lock().unwrap().take().unwrap())
    }

    fn disconnect(&self) {
        *self.nodes.disconnects.lock().unwrap() += 1;
    }
}

#[derive(Default)]
struct FakeProver {
    rejects_inputs_of: Option<&'static str>,
    never_finishes: Option<&'static str>,
    set_ups: Mutex<Vec<(String, u32)>>,
    proved: Mutex<Vec<(String, Value)>>,
}

#[async_trait::async_trait]
impl Prover for FakeProver {
    async fn set_up(&self, srs_path: String, circuit_size: u32) -> Result<(), ProverError> {
        self.set_ups.lock().unwrap().push((srs_path, circuit_size));
        Ok(())
    }

    async fn prove(&self, circuit: CircuitToProve) -> Result<Vec<u8>, ProverError> {
        if self.rejects_inputs_of == Some(circuit.name.as_str()) {
            return Err(ProverError::InputsRejected { reason: "cannot satisfy constraint".into() });
        }
        if self.never_finishes == Some(circuit.name.as_str()) {
            std::future::pending::<()>().await;
        }
        assert_eq!(circuit.vkey, CIRCUIT_VKEY);
        self.proved.lock().unwrap().push((circuit.name, serde_json::from_str(&circuit.inputs_json).unwrap()));
        let public_input_count = [0, 0, 0, 8];
        Ok([&public_input_count[..], &PROOF_FROM_PROVER].concat())
    }
}

#[derive(Default)]
struct Steps(Mutex<Vec<ProofProgress>>);

impl ProgressListener for Steps {
    fn on_progress(&self, progress: ProofProgress) {
        self.0.lock().unwrap().push(progress);
    }
}

#[derive(Default)]
struct Setup {
    /// No prover setup file on the phone yet.
    first_run: bool,
    certificates: Option<Value>,
    newest_circuit_version: Option<&'static str>,
    loses_every_connection: bool,
    prover_rejects_inputs_of: Option<&'static str>,
    prover_never_finishes: Option<&'static str>,
    oprf_nodes_refuse_the_proofs: bool,
    oprf_nodes_never_answer: bool,
}

struct Phone {
    servers: Arc<FakeServers>,
    prover: Arc<FakeProver>,
    steps: Arc<Steps>,
    cache_folder: tempfile::TempDir,
    zk_passport: ZkPassport,
}

impl Phone {
    fn new(setup: Setup) -> Self {
        let servers = Arc::new(FakeServers {
            certificates: setup
                .certificates
                .unwrap_or_else(|| fixture("../../../packages/zkpassport-utils/tests/fixtures/root-certs-v1.json")),
            newest_circuit_version: setup.newest_circuit_version,
            loses_every_connection: setup.loses_every_connection,
            requests: Mutex::default(),
            oprf_nodes: Arc::new(FakeOprfNodes {
                refuse_the_proofs: setup.oprf_nodes_refuse_the_proofs,
                never_answer: setup.oprf_nodes_never_answer,
                ..FakeOprfNodes::default()
            }),
        });
        let prover = Arc::new(FakeProver {
            rejects_inputs_of: setup.prover_rejects_inputs_of,
            never_finishes: setup.prover_never_finishes,
            ..Default::default()
        });
        let cache_folder = tempfile::tempdir().unwrap();
        if !setup.first_run {
            let srs_file = std::fs::File::create(cache_folder.path().join(SRS_FILE_NAME)).unwrap();
            srs_file.set_len(SRS_FILE_LENGTH).unwrap();
        }
        let zk_passport = ZkPassport::new(
            "client.example".into(),
            servers.clone(),
            prover.clone(),
            cache_folder.path().to_string_lossy().into_owned(),
        );
        Phone { servers, prover, steps: Arc::default(), cache_folder, zk_passport }
    }

    fn request(&self, query: Query, mode: Option<ProofMode>) -> Arc<Request> {
        let service = Service {
            scope: "signup".into(),
            dev_mode: false,
            unique_identifier_type: UniqueIdentifierType::NonSalted,
            allowed_verification_methods: vec![],
            validity: None,
        };
        self.zk_passport.create_request(query, service, None, None, mode).unwrap()
    }

    /// The result as the client's server reads it.
    fn prove(&self, request: &Request, id: IdData, face_scan: Option<FaceScan>) -> Result<Value, ZkPassportError> {
        let result = futures_executor::block_on(request.prove(id, face_scan, self.steps.clone()))?;
        Ok(serde_json::from_str(&result.json).unwrap())
    }

    fn circuits_proved_on_phone(&self) -> Vec<String> {
        self.prover.proved.lock().unwrap().iter().map(|(name, _)| name.clone()).collect()
    }

    fn requests_to(&self, host: &str) -> Vec<HttpRequest> {
        self.servers.requests.lock().unwrap().iter().filter(|request| request.url.contains(host)).cloned().collect()
    }

    /// The request the cloud prover got, unpacked.
    fn cloud_prover_job(&self) -> Value {
        let uploads = self.requests_to("cloud-prover.zkpassport.id");
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0].headers["Content-Encoding"], "deflate");
        let body = miniz_oxide::inflate::decompress_to_vec_zlib(uploads[0].body.as_ref().unwrap()).unwrap();
        serde_json::from_slice(&body).unwrap()
    }
}

fn names(proofs: &Value) -> Vec<&str> {
    proofs.as_array().unwrap().iter().map(|proof| proof["name"].as_str().unwrap()).collect()
}

#[test]
fn fast_mode_proves_each_circuit_on_the_phone() {
    let phone = Phone::new(Setup { first_run: true, ..Default::default() });
    let request = phone.request(age_18_or_older(), None);
    let circuits = [&CHIP_BASE_CIRCUITS[..], &["compare_age"]].concat();

    let result = phone.prove(&request, test_passport(), None).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), circuits);
    assert_eq!(names(&result["proofs"]), circuits);
    assert_eq!(
        result["proofs"][3],
        json!({
            "name": "compare_age",
            "proof": hex::encode(PROOF_FROM_PROVER),
            "version": "0.23.0",
            "vkeyHash": CIRCUIT_VKEY_HASH,
            "committedInputs": { "compare_age": { "minAge": 18, "maxAge": 0 } },
        })
    );
    assert!(result["proofs"][0].get("committedInputs").is_none());
    assert_eq!(result["queryResult"], json!({ "age": { "gte": { "expected": 18, "result": true } } }));
    let mut steps = vec![ProofProgress::GettingReady, ProofProgress::CheckingId, ProofProgress::Downloading];
    steps.extend((1..=4).map(|number| ProofProgress::Proving { number, total: 4 }));
    assert_eq!(*phone.steps.0.lock().unwrap(), steps);

    let srs_path = phone.cache_folder.path().join(SRS_FILE_NAME);
    assert_eq!(std::fs::metadata(&srs_path).unwrap().len(), SRS_FILE_LENGTH);
    assert_eq!(*phone.prover.set_ups.lock().unwrap(), [(srs_path.to_string_lossy().into_owned(), 1 << 20)]);

    phone.prove(&request, test_passport(), None).unwrap();

    assert_eq!(phone.prover.set_ups.lock().unwrap().len(), 1, "the prover is set up once");
    assert_eq!(phone.requests_to("/by-hash/").len(), 4, "circuit files are downloaded once");
    assert_eq!(phone.requests_to("crs.aztec.network").len(), 1);
}

#[test]
fn files_downloaded_ahead_are_not_downloaded_again_for_the_proof() {
    let phone = Phone::new(Setup { first_run: true, ..Default::default() });
    let request = phone.request(Query { sanctions: true, ..Default::default() }, None);

    futures_executor::block_on(request.download_ahead());
    assert!(phone.prover.set_ups.lock().unwrap().is_empty(), "the setup file is not loaded into memory yet");
    phone.prove(&request, test_passport(), None).unwrap();

    for file in ["crs.aztec.network", "certificates.zkpassport.id", "/by-version/", "sanctions.zkpassport.id"] {
        assert_eq!(phone.requests_to(file).len(), 1, "{file}");
    }
}

#[test]
fn a_proof_waits_for_a_file_that_an_earlier_check_is_downloading() {
    let mut phone = Phone::new(Setup { first_run: true, ..Default::default() });
    let earlier_check = phone.request(age_18_or_older(), None);
    phone.zk_passport = ZkPassport::new(
        "client.example".into(),
        phone.servers.clone(),
        phone.prover.clone(),
        phone.cache_folder.path().to_string_lossy().into_owned(),
    );
    let new_check = phone.request(age_18_or_older(), None);

    let (_, result) = futures_executor::block_on(join(
        earlier_check.download_ahead(),
        new_check.prove(test_passport(), None, phone.steps.clone()),
    ));

    assert!(result.is_ok());
    assert_eq!(phone.requests_to("crs.aztec.network").len(), 1);
}

#[test]
fn compressed_evm_mode_gives_one_proof_from_the_cloud_prover() {
    let phone = Phone::new(Setup::default());
    let request = phone.request(age_18_or_older(), Some(ProofMode::CompressedEvm));

    let result = phone.prove(&request, test_passport(), None).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), [&CHIP_BASE_CIRCUITS[..], &["compare_age_evm"]].concat());
    let age_inputs = &phone.prover.proved.lock().unwrap()[3].1;
    assert_eq!(age_inputs["current_date"], ETHEREUM_BLOCK_TIME, "a contract rejects a proof time after its block time");
    let job = phone.cloud_prover_job();
    assert_eq!(job["circuit_name"], "outer_evm_count_4");
    assert_eq!(job["circuit_root"], manifest()["root"]);
    assert_eq!((&job["evm"], &job["disable_zk"], &job["recursive"]), (&json!(true), &json!(true), &json!(false)));
    assert_eq!(job["inputs"]["disclosure_proofs"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["proofs"],
        json!([{
            "name": "outer_evm_count_4",
            "proof": "cd".repeat(256) + &"ab".repeat(64),
            "version": "0.23.0",
            "vkeyHash": CIRCUIT_VKEY_HASH,
            "committedInputs": { "compare_age_evm": { "minAge": 18, "maxAge": 0 } },
        }])
    );
    assert_eq!(phone.steps.0.lock().unwrap().last(), Some(&ProofProgress::FinishingUp));
}

#[test]
fn sanctions_are_proved_on_the_phone_and_the_face_match_in_the_cloud() {
    let phone = Phone::new(Setup::default());
    let query = Query { sanctions: true, facematch: Some(FacematchMode::Regular), ..Default::default() };
    let request = phone.request(query, None);

    let result = phone.prove(&request, test_passport(), Some(app_attest_face_scan())).unwrap();

    let circuits_on_phone = [&CHIP_BASE_CIRCUITS[..], &["disclose_bytes", "exclusion_check_sanctions"]].concat();
    assert_eq!(phone.circuits_proved_on_phone(), circuits_on_phone);
    assert_eq!(names(&result["proofs"]), [&circuits_on_phone[..], &["facematch_ios"]].concat());
    assert_eq!(
        result["proofs"][4]["committedInputs"],
        json!({ "exclusion_check_sanctions": { "rootHash": sanctions_tree()["root"], "isStrict": true } })
    );
    let job = phone.cloud_prover_job();
    assert_eq!(job["circuit_name"], "facematch_ios");
    assert_eq!((&job["evm"], &job["disable_zk"], &job["recursive"]), (&json!(false), &json!(false), &json!(false)));
    let face_match = &result["proofs"][5]["committedInputs"]["facematch"];
    assert_eq!(face_match["mode"], "regular");
    assert_eq!(face_match["environment"], "development");
    assert_eq!(face_match["appIdHash"].as_str().unwrap().len(), 66);
    assert_eq!(result["queryResult"]["sanctions"], json!({ "passed": true, "isStrict": true }));
    assert_eq!(result["queryResult"]["facematch"], json!({ "mode": "regular", "passed": true }));
}

#[test]
fn an_aadhaar_is_proved_with_one_base_proof_and_always_a_face_match() {
    let (aadhaar, certificates) = test_aadhaar();
    let phone = Phone::new(Setup { certificates: Some(certificates), ..Default::default() });
    let request = phone.request(age_18_or_older(), None);
    let only_french = Query {
        nationality: Some(Countries { included: Some(vec!["FRA".into()]), ..Default::default() }),
        ..Default::default()
    };

    assert_eq!(request.facematch_mode(aadhaar.clone()), Some(FacematchMode::Strict));
    assert!(matches!(
        phone.prove(&request, aadhaar.clone(), None),
        Err(ZkPassportError::InvalidRequest { .. })
    ));
    assert!(matches!(
        phone.prove(&phone.request(only_french, None), aadhaar.clone(), Some(app_attest_face_scan())),
        Err(ZkPassportError::IdNotAccepted { .. })
    ));

    let result = phone.prove(&request, aadhaar, Some(app_attest_face_scan())).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), ["aadhaar_id", "compare_age"]);
    assert_eq!(names(&result["proofs"]), ["aadhaar_id", "compare_age", "facematch_ios"]);
}

#[test]
fn a_policy_request_proves_the_dashboard_policy_under_its_id() {
    let phone = Phone::new(Setup::default());
    let service = || Service {
        scope: String::new(),
        dev_mode: false,
        unique_identifier_type: UniqueIdentifierType::NonSalted,
        allowed_verification_methods: vec![],
        validity: None,
    };
    let policy_request =
        |id: &str| futures_executor::block_on(phone.zk_passport.create_policy_request(id.into(), service(), None, None, None));

    let by_policy = policy_request("signup").unwrap();
    phone.prove(&by_policy, test_passport(), None).unwrap();
    // The same query with the scope "signup", built in the app
    phone.prove(&phone.request(age_18_or_older(), None), test_passport(), None).unwrap();

    assert_eq!(by_policy.consent().purpose.as_deref(), Some("Open an account"));
    let proved = phone.prover.proved.lock().unwrap();
    let scopes: Vec<&Value> =
        proved.iter().filter(|(name, _)| name == "compare_age").map(|(_, inputs)| &inputs["service_scope"]).collect();
    assert_eq!(scopes.len(), 2);
    assert_eq!(scopes[0], scopes[1]);
    assert!(matches!(policy_request("no-such-policy"), Err(ZkPassportError::InvalidRequest { .. })));
}

#[test]
fn a_patch_release_of_the_circuits_is_used_and_a_bigger_release_is_not() {
    let version_proved_with = |newest_circuit_version| {
        let phone = Phone::new(Setup { newest_circuit_version: Some(newest_circuit_version), ..Default::default() });
        let result = phone.prove(&phone.request(age_18_or_older(), None), test_passport(), None).unwrap();
        result["proofs"][0]["version"].clone()
    };

    assert_eq!(version_proved_with("0.23.7"), "0.23.7");
    assert_eq!(version_proved_with("0.24.0"), "0.23.0");
}

#[test]
fn a_lost_connection_is_tried_three_times() {
    let phone = Phone::new(Setup { loses_every_connection: true, ..Default::default() });

    let outcome = phone.prove(&phone.request(age_18_or_older(), None), test_passport(), None);

    assert!(matches!(outcome, Err(ZkPassportError::Network { .. })), "{outcome:?}");
    assert_eq!(phone.servers.requests.lock().unwrap().len(), 3);
}

#[test]
fn only_the_id_types_the_service_accepts_are_offered_and_proved() {
    let (aadhaar, _) = test_aadhaar();
    let phone = Phone::new(Setup::default());
    let create = |allowed_verification_methods| {
        let service = Service {
            scope: "signup".into(),
            dev_mode: false,
            unique_identifier_type: UniqueIdentifierType::NonSalted,
            allowed_verification_methods,
            validity: None,
        };
        phone.zk_passport.create_request(age_18_or_older(), service, None, None, None)
    };
    let chips_only = create(vec![AllowedVerificationMethod::IcaoChip]).unwrap();

    assert_eq!(create(vec![]).unwrap().accepted_id_types(), [IdType::Chip, IdType::Aadhaar]);
    assert_eq!(chips_only.accepted_id_types(), [IdType::Chip]);
    assert!(matches!(
        phone.prove(&chips_only, aadhaar, Some(app_attest_face_scan())),
        Err(ZkPassportError::IdNotAccepted { .. })
    ));
    assert!(matches!(
        create(vec![AllowedVerificationMethod::Jpki]),
        Err(ZkPassportError::InvalidRequest { .. })
    ));
}

#[test]
fn an_id_read_by_camera_is_proved_with_the_phones_attestation_as_its_base_proof() {
    let phone = Phone::new(Setup::default());
    let create = |query| {
        let service = Service {
            scope: "signup".into(),
            dev_mode: false,
            unique_identifier_type: UniqueIdentifierType::NonSalted,
            allowed_verification_methods: vec![AllowedVerificationMethod::DeviceAttested],
            validity: None,
        };
        phone.zk_passport.create_request(query, service, None, None, None)
    };
    let request = create(age_18_or_older()).unwrap();
    let id = IdData::CameraRead {
        mrz: "P<FRADOE<<JANE<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<X12345678<FRA9002016F3004035<<<<<<<<<<<<<<04".into(),
        portrait: b"portrait".to_vec(),
    };

    assert_eq!(request.accepted_id_types(), [IdType::CameraRead]);
    assert_eq!(request.facematch_mode(id.clone()), Some(FacematchMode::Strict));
    assert!(matches!(
        create(Query { facematch: Some(FacematchMode::Regular), ..age_18_or_older() }),
        Err(ZkPassportError::InvalidRequest { .. })
    ));

    let result = phone.prove(&request, id, Some(app_attest_face_scan())).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), ["attested_id_ios", "compare_age"]);
    assert_eq!(names(&result["proofs"]), ["attested_id_ios", "compare_age"]);
    let attestation = &result["proofs"][0]["committedInputs"]["attested_id_ios"];
    assert_eq!(attestation["appIdHash"].as_str().unwrap().len(), 66);
    assert_eq!(attestation["integrityPubkeyHash"], "0x0");
    // The parameters of the published attested_id_ios circuit (0.23.0), with the length of each byte array
    let circuit_parameters = [
        ("salted_dg1", None),
        ("expiry_date_salt", None),
        ("dg2_hash_salt", None),
        ("private_nullifier_salt", None),
        ("portrait_hash", Some(32)),
        ("root_key", Some(96)),
        ("intermediate_key", Some(96)),
        ("intermediate_tbs", Some(500)),
        ("intermediate_sig", Some(96)),
        ("credential_tbs", Some(1000)),
        ("credential_sig", Some(96)),
        ("auth_data", Some(384)),
        ("client_data", Some(169)),
        ("environment", None),
        ("app_id", Some(100)),
    ];
    let (_, base_inputs) = &phone.prover.proved.lock().unwrap()[0];
    let base_inputs = base_inputs.as_object().unwrap();
    assert_eq!(base_inputs.len(), circuit_parameters.len());
    for (name, byte_count) in circuit_parameters {
        assert_eq!(base_inputs[name].as_array().map(Vec::len), byte_count, "{name}");
    }
    assert_eq!(base_inputs["salted_dg1"]["value"].as_array().unwrap().len(), 95);
}

#[test]
fn an_id_read_by_camera_on_android_is_proved_with_the_circuit_of_the_phones_certificates() {
    // Made with the test keys of the circuits' own tests (`src/ts/tests/attested-id.ts`), not on a phone. The
    // circuit accepts these inputs and outputs the commitment the disclosure proofs start from.
    let recorded = fixture("tests/fixtures/android-camera-read-attestation.json");
    let phone = Phone::new(Setup::default());
    let android_circuit = "attested_id_android_rk_ecdsa_ik_count_1_ik_ecdsa_p256_sha256";
    let service = Service {
        scope: "signup".into(),
        dev_mode: false,
        unique_identifier_type: UniqueIdentifierType::NonSalted,
        allowed_verification_methods: vec![AllowedVerificationMethod::DeviceAttested],
        validity: None,
    };
    let request = phone.zk_passport.create_request(age_18_or_older(), service, None, None, None).unwrap();
    let id = IdData::CameraRead {
        mrz: recorded["mrz"].as_str().unwrap().into(),
        portrait: from_base64(&recorded["portrait"]),
    };
    let face_scan = FaceScan::PlayIntegrity {
        client_data: from_base64(&recorded["client_data"]),
        key_certificates: recorded["key_certificates"].as_array().unwrap().iter().map(from_base64).collect(),
        signature: from_base64(&recorded["signature"]),
        integrity_token: from_base64(&recorded["integrity_token"]),
        integrity_token_signature: from_base64(&recorded["integrity_token_signature"]),
    };

    let result = phone.prove(&request, id, Some(face_scan)).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), [android_circuit, "compare_age"]);
    // The values `verify()` expects of the ZKPassport app, with the empty revocation tree
    assert_eq!(
        result["proofs"][0]["committedInputs"]["attested_id_android"],
        json!({
            "rootKeyLeaf": "0x0e1889bec6c1d686abcf08360ff404f803ab345881ea8cba6aad33b7f7f7ffe0",
            "environment": "production",
            "appIdHash": "0x24d9929b248be7eeecaa98e105c034a50539610f3fdd4cb9c8983ef4100d615d",
            "integrityPubkeyHash": "0x12e3dc7cc8fec0205b51ff21825630865028f3be5bc64a6eec9ee5e71221319f",
            "mode": "strict",
            "revocationRoot": "0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525",
        })
    );
    // The parameters of the published circuit (0.23.0), with the length of each byte array
    let circuit_parameters = [
        ("current_date", None),
        ("salted_dg1", None),
        ("expiry_date_salt", None),
        ("dg2_hash_salt", None),
        ("private_nullifier_salt", None),
        ("portrait_hash", Some(32)),
        ("root_key", Some(96)),
        ("intermediate_1_key", Some(64)),
        ("intermediate_1_tbs", Some(700)),
        ("intermediate_1_sig", Some(96)),
        ("intermediate_1_revocation_proof", None),
        ("revocation_root", None),
        ("credential_key", Some(64)),
        ("credential_tbs", Some(1000)),
        ("credential_sig", Some(64)),
        ("client_data", Some(169)),
        ("client_data_sig", Some(64)),
        ("environment", None),
        ("app_id", Some(100)),
        ("integrity_token", Some(1024)),
        ("integrity_token_signature", Some(64)),
        ("play_integrity_public_key", Some(64)),
    ];
    let (_, base_inputs) = &phone.prover.proved.lock().unwrap()[0];
    let base_inputs = base_inputs.as_object().unwrap();
    assert_eq!(base_inputs.len(), circuit_parameters.len());
    for (name, byte_count) in circuit_parameters {
        assert_eq!(base_inputs[name].as_array().map(Vec::len), byte_count, "{name}");
    }
    // The verdict's time, in whole seconds
    assert_eq!(base_inputs["current_date"], recorded["verdict_time"]);
}

#[test]
fn an_id_that_cannot_meet_the_request_is_refused_before_anything_is_proved() {
    let phone = Phone::new(Setup::default());
    let request = phone.request(Query { age: Some(AgeBounds { min: Some(99), max: None }), ..Default::default() }, None);

    let refusal = request.check_requirements(test_passport()).unwrap_err();

    assert_eq!(refusal.code(), "requirements-not-met");
    assert_eq!(refusal.message(), "Your age does not meet what this request asks for.");
    assert_eq!(phone.prove(&request, test_passport(), None).unwrap_err().code(), "requirements-not-met");
    assert!(phone.requests_to("").is_empty(), "nothing is downloaded");
    assert!(phone.request(age_18_or_older(), None).check_requirements(test_passport()).is_ok());
}

#[test]
fn an_id_that_fails_a_check_of_the_request_is_reported_as_such() {
    let phone = Phone::new(Setup { prover_rejects_inputs_of: Some("compare_age"), ..Default::default() });

    let outcome = phone.prove(&phone.request(age_18_or_older(), None), test_passport(), None);

    assert!(
        matches!(&outcome, Err(ZkPassportError::RequirementsNotMet { circuit }) if circuit == "compare_age"),
        "{outcome:?}"
    );
}

#[test]
fn cancel_stops_the_running_proof() {
    let phone = Phone::new(Setup { prover_never_finishes: Some("compare_age"), ..Default::default() });
    let request = phone.request(age_18_or_older(), None);
    let mut proof = Box::pin(request.prove(test_passport(), None, phone.steps.clone()));
    assert!((&mut proof).now_or_never().is_none());

    request.cancel();

    let outcome = futures_executor::block_on(proof);
    assert!(matches!(outcome, Err(ZkPassportError::Cancelled)));
}

#[test]
fn a_salted_unique_identifier_is_salted_with_the_secret_of_the_oprf_nodes() {
    let phone = Phone::new(Setup::default());
    let query = Query { facematch: Some(FacematchMode::Strict), ..age_18_or_older() };
    let request = phone.zk_passport.create_request(query, salted_service(), None, None, None).unwrap();

    let result = phone.prove(&request, test_passport(), Some(app_attest_face_scan())).unwrap();

    assert_eq!(phone.circuits_proved_on_phone(), [&CHIP_BASE_CIRCUITS[..], &["oprf_auth", "compare_age"]].concat());
    assert_eq!(names(&result["proofs"]), [&CHIP_BASE_CIRCUITS[..], &["compare_age", "facematch_ios"]].concat());
    let node_requests = phone.servers.oprf_nodes.requests.lock().unwrap().clone();
    assert_eq!(node_requests.len(), 3);
    for (url, message) in &node_requests {
        assert!(url.ends_with("/api/face-match/oprf?version=0.9.0"), "{url}");
        assert_eq!(message["auth"]["oprf_key_id"], "1");
        let auth_proofs = names(&message["auth"]["proofs"]);
        assert_eq!(auth_proofs, [&CHIP_BASE_CIRCUITS[..], &["facematch_ios", "oprf_auth"]].concat());
    }
    let face_matches: Vec<Value> = phone.requests_to("cloud-prover.zkpassport.id").iter().map(|upload| {
        let body = miniz_oxide::inflate::decompress_to_vec_zlib(upload.body.as_ref().unwrap()).unwrap();
        serde_json::from_slice(&body).unwrap()
    }).collect();
    assert_eq!(face_matches[0]["inputs"]["service_scope"], "0x0");
    assert_ne!(face_matches[1]["inputs"]["service_scope"], "0x0");
    assert_eq!(face_matches[1]["inputs"]["nullifier_secret"], "0x0");

    let proved = phone.prover.proved.lock().unwrap().clone();
    let oprf_auth_inputs = &proved.iter().find(|(name, _)| name == "oprf_auth").unwrap().1;
    let beta = oprf_auth_inputs["beta"].as_str().unwrap();
    let private_nullifier = oprf_auth_inputs["salted_private_nullifier"]["value"].as_str().unwrap();
    let compare_age_inputs = &proved.iter().find(|(name, _)| name == "compare_age").unwrap().1;
    assert_eq!(compare_age_inputs["nullifier_secret"], phone.servers.oprf_nodes.secret(private_nullifier, beta));
    assert_eq!(compare_age_inputs["oprf_proof"]["beta"], beta);
}

#[test]
fn oprf_nodes_that_refuse_the_proofs_make_the_request_invalid() {
    let phone = Phone::new(Setup { oprf_nodes_refuse_the_proofs: true, ..Setup::default() });
    let query = Query { facematch: Some(FacematchMode::Strict), ..age_18_or_older() };
    let request = phone.zk_passport.create_request(query, salted_service(), None, None, None).unwrap();

    let outcome = phone.prove(&request, test_passport(), Some(app_attest_face_scan()));

    assert!(matches!(outcome, Err(ZkPassportError::InvalidRequest { .. })), "{outcome:?}");
}

#[test]
fn a_check_closed_while_the_oprf_nodes_answer_closes_their_websockets() {
    let phone = Phone::new(Setup { oprf_nodes_never_answer: true, ..Setup::default() });
    let query = Query { facematch: Some(FacematchMode::Strict), ..age_18_or_older() };
    let request = phone.zk_passport.create_request(query, salted_service(), None, None, None).unwrap();

    // As Kotlin does when the user closes the check: the proof is dropped where it waits
    let mut proof = request.prove(test_passport(), Some(app_attest_face_scan()), phone.steps.clone()).boxed_local();
    // The proof first waits when another test is downloading the prover's setup file
    while phone.servers.oprf_nodes.requests.lock().unwrap().len() < 3 {
        assert!((&mut proof).now_or_never().is_none());
    }
    drop(proof);

    assert_eq!(*phone.servers.oprf_nodes.disconnects.lock().unwrap(), 3);
}

#[test]
fn a_salted_unique_identifier_needs_a_strict_face_match() {
    let phone = Phone::new(Setup::default());
    let with_regular_face_match = Query { facematch: Some(FacematchMode::Regular), ..age_18_or_older() };

    for query in [age_18_or_older(), with_regular_face_match] {
        let outcome = phone.zk_passport.create_request(query, salted_service(), None, None, None);
        assert!(matches!(outcome, Err(ZkPassportError::InvalidRequest { .. })));
    }
}

fn salted_service() -> Service {
    Service {
        scope: "signup".into(),
        dev_mode: false,
        unique_identifier_type: UniqueIdentifierType::Salted,
        allowed_verification_methods: vec![],
        validity: None,
    }
}

#[test]
fn a_request_with_a_face_match_needs_a_face_scan() {
    let phone = Phone::new(Setup::default());
    let query = Query { facematch: Some(FacematchMode::Strict), ..age_18_or_older() };

    let outcome = phone.prove(&phone.request(query, None), test_passport(), None);

    assert!(matches!(outcome, Err(ZkPassportError::InvalidRequest { .. })), "{outcome:?}");
    assert!(phone.servers.requests.lock().unwrap().is_empty());
}
