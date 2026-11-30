//! C ABI for zkpassport-core.
//!
//! One JSON-in / JSON-out entry point so the Swift/Kotlin side stays trivial:
//!
//! ```c
//! char *zkpassport_generate_inputs(const char *request_json);
//! void  zkpassport_free_string(char *s);
//! ```
//!
//! Request (all byte fields base64, all field elements decimal strings):
//! {
//!   "sod": "<base64 SOD DER (ICAO 77 82 wrapper ok)>",
//!   "dg1": "<base64>",
//!   "dg2_hash": "<base64>",
//!   "csca": { <PackagedCertificate JSON> },
//!   "certs_meta": { "version": 1, "root": "0x..", "timestamp": n,
//!                    "revocations": [...], "masterlists": ["0x..", ...] },
//!   "cert_leaves": ["<dec>", ...],
//!   "age_query": { "gte": 18 },              // gt/gte/lt/lte/range/eq/disclose_age
//!   "service_scope": "verifier.example.com", // hashed via getServiceScopeHash
//!   "service_subscope": "proof-of-age",
//!   "nullifier_secret": "0",
//!   "current_date_timestamp": 1789000000,
//!   "salts": { "dsc": "<dec>", "id_in": "<dec>", "id_out": "<dec>",
//!              "integrity_in": "<dec>", "dg1": "<dec>", "expiry_date": "<dec>",
//!              "dg2_hash": "<dec>", "private_nullifier": "<dec>" }
//! }
//!
//! Response: {"dsc": {...}, "id_data": {...}, "integrity": {...}, "age": {...}}
//! or {"error": "..."}.

pub mod driver;

use base64::Engine;
use num_bigint::BigUint;
use serde::Deserialize;
use std::ffi::{c_char, CStr, CString};

mod facematch;
use zkpassport_core::commitments::IntegrityToDisclosureSalts;
use zkpassport_core::dsc::PackagedCertsMeta;
use zkpassport_core::disclosure::{get_facematch_circuit_inputs, get_sanctions_circuit_inputs, DisclosureInput};
use zkpassport_core::input_gen::{
    expiry_from_mrz, generate_all_inputs, hash_data_group, mrz_from_dg1, processed_sod_signature,
    scope_hash, GenerateParams, InputGenSalts,
};
use zkpassport_core::registry::{PackagedCertificate, Revocation};

#[derive(Deserialize)]
struct CertsMetaJson {
    version: u32,
    root: String,
    timestamp: u64,
    #[serde(default)]
    revocations: Vec<Revocation>,
    #[serde(default)]
    masterlists: Vec<String>,
}


/// Granular salts (test/differential use). Production sends a single `salt`.
#[derive(Deserialize)]
struct SaltsJson {
    dsc: String,
    id_in: String,
    id_out: String,
    integrity_in: String,
    dg1: String,
    expiry_date: String,
    dg2_hash: String,
    private_nullifier: String,
}

/// An Aadhaar Secure QR code, read in place of a chip: the request then carries no `sod` or `dg1`.
#[derive(Deserialize)]
struct AadhaarJson {
    /// The decompressed QR data less its trailing 256-byte signature, base64.
    signed_data: String,
    signature: String,
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    sod: String,
    #[serde(default)]
    dg1: String,
    #[serde(default)]
    aadhaar: Option<AadhaarJson>,
    /// Pre-computed DG2 hash; if absent, `dg2` (raw) is hashed with the
    /// SOD's data-group hash algorithm.
    #[serde(default)]
    dg2_hash: Option<String>,
    #[serde(default)]
    dg2: Option<String>,
    /// Pre-matched CSCA; if absent, `certificates` is AKI/SKI-matched.
    #[serde(default)]
    csca: Option<PackagedCertificate>,
    /// Full packaged certificate list (for CSCA matching and/or leaf computation).
    #[serde(default)]
    certificates: Option<Vec<PackagedCertificate>>,
    certs_meta: CertsMetaJson,
    /// Pre-computed sorted leaf hashes; if absent, computed from `certificates`.
    #[serde(default)]
    cert_leaves: Option<Vec<String>>,
    /// The verifier Query JSON (SDK `c` param) driving disclosure selection.
    #[serde(default)]
    query: serde_json::Value,
    #[serde(default)]
    service_scope: String,
    #[serde(default)]
    service_subscope: String,
    #[serde(default)]
    nullifier_secret: Option<String>,
    /// The request's `NullifierType`, as in the SDK (`4` = `NONE`). Absent means non-salted.
    #[serde(default)]
    unique_identifier_type: Option<u8>,
    current_date_timestamp: u64,
    /// The single master salt (production). All base + disclosure salts derive
    /// from it (see InputGenSalts::from_master). Takes precedence over `salts`.
    #[serde(default)]
    salt: Option<String>,
    /// Granular salts (differential tests only).
    #[serde(default)]
    salts: Option<SaltsJson>,
    /// Use the _evm variants for disclosure circuits.
    #[serde(default)]
    evm: bool,
    /// Circuit manifest (from manifest_url); enables the download plan in the
    /// response (per-circuit url/hash/size + srs_size).
    #[serde(default)]
    manifest: Option<zkpassport_core::plan::CircuitManifest>,
    #[serde(default = "default_chain_id")]
    chain_id: u64,
}

fn default_chain_id() -> u64 {
    1
}

/// Decimal or 0x-hex field element.
fn dec(s: &str) -> Result<BigUint, String> {
    if let Some(hex) = s.strip_prefix("0x") {
        return BigUint::parse_bytes(hex.as_bytes(), 16)
            .ok_or(format!("invalid hex value: {s}"));
    }
    s.parse().map_err(|_| format!("invalid decimal value: {s}"))
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("invalid base64: {e}"))
}

fn input_gen_salts(salt: &Option<String>, salts: &Option<SaltsJson>) -> Result<InputGenSalts, String> {
    match (salt, salts) {
        (Some(master), _) => Ok(InputGenSalts::from_master(dec(master)?)),
        (None, Some(s)) => Ok(InputGenSalts {
            dsc_salt: dec(&s.dsc)?,
            id_salt_in: dec(&s.id_in)?,
            id_salt_out: dec(&s.id_out)?,
            integrity_salt_in: dec(&s.integrity_in)?,
            disclosure: IntegrityToDisclosureSalts {
                dg1_salt: dec(&s.dg1)?,
                expiry_date_salt: dec(&s.expiry_date)?,
                dg2_hash_salt: dec(&s.dg2_hash)?,
                private_nullifier_salt: dec(&s.private_nullifier)?,
            },
        }),
        (None, None) => Err("either salt or salts is required".into()),
    }
}

/// The ID data the disclosure proofs are built on, from a chip read or an Aadhaar QR code.
struct Document {
    dg1: Vec<u8>,
    e_content: Vec<u8>,
    sod_signature_processed: Vec<u8>,
    dg2_hash: Vec<u8>,
    mrz: String,
    expiry: String,
    private_nullifier: Option<BigUint>,
}

impl Document {
    fn resolve(
        sod: &str,
        dg1: &str,
        dg2_hash: &Option<String>,
        dg2: &Option<String>,
        aadhaar: &Option<AadhaarJson>,
    ) -> Result<Self, String> {
        if let Some(aadhaar) = aadhaar {
            let parsed = zkpassport_core::aadhaar::parse_aadhaar(&b64(&aadhaar.signed_data)?)?;
            let mrz = parsed.mrz().to_string();
            return Ok(Document {
                expiry: expiry_from_mrz(&mrz)?,
                mrz,
                private_nullifier: Some(parsed.private_nullifier()),
                dg1: parsed.dg1,
                dg2_hash: parsed.photo_hash,
                e_content: vec![],
                sod_signature_processed: vec![],
            });
        }
        let dg1 = b64(dg1)?;
        let parsed = zkpassport_core::sod::parse_sod(&b64(sod)?)?;
        let dg2_hash = match (dg2_hash, dg2) {
            (Some(h), _) => b64(h)?,
            (None, Some(raw)) => hash_data_group(&b64(raw)?, &parsed.dg_hash_alg)?,
            (None, None) => parsed
                .dg_hashes
                .iter()
                .find(|(n, _)| *n == 2)
                .map(|(_, h)| h.clone())
                .ok_or("SOD has no DG2 hash")?,
        };
        let mrz = mrz_from_dg1(&dg1)?;
        Ok(Document {
            expiry: expiry_from_mrz(&mrz)?,
            mrz,
            private_nullifier: None,
            sod_signature_processed: processed_sod_signature(&parsed)?,
            e_content: parsed.e_content,
            dg1,
            dg2_hash,
        })
    }

    fn disclosure_input(&self, hide_nullifier: bool) -> DisclosureInput<'_> {
        DisclosureInput {
            dg1: &self.dg1,
            e_content: &self.e_content,
            sod_signature_processed: &self.sod_signature_processed,
            dg2_hash: &self.dg2_hash,
            expiry_date: &self.expiry,
            mrz: &self.mrz,
            hide_nullifier,
            private_nullifier: self.private_nullifier.clone(),
        }
    }
}

fn run(request_json: &str) -> Result<serde_json::Value, String> {
    let req: Request =
        serde_json::from_str(request_json).map_err(|e| format!("invalid request: {e}"))?;
    if let Some(aadhaar) = &req.aadhaar {
        return run_aadhaar(&req, aadhaar);
    }

    let sod_der = b64(&req.sod)?;
    let dg1 = b64(&req.dg1)?;
    let dg2_hash = match (&req.dg2_hash, &req.dg2) {
        (Some(h), _) => b64(h)?,
        (None, Some(raw)) => {
            let parsed = zkpassport_core::sod::parse_sod(&sod_der)?;
            zkpassport_core::input_gen::hash_data_group(&b64(raw)?, &parsed.dg_hash_alg)?
        }
        // No DG2 needed on-chip: the SOD's LDSSecurityObject already carries
        // every data-group hash (the same value the integrity circuit checks).
        (None, None) => {
            let parsed = zkpassport_core::sod::parse_sod(&sod_der)?;
            parsed
                .dg_hashes
                .iter()
                .find(|(n, _)| *n == 2)
                .map(|(_, h)| h.clone())
                .ok_or("SOD has no DG2 hash")?
        }
    };
    let cert_leaves = match &req.cert_leaves {
        Some(leaves) => leaves.iter().map(|s| dec(s)).collect::<Result<Vec<_>, _>>()?,
        None => {
            let certs = req
                .certificates
                .as_ref()
                .ok_or("either cert_leaves or certificates is required")?;
            zkpassport_core::registry::get_certificate_leaf_hashes(certs, req.certs_meta.version)?
        }
    };
    let csca = match &req.csca {
        Some(c) => c.clone(),
        None => {
            let certs = req
                .certificates
                .as_ref()
                .ok_or("either csca or certificates is required")?;
            let parsed = zkpassport_core::sod::parse_sod(&sod_der)?;
            zkpassport_core::registry::match_csca(
                certs,
                &parsed.dsc_country,
                parsed.authority_key_identifier.as_deref(),
            )
            .ok_or("could not match a CSCA for this passport's DSC")?
            .clone()
        }
    };
    let meta = PackagedCertsMeta {
        version: req.certs_meta.version,
        root: &req.certs_meta.root,
        timestamp: req.certs_meta.timestamp,
        revocations: &req.certs_meta.revocations,
        masterlists: &req.certs_meta.masterlists,
    };
    let params = GenerateParams {
        sod_der: &sod_der,
        dg1: &dg1,
        dg2_hash: &dg2_hash,
        csca: &csca,
        certs_meta: &meta,
        cert_leaves: &cert_leaves,
        query: &req.query,
        evm: req.evm,
        nullifier_secret: match &req.nullifier_secret {
            Some(s) => dec(s)?,
            None => BigUint::from(0u8),
        },
        hide_nullifier: hides_identifier(req.unique_identifier_type),
        service_scope: scope_hash(&req.service_scope),
        service_subscope: scope_hash(&req.service_subscope),
        current_date_timestamp: req.current_date_timestamp,
    };
    let salts = input_gen_salts(&req.salt, &req.salts)?;
    let mut result = generate_all_inputs(&params, &salts)?;
    // Circuit names: base three (from the passport) + one per disclosure
    // (query-driven, already named in the result), in proving order.
    let parsed = zkpassport_core::sod::parse_sod(&sod_der)?;
    let names = zkpassport_core::select::get_circuit_names(&parsed, &csca, req.evm)?;
    let mut circuit_names: Vec<String> =
        vec![names.dsc.clone(), names.id_data.clone(), names.integrity.clone()];
    if let Some(discs) = result["disclosures"].as_array() {
        for d in discs {
            if let Some(n) = d["name"].as_str() {
                circuit_names.push(n.to_string());
            }
        }
    }
    let name_refs: Vec<&str> = circuit_names.iter().map(|s| s.as_str()).collect();
    result["base_circuits"] = serde_json::json!({
        "dsc": names.dsc, "id_data": names.id_data, "integrity": names.integrity,
    });
    result["circuits"] = match &req.manifest {
        Some(manifest) => {
            zkpassport_core::plan::plan_for_names(manifest, &name_refs, req.chain_id)?
        }
        None => serde_json::json!({ "list": circuit_names }),
    };
    Ok(result)
}

/// The inputs of an Aadhaar: one `aadhaar_id` base proof in place of the three chip base
/// proofs. The response has it under `aadhaar_id` and names it in `base_circuits`.
fn run_aadhaar(req: &Request, aadhaar: &AadhaarJson) -> Result<serde_json::Value, String> {
    use zkpassport_core::aadhaar::AADHAAR_CIRCUIT_NAME;
    let certificates = req.certificates.as_ref().ok_or("certificates is required")?;
    let meta = PackagedCertsMeta {
        version: req.certs_meta.version,
        root: &req.certs_meta.root,
        timestamp: req.certs_meta.timestamp,
        revocations: &req.certs_meta.revocations,
        masterlists: &req.certs_meta.masterlists,
    };
    let params = zkpassport_core::input_gen::AadhaarParams {
        signed_data: &b64(&aadhaar.signed_data)?,
        signature: &b64(&aadhaar.signature)?,
        certificates,
        certs_meta: &meta,
        cert_leaves: &zkpassport_core::registry::get_certificate_leaf_hashes(certificates, meta.version)?,
        query: &req.query,
        evm: req.evm,
        nullifier_secret: match &req.nullifier_secret {
            Some(s) => dec(s)?,
            None => BigUint::from(0u8),
        },
        hide_nullifier: hides_identifier(req.unique_identifier_type),
        service_scope: scope_hash(&req.service_scope),
        service_subscope: scope_hash(&req.service_subscope),
        current_date_timestamp: req.current_date_timestamp,
    };
    let salts = input_gen_salts(&req.salt, &req.salts)?;
    let mut result = zkpassport_core::input_gen::generate_aadhaar_inputs(&params, &salts.disclosure)?;
    let mut circuit_names = vec![AADHAAR_CIRCUIT_NAME];
    if let Some(disclosures) = result["disclosures"].as_array() {
        circuit_names.extend(disclosures.iter().filter_map(|d| d["name"].as_str()));
    }
    let circuits = match &req.manifest {
        Some(manifest) => zkpassport_core::plan::plan_for_names(manifest, &circuit_names, req.chain_id)?,
        None => serde_json::json!({ "list": circuit_names }),
    };
    result["circuits"] = circuits;
    result["base_circuits"] = serde_json::json!({ AADHAAR_CIRCUIT_NAME: AADHAAR_CIRCUIT_NAME });
    Ok(result)
}

/// URL helpers so the platform runner never builds URLs itself. Each returns null for a
/// chain the core does not support.
#[no_mangle]
pub extern "C" fn zkpassport_manifest_url(chain_id: u64, version: *const c_char) -> *mut c_char {
    let version = unsafe { CStr::from_ptr(version) }.to_str().unwrap_or("");
    url_or_null(zkpassport_core::plan::manifest_url_by_version(chain_id, version))
}

/// Packaged-certificates URL for a given registry root.
#[no_mangle]
pub extern "C" fn zkpassport_certificates_url(chain_id: u64, root: *const c_char) -> *mut c_char {
    let root = unsafe { CStr::from_ptr(root) }.to_str().unwrap_or("");
    url_or_null(zkpassport_core::plan::certificates_url(chain_id, root))
}

fn url_or_null(url: Result<String, String>) -> *mut c_char {
    match url {
        Ok(url) => CString::new(url).unwrap().into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Sanctions tree URL for a given sanctions root.
#[no_mangle]
pub extern "C" fn zkpassport_sanctions_tree_url(chain_id: u64, root: *const c_char) -> *mut c_char {
    let root = unsafe { CStr::from_ptr(root) }.to_str().unwrap_or("");
    url_or_null(zkpassport_core::plan::sanctions_tree_url(chain_id, root))
}

/// The next step of reading the latest certificate, circuit and sanctions roots of the registry
/// on a chain, an EVM chain or an Aztec network. `replies_json` is a JSON array of the reply to
/// each request made so far, as strings in order, starting with `[]`.
/// Response: `{url, body}` to POST as JSON before calling again with the reply added,
/// `{certificates_root, circuits_root, sanctions_root}` once the read is complete, or `{error}`.
/// Free with `zkpassport_free_string`.
///
/// # Safety
/// `replies_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_latest_roots_step(
    chain_id: u64,
    replies_json: *const c_char,
) -> *mut c_char {
    ffi_json(replies_json, |replies_json| latest_roots_step(chain_id, replies_json))
}

fn latest_roots_step(chain_id: u64, replies_json: &str) -> Result<serde_json::Value, String> {
    use zkpassport_core::latest_roots::LatestRootsStep;

    let replies: Vec<String> = serde_json::from_str(replies_json)
        .map_err(|e| format!("replies are not a JSON array of strings: {e}"))?;
    let replies: Vec<&str> = replies.iter().map(String::as_str).collect();

    Ok(match zkpassport_core::latest_roots::latest_roots_step(chain_id, &replies)? {
        LatestRootsStep::Request(request) => {
            serde_json::json!({ "url": request.url, "body": request.body })
        }
        LatestRootsStep::Roots(roots) => roots_json(roots),
    })
}

fn roots_json(roots: zkpassport_core::latest_roots::LatestRoots) -> serde_json::Value {
    serde_json::json!({
        "certificates_root": roots.certificates,
        "circuits_root": roots.circuits,
        "sanctions_root": roots.sanctions,
    })
}

/// The request for an EVM chain's latest certificate, circuit and sanctions roots:
/// `{url, body}` to POST as JSON, or `{error}`. Pass the reply to
/// `zkpassport_parse_latest_roots`. Free with `zkpassport_free_string`.
#[no_mangle]
pub extern "C" fn zkpassport_latest_roots_request(chain_id: u64) -> *mut c_char {
    let json = match zkpassport_core::latest_roots::latest_roots_request(chain_id) {
        Ok(request) => serde_json::json!({ "url": request.url, "body": request.body }),
        Err(e) => serde_json::json!({ "error": e }),
    };
    CString::new(json.to_string()).unwrap().into_raw()
}

/// Check the registry's reply to `zkpassport_latest_roots_request`.
/// Response: `{certificates_root, circuits_root, sanctions_root}` or `{error}`.
/// Free with `zkpassport_free_string`.
///
/// # Safety
/// `reply_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_parse_latest_roots(reply_json: *const c_char) -> *mut c_char {
    ffi_json(reply_json, |reply| {
        Ok(roots_json(zkpassport_core::latest_roots::parse_latest_roots(reply)?))
    })
}

/// Safe Rust entry point (same JSON contract as the C ABI).
pub fn generate_inputs_json(request_json: &str) -> String {
    match run(request_json) {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    }
}

/// Build the cloud-prover request `inputs` for the outer/compression proof
/// (compressed / compressed-evm modes). Request JSON:
/// {
///   "subproofs": [ {"name","proof"(hex),"vkey"(base64)}, ... ]  // csc, id, integrity, then disclosures
///   "manifest": { … }, "evm": bool
/// }
/// Response: {"circuit_name","circuit_registry_root","inputs"} or {"error"}.
/// The platform runner downloads that outer circuit, POSTs
/// {bb_version,inputs,vkey,circuit_root,circuit_name,recursive,evm,disable_zk,circuit}
/// to cloud-prover.zkpassport.id/prove, and sends the returned single proof.
pub fn build_outer_request_json(request_json: &str) -> String {
    match build_outer_request(request_json) {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    }
}

#[derive(Deserialize)]
struct OuterSubproofJson {
    name: String,
    proof: String,
    vkey: String,
}

fn build_outer_request(request_json: &str) -> Result<serde_json::Value, String> {
    use zkpassport_core::outer;
    #[derive(Deserialize)]
    struct Req {
        subproofs: Vec<OuterSubproofJson>,
        manifest: zkpassport_core::plan::CircuitManifest,
        #[serde(default)]
        evm: bool,
        #[serde(default = "default_chain_id")]
        chain_id: u64,
    }
    let req: Req = serde_json::from_str(request_json).map_err(|e| e.to_string())?;
    let is_aadhaar = req.subproofs.first().is_some_and(|s| s.name == zkpassport_core::aadhaar::AADHAAR_CIRCUIT_NAME);
    let base_count = if is_aadhaar { 1 } else { 3 };
    if req.subproofs.len() <= base_count {
        return Err("need the base subproofs + 1 disclosure subproof".into());
    }
    let build = |s: &OuterSubproofJson| -> Result<outer::OuterSubproof, String> {
        let key_hash = req
            .manifest
            .circuits
            .get(&s.name)
            .ok_or_else(|| format!("circuit {} not in manifest", s.name))?
            .hash
            .clone();
        let pd = outer::get_proof_data(
            &s.proof,
            outer::num_public_inputs(&s.name, Some(&req.manifest.version)),
        )?;
        let vkey_bytes = base64::engine::general_purpose::STANDARD
            .decode(&s.vkey)
            .map_err(|e| e.to_string())?;
        let (tree_index, tree_hash_path) = outer::circuit_merkle_proof(&req.manifest, &key_hash)?;
        Ok(outer::OuterSubproof {
            // 0x-prefix each proof field so it matches public_inputs and vkey. The
            // cloud prover's compressed-evm path (bb `prove`, disable_zk) parses
            // these as witness Fields and rejects bare hex ("Expected hexadecimal
            // number for parameter: proof"); the recursive path tolerated it.
            // get_proof_data stays bare-hex (faithful TS port) - normalize only here.
            proof: pd.proof.iter().map(|f| format!("0x{f}")).collect(),
            public_inputs: pd.public_inputs,
            vkey: outer::ultra_vk_to_fields(&vkey_bytes),
            key_hash,
            tree_hash_path,
            tree_index,
        })
    };
    let subs: Vec<outer::OuterSubproof> =
        req.subproofs.iter().map(build).collect::<Result<_, _>>()?;
    let disclosures = &subs[base_count..];
    let (inputs, circuit_name) = if is_aadhaar {
        (
            outer::get_aadhaar_outer_circuit_inputs(&subs[0], disclosures, &req.manifest.root)?,
            outer::aadhaar_outer_circuit_name(disclosures.len(), req.evm)?,
        )
    } else {
        (
            outer::get_outer_circuit_inputs(&subs[0], &subs[1], &subs[2], disclosures, &req.manifest.root)?,
            outer::outer_circuit_name(disclosures.len(), req.evm)?,
        )
    };
    let entry = req
        .manifest
        .circuits
        .get(&circuit_name)
        .ok_or_else(|| format!("outer circuit {circuit_name} not in manifest"))?;
    Ok(serde_json::json!({
        "circuit_name": circuit_name,
        "circuit_registry_root": req.manifest.root,
        "outer_circuit_hash": entry.hash,
        "outer_circuit_url": zkpassport_core::plan::packaged_circuit_url(req.chain_id, &entry.hash)?,
        "inputs": inputs,
    }))
}

/// Build the outer cloud-prover request. Free with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_build_outer_request(
    request_json: *const c_char,
) -> *mut c_char {
    let s = if request_json.is_null() {
        String::from("{\"error\":\"null request\"}")
    } else {
        match unsafe { CStr::from_ptr(request_json) }.to_str() {
            Ok(s) => build_outer_request_json(s),
            Err(_) => "{\"error\":\"not utf-8\"}".to_string(),
        }
    };
    CString::new(s).unwrap().into_raw()
}

/// Generate all circuit inputs. Returns a heap-allocated JSON string; free it
/// with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_generate_inputs(
    request_json: *const c_char,
) -> *mut c_char {
    let result = (|| -> Result<serde_json::Value, String> {
        if request_json.is_null() {
            return Err("null request".into());
        }
        let s = unsafe { CStr::from_ptr(request_json) }
            .to_str()
            .map_err(|_| "request is not valid UTF-8".to_string())?;
        run(s)
    })();
    let json = match result {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"error\":\"interior NUL\"}").unwrap())
        .into_raw()
}

// ---- Sans-IO session driver C ABI ----------------------------------------
// A platform loop: create → {next → execute command → provide result}* → done.

/// Create a driver session from the config JSON. Returns an opaque handle
/// (free with `zkpassport_session_free`), or null on parse error.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_session_create(
    config_json: *const c_char,
) -> *mut driver::Session {
    if config_json.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(s) = (unsafe { CStr::from_ptr(config_json) }).to_str() else {
        return std::ptr::null_mut();
    };
    match driver::Session::new(s) {
        Ok(session) => Box::into_raw(Box::new(session)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Get the next command as a JSON string (free with `zkpassport_free_string`).
///
/// # Safety
/// `session` must be a live handle from `zkpassport_session_create`.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_session_next(session: *mut driver::Session) -> *mut c_char {
    let session = unsafe { &mut *session };
    CString::new(session.next().to_string()).unwrap().into_raw()
}

/// Feed a command result back. Returns "{}" or {"error":...}.
///
/// # Safety
/// `session`, `id`, `data` must be valid.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_session_provide(
    session: *mut driver::Session,
    id: *const c_char,
    data: *const c_char,
) -> *mut c_char {
    let session = unsafe { &mut *session };
    let id = unsafe { CStr::from_ptr(id) }.to_str().unwrap_or("");
    let data = unsafe { CStr::from_ptr(data) }.to_str().unwrap_or("");
    let r = match session.provide(id, data) {
        Ok(()) => "{}".to_string(),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    CString::new(r).unwrap().into_raw()
}

/// Free a driver session.
///
/// # Safety
/// `session` must be a handle from `zkpassport_session_create` (or null).
#[no_mangle]
pub unsafe extern "C" fn zkpassport_session_free(session: *mut driver::Session) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

/// `NullifierType.NONE`: the proofs carry no unique identifier.
const UNIQUE_IDENTIFIER_TYPE_NONE: u8 = 4;

fn hides_identifier(unique_identifier_type: Option<u8>) -> bool {
    unique_identifier_type == Some(UNIQUE_IDENTIFIER_TYPE_NONE)
}

// ---- facematch (clip) ----

#[derive(Deserialize)]
struct FmInputsRequest {
    #[serde(default)]
    sod: String,
    #[serde(default)]
    dg1: String,
    #[serde(default)]
    aadhaar: Option<AadhaarJson>,
    #[serde(default)]
    dg2_hash: Option<String>,
    #[serde(default)]
    dg2: Option<String>,
    service_scope: String,
    service_subscope: String,
    #[serde(default)]
    nullifier_secret: Option<String>,
    current_date_timestamp: u64,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    salts: Option<SaltsJson>,
    attestation: String, // base64 or hex
    #[serde(rename = "clientData")]
    client_data: String, // hex
}

/// Assemble the full facematch circuit inputs: passport disclosure base + the
/// attestation witness. Mirrors `zkpassport_generate_inputs`'s passport request
/// plus `{attestation, clientData}`.
pub fn facematch_circuit_inputs_json(request_json: &str) -> Result<serde_json::Value, String> {
    let req: FmInputsRequest = serde_json::from_str(request_json).map_err(|e| e.to_string())?;
    let document = Document::resolve(&req.sod, &req.dg1, &req.dg2_hash, &req.dg2, &req.aadhaar)?;
    let salts = input_gen_salts(&req.salt, &req.salts)?;
    let disc_input = document.disclosure_input(false);
    let nullifier_secret = match &req.nullifier_secret {
        Some(s) => dec(s)?,
        None => BigUint::from(0u8),
    };
    let attestation = hex::decode(req.attestation.trim_start_matches("0x"))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&req.attestation))
        .map_err(|e| format!("attestation not hex or base64: {e}"))?;
    let client_data =
        hex::decode(req.client_data.trim_start_matches("0x")).map_err(|e| e.to_string())?;
    get_facematch_circuit_inputs(
        &disc_input,
        &salts.disclosure,
        &nullifier_secret,
        &scope_hash(&req.service_scope),
        &scope_hash(&req.service_subscope),
        req.current_date_timestamp,
        &attestation,
        &client_data,
    )
}

#[derive(Deserialize)]
struct SanctionsInputsRequest {
    #[serde(default)]
    sod: String,
    #[serde(default)]
    dg1: String,
    #[serde(default)]
    aadhaar: Option<AadhaarJson>,
    #[serde(default)]
    dg2_hash: Option<String>,
    #[serde(default)]
    dg2: Option<String>,
    service_scope: String,
    service_subscope: String,
    #[serde(default)]
    nullifier_secret: Option<String>,
    /// The request's `NullifierType`, as in the SDK (`4` = `NONE`). Absent means non-salted.
    #[serde(default)]
    unique_identifier_type: Option<u8>,
    current_date_timestamp: u64,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    salts: Option<SaltsJson>,
    /// Local file path to the downloaded sanctions tree JSON (`Vec<Vec<String>>`); read
    /// from a file to avoid passing ~37MB through the FFI string.
    tree_path: String,
    #[serde(default)]
    is_strict: bool,
    /// The registry sanctions root (0x-hex) the fetched tree must match. When set,
    /// the tree's root is validated against it before proving.
    #[serde(default)]
    expected_root: Option<String>,
}

/// Assemble the `exclusion_check_sanctions` circuit inputs: disclosure base + the merkle
/// non-membership proofs. Same passport request as the facematch inputs, plus `{tree_path, is_strict}`.
pub fn sanctions_circuit_inputs_json(request_json: &str) -> Result<serde_json::Value, String> {
    let req: SanctionsInputsRequest = serde_json::from_str(request_json).map_err(|e| e.to_string())?;
    let document = Document::resolve(&req.sod, &req.dg1, &req.dg2_hash, &req.dg2, &req.aadhaar)?;
    let salts = input_gen_salts(&req.salt, &req.salts)?;
    let disc_input = document.disclosure_input(hides_identifier(req.unique_identifier_type));
    let nullifier_secret = match &req.nullifier_secret {
        Some(s) => dec(s)?,
        None => BigUint::from(0u8),
    };
    let tree_raw = std::fs::read_to_string(&req.tree_path).map_err(|e| format!("read tree: {e}"))?;
    let tree: Vec<Vec<String>> =
        serde_json::from_str(&tree_raw).map_err(|e| format!("parse tree: {e}"))?;
    get_sanctions_circuit_inputs(
        &disc_input,
        &tree,
        req.is_strict,
        &salts.disclosure,
        &nullifier_secret,
        &scope_hash(&req.service_scope),
        &scope_hash(&req.service_subscope),
        req.current_date_timestamp,
        None,
        req.expected_root.as_deref(),
    )
}

fn ffi_json(request_json: *const c_char, f: impl Fn(&str) -> Result<serde_json::Value, String>) -> *mut c_char {
    let result = (|| -> Result<serde_json::Value, String> {
        if request_json.is_null() {
            return Err("null request".into());
        }
        let s = unsafe { CStr::from_ptr(request_json) }
            .to_str()
            .map_err(|_| "request is not valid UTF-8".to_string())?;
        f(s)
    })();
    let json = match result {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "error": e }).to_string(),
    };
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"error\":\"interior NUL\"}").unwrap())
        .into_raw()
}

/// Build the facematch `client_data` + the poseidon2 hash to pass to App Attest `attestKey`.
/// Request: `{appVersion,mode,dg2Hash(hex),dg2Faceprint[512],cosine,threshold?}`.
/// Response: `{clientData(hex),clientDataHashB64,dg2FaceprintHash(hex)}`. Free with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_facematch_client_data(request_json: *const c_char) -> *mut c_char {
    ffi_json(request_json, facematch::facematch_client_data_json)
}

/// Derive the attestation witness fields. Request: `{attestation(base64|hex),clientData(hex)}`.
/// Response: the witness fields as hex/values. Free with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_facematch_attestation_inputs(request_json: *const c_char) -> *mut c_char {
    ffi_json(request_json, facematch::facematch_attestation_inputs_json)
}

/// Assemble the full facematch circuit inputs (passport base + attestation).
/// Request = the passport fields of `zkpassport_generate_inputs` + `{attestation,clientData}`.
/// Response = the circuit input JSON. Free with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_facematch_circuit_inputs(request_json: *const c_char) -> *mut c_char {
    ffi_json(request_json, facematch_circuit_inputs_json)
}

/// Assemble the `exclusion_check_sanctions` circuit inputs (disclosure base + merkle
/// non-membership proofs). Request = the passport fields + `{tree_path, is_strict}` where
/// `tree_path` is a local file holding the downloaded sanctions tree JSON.
/// Response = the circuit input JSON. Free with `zkpassport_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn zkpassport_sanctions_circuit_inputs(request_json: *const c_char) -> *mut c_char {
    ffi_json(request_json, sanctions_circuit_inputs_json)
}

/// Free a string returned by `zkpassport_generate_inputs`.
///
/// # Safety
/// `s` must be a pointer previously returned by this library (or null).
#[no_mangle]
pub unsafe extern "C" fn zkpassport_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_path_returns_json_error() {
        let req = CString::new("{not json").unwrap();
        let out = unsafe { zkpassport_generate_inputs(req.as_ptr()) };
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        unsafe { zkpassport_free_string(out) };
        assert!(s.contains("error"), "{s}");
    }

    #[test]
    fn latest_roots_request_and_reply() {
        let read_json = |out: *mut c_char| -> serde_json::Value {
            let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
            unsafe { zkpassport_free_string(out) };
            serde_json::from_str(&json).unwrap()
        };
        let certificates_root = format!("0x{}", "1".repeat(64));
        let circuits_root = format!("0x{}", "2".repeat(64));
        let sanctions_root = format!("0x{}", "3".repeat(64));

        let request = read_json(zkpassport_latest_roots_request(1));
        assert!(request["url"].is_string() && request["body"].is_string(), "{request}");

        let reply = serde_json::json!([
            { "id": 1, "result": certificates_root },
            { "id": 2, "result": circuits_root },
            { "id": 3, "result": sanctions_root },
        ]);
        let reply = CString::new(reply.to_string()).unwrap();
        let roots = read_json(unsafe { zkpassport_parse_latest_roots(reply.as_ptr()) });
        assert_eq!(roots["certificates_root"], certificates_root);
        assert_eq!(roots["circuits_root"], circuits_root);
        assert_eq!(roots["sanctions_root"], sanctions_root);
    }

    #[test]
    fn latest_roots_steps_for_an_aztec_network() {
        let step = |replies: &[String]| -> serde_json::Value {
            let replies = CString::new(serde_json::json!(replies).to_string()).unwrap();
            let out = unsafe { zkpassport_latest_roots_step(679261766, replies.as_ptr()) };
            let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
            unsafe { zkpassport_free_string(out) };
            serde_json::from_str(&json).unwrap()
        };
        let roots = ["1", "2", "3"].map(|digit| format!("0x{}", digit.repeat(64)));
        let block_number = serde_json::json!([{ "id": 0, "result": 42 }]).to_string();
        let block = serde_json::json!({ "header": { "globalVariables": { "timestamp": "100" } } });
        let mut storage = vec![serde_json::json!({ "id": 0, "result": block })];
        for root in &roots {
            for word in ["0x0", "0x0", "0x0", root.as_str(), "0x0"] {
                storage.push(serde_json::json!({ "id": storage.len(), "result": word }));
            }
        }
        let storage = serde_json::Value::Array(storage).to_string();

        let first = step(&[]);
        let second = step(&[block_number.clone()]);
        let last = step(&[block_number.clone(), storage.clone()]);
        let failed = step(&["<html>502 Bad Gateway</html>".to_string()]);

        assert_eq!(first["url"], "https://aztec-testnet.drpc.org");
        assert!(first["body"].as_str().unwrap().contains("node_getBlockNumber"), "{first}");
        assert_eq!(second["url"], "https://aztec-testnet.drpc.org");
        assert!(second["body"].as_str().unwrap().contains("node_getPublicStorageAt"), "{second}");
        assert_eq!(last["certificates_root"], roots[0]);
        assert_eq!(last["circuits_root"], roots[1]);
        assert_eq!(last["sanctions_root"], roots[2]);
        assert!(failed["error"].is_string(), "{failed}");
    }
}

// Re-export the bridge C ABI so one static library serves the clip.
pub use zkpassport_bridge::ffi as bridge_ffi;
