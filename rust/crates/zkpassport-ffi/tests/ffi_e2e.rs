//! Drives the JSON FFI contract with the real oracle vectors: the request is
//! built exactly as the App Clip will build it. Base three input sets must
//! equal the TS builders, and the query-driven disclosure set must include the
//! requested circuit(s) with matching inputs + committedInputs + download plan.

use base64::Engine;
use serde_json::{json, Value};
use zkpassport_ffi::generate_inputs_json;

fn load_vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors.json")).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn bytes_of(v: &Value) -> Vec<u8> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect()
}

/// Find a produced disclosure circuit by name.
fn disclosure<'a>(out: &'a Value, name: &str) -> &'a Value {
    out["disclosures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == name)
        .unwrap_or_else(|| panic!("disclosure {name} not produced"))
}

/// The self-sufficient request the App Clip actually sends: full certificates
/// file, no pre-matched CSCA, no pre-computed leaves, query drives disclosures.
#[test]
fn ffi_query_driven_request_matches_ts() {
    let v = load_vectors();
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/zkpassport-utils/tests/fixtures/root-certs-v1.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(fixtures).unwrap()).unwrap();
    let manifest_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/zkpassport-utils/tests/fixtures/manifest.json"
    );
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(manifest_path).unwrap()).unwrap();

    let sod_case = &v["sod"].as_array().unwrap()[0]; // john
    let name = sod_case["name"].as_str().unwrap();
    let find = |arr: &str, key: &str| -> Value {
        v[arr]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == key)
            .unwrap()
            .clone()
    };
    let age_case = find("age", &format!("{name}:gte18"));
    let id_case = find("idData", name);
    let integ_case = find("integrity", name);
    let dsc_case = find("dsc", name);

    let request = json!({
        "sod": sod_case["sod_base64"],
        "dg1": b64(&bytes_of(&id_case["dg1"])),
        "certificates": file["certificates"],
        "certs_meta": {
            "version": v["dscMeta"]["version"], "root": v["dscMeta"]["root"],
            "timestamp": v["dscMeta"]["timestamp"], "revocations": v["dscMeta"]["revocations"],
            "masterlists": v["dscMeta"]["masterlists"],
        },
        "query": { "age": { "gte": 18 } },
        "service_scope": "", "service_subscope": "",
        "current_date_timestamp": age_case["current_date"],
        "manifest": manifest,
        // Granular salts here so the age output matches the age vector exactly.
        "salts": {
            "dsc": dsc_case["salt"], "id_in": id_case["salt_in"], "id_out": id_case["salt_out"],
            "integrity_in": integ_case["salt_in"],
            "dg1": age_case["salts"]["dg1_salt"], "expiry_date": age_case["salts"]["expiry_date_salt"],
            "dg2_hash": age_case["salts"]["dg2_hash_salt"], "private_nullifier": age_case["salts"]["private_nullifier_salt"],
        },
    });

    let out: Value = serde_json::from_str(&generate_inputs_json(&request.to_string())).unwrap();
    assert!(out["error"].is_null(), "{name}: {}", out["error"]);
    assert_eq!(out["dsc"], dsc_case["expected"], "{name}: dsc");
    assert_eq!(out["id_data"], id_case["expected"], "{name}: id_data");
    assert_eq!(out["integrity"], integ_case["expected"], "{name}: integrity");

    // The query asked for age → exactly one disclosure, compare_age, matching
    // the age vector (scopes are empty here).
    let age = disclosure(&out, "compare_age");
    let mut expected_age = age_case["expected"].clone();
    expected_age["service_scope"] = json!("0x0");
    expected_age["service_subscope"] = json!("0x0");
    assert_eq!(age["inputs"], expected_age, "compare_age inputs");
    assert_eq!(age["committedInputs"]["minAge"], 18);

    // Download plan: base three + compare_age, srs sized to cover all.
    let list = out["circuits"]["list"].as_array().unwrap();
    assert_eq!(list.len(), 4, "3 base + 1 disclosure");
    assert_eq!(list[0]["name"], "sig_check_dsc_tbs_700_rsa_pkcs_2048_sha256");
    assert_eq!(list[3]["name"], "compare_age");
    let srs = out["circuits"]["srs_size"].as_u64().unwrap();
    assert!(srs >= 500_000);
    for c in list {
        assert!(srs >= c["size"].as_u64().unwrap());
        let hash = c["hash"].as_str().unwrap();
        assert_eq!(
            c["url"].as_str().unwrap(),
            format!("https://circuits2.zkpassport.id/mainnet/by-hash/{hash}.json")
        );
    }
}

/// A request for no unique identifier gets the hash of the private nullifier in place of its value.
#[test]
fn ffi_request_without_identifier_hides_the_nullifier() {
    let v = load_vectors();
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/zkpassport-utils/tests/fixtures/root-certs-v1.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(fixtures).unwrap()).unwrap();
    let sod_case = &v["sod"].as_array().unwrap()[0];
    let name = sod_case["name"].as_str().unwrap();
    let find = |arr: &str, key: &str| -> Value {
        v[arr].as_array().unwrap().iter().find(|c| c["name"] == key).unwrap().clone()
    };
    let age_case = find("age", &format!("{name}:gte18_no_identifier"));
    let id_case = find("idData", name);
    let integ_case = find("integrity", name);
    let dsc_case = find("dsc", name);

    let request = json!({
        "sod": sod_case["sod_base64"],
        "dg1": b64(&bytes_of(&id_case["dg1"])),
        "certificates": file["certificates"],
        "certs_meta": {
            "version": v["dscMeta"]["version"], "root": v["dscMeta"]["root"],
            "timestamp": v["dscMeta"]["timestamp"], "revocations": v["dscMeta"]["revocations"],
            "masterlists": v["dscMeta"]["masterlists"],
        },
        "query": { "age": { "gte": 18 } },
        "service_scope": "", "service_subscope": "",
        "unique_identifier_type": 4,
        "current_date_timestamp": age_case["current_date"],
        "salts": {
            "dsc": dsc_case["salt"], "id_in": id_case["salt_in"], "id_out": id_case["salt_out"],
            "integrity_in": integ_case["salt_in"],
            "dg1": age_case["salts"]["dg1_salt"], "expiry_date": age_case["salts"]["expiry_date_salt"],
            "dg2_hash": age_case["salts"]["dg2_hash_salt"], "private_nullifier": age_case["salts"]["private_nullifier_salt"],
        },
    });

    let out: Value = serde_json::from_str(&generate_inputs_json(&request.to_string())).unwrap();
    assert!(out["error"].is_null(), "{name}: {}", out["error"]);
    let mut expected_age = age_case["expected"].clone();
    expected_age["service_scope"] = json!("0x0");
    expected_age["service_subscope"] = json!("0x0");
    assert_eq!(disclosure(&out, "compare_age")["inputs"], expected_age, "compare_age inputs");
}

/// A multi-condition query fans out to several disclosure circuits.
#[test]
fn ffi_multi_disclosure_query() {
    let v = load_vectors();
    let fixtures = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/zkpassport-utils/tests/fixtures/root-certs-v1.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(fixtures).unwrap()).unwrap();
    let sod_case = &v["sod"].as_array().unwrap()[0];
    let name = sod_case["name"].as_str().unwrap();
    let id_case = v["idData"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();

    let request = json!({
        "sod": sod_case["sod_base64"],
        "dg1": b64(&bytes_of(&id_case["dg1"])),
        "certificates": file["certificates"],
        "certs_meta": {
            "version": v["dscMeta"]["version"], "root": v["dscMeta"]["root"],
            "timestamp": v["dscMeta"]["timestamp"], "revocations": v["dscMeta"]["revocations"],
            "masterlists": v["dscMeta"]["masterlists"],
        },
        "query": {
            "age": { "gte": 18 },
            "nationality": { "in": ["ZKR", "FRA"] },
            "firstname": { "disclose": true },
            "issuing_country": { "out": ["AFG"] },
        },
        "service_scope": "verifier.example.com", "service_subscope": "",
        "current_date_timestamp": 1789000000,
        "salt": "12345",
    });
    let out: Value = serde_json::from_str(&generate_inputs_json(&request.to_string())).unwrap();
    assert!(out["error"].is_null(), "error: {}", out["error"]);
    // All four requested disclosure circuits present.
    for n in ["compare_age", "inclusion_check_nationality", "disclose_bytes", "exclusion_check_issuing_country"] {
        let _ = disclosure(&out, n);
    }
    assert_eq!(out["disclosures"].as_array().unwrap().len(), 4);
    // committedInputs shapes.
    assert_eq!(disclosure(&out, "inclusion_check_nationality")["committedInputs"]["countries"], json!(["ZKR", "FRA"]));
    assert_eq!(disclosure(&out, "exclusion_check_issuing_country")["committedInputs"]["countries"], json!(["AFG"]));
}

#[test]
fn ffi_facematch_circuit_inputs_assembles() {
    // Real passport (john) from vectors.json + the fixture App Attest attestation.
    // The passport and attestation are unrelated, so this only checks the FFI assembles
    // the full input set (base disclosure + attestation), not a provable witness.
    let v = load_vectors();
    let sod_case = &v["sod"].as_array().unwrap()[0];
    let name = sod_case["name"].as_str().unwrap();
    let find = |arr: &str, key: &str| -> Value {
        v[arr].as_array().unwrap().iter().find(|c| c["name"] == key).unwrap().clone()
    };
    let age_case = find("age", &format!("{name}:gte18"));
    let id_case = find("idData", name);
    let integ_case = find("integrity", name);
    let dsc_case = find("dsc", name);

    let fx_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../zkpassport-core/tests/fixtures/facematch-attestation.json"
    );
    let fx: Value = serde_json::from_str(&std::fs::read_to_string(fx_path).unwrap()).unwrap();

    let request = json!({
        "sod": sod_case["sod_base64"],
        "dg1": b64(&bytes_of(&id_case["dg1"])),
        "service_scope": "verifier.example.com", "service_subscope": "sub",
        "current_date_timestamp": age_case["current_date"],
        "salts": {
            "dsc": dsc_case["salt"], "id_in": id_case["salt_in"], "id_out": id_case["salt_out"],
            "integrity_in": integ_case["salt_in"],
            "dg1": age_case["salts"]["dg1_salt"], "expiry_date": age_case["salts"]["expiry_date_salt"],
            "dg2_hash": age_case["salts"]["dg2_hash_salt"], "private_nullifier": age_case["salts"]["private_nullifier_salt"],
        },
        "attestation": fx["attestation"],
        "clientData": {
            // fixture client_data is base64; convert to hex for the FFI
        },
    });
    // clientData must be hex; decode the fixture base64 → hex.
    let cd = base64::engine::general_purpose::STANDARD.decode(fx["client_data"].as_str().unwrap()).unwrap();
    let mut request = request;
    request["clientData"] = json!(cd.iter().map(|b| format!("{b:02x}")).collect::<String>());

    let out = zkpassport_ffi::facematch_circuit_inputs_json(&request.to_string()).unwrap();
    let obj = out.as_object().unwrap();
    for k in ["comm_in","current_date","salted_dg1","root_key","intermediate_tbs","credential_tbs","auth_data","client_data","environment","app_id","facematch_mode","service_scope","service_subscope","nullifier_secret"] {
        assert!(obj.contains_key(k), "missing {k}");
    }
    assert!(!obj.contains_key("oprf_proof"), "should not have oprf_proof");
    assert!(!obj.contains_key("data"), "should not have data");
    assert_eq!(obj["intermediate_tbs"].as_array().unwrap().len(), 500);
    assert_eq!(obj["credential_tbs"].as_array().unwrap().len(), 1000);
    assert_eq!(obj["app_id"].as_array().unwrap().len(), 100);
    assert_eq!(obj["facematch_mode"].as_u64().unwrap(), 1);
}

/// An Aadhaar request as the App Clip sends it: the QR data in place of the chip data. The
/// base proof is `aadhaar_id`, and the face match is built on the same commitment.
#[test]
fn ffi_aadhaar_request_matches_ts() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/aadhaar.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let case = &vectors["cases"][0];
    let salts = json!({
        "dsc": "0", "id_in": "0", "id_out": "0", "integrity_in": "0",
        "dg1": "3", "expiry_date": "5", "private_nullifier": "11",
        "dg2_hash": "21888242871839275222246405745257275088548364400416034343698204186575808495624",
    });
    let aadhaar = json!({ "signed_data": case["signed_data"], "signature": case["signature"] });
    let request = json!({
        "aadhaar": aadhaar,
        "certificates": case["certs"]["certificates"],
        "certs_meta": {
            "version": case["certs"]["version"], "root": case["certs"]["root"],
            "timestamp": case["certs"]["timestamp"],
        },
        "query": { "age": { "gte": 18 } },
        "service_scope": "demo.zkpassport.id",
        "current_date_timestamp": 1789000000,
        "salts": salts,
    });
    let out: Value = serde_json::from_str(&generate_inputs_json(&request.to_string())).unwrap();
    assert_eq!(out["error"], Value::Null, "{out}");
    assert_eq!(out["aadhaar_id"], case["inputs"]);
    assert_eq!(out["base_circuits"], json!({ "aadhaar_id": "aadhaar_id" }));
    assert_eq!(out["circuits"]["list"], json!(["aadhaar_id", "compare_age"]));
    assert_eq!(disclosure(&out, "compare_age")["inputs"], case["age"]);
    assert_eq!(out["query_result"]["age"]["gte"]["result"], true);

    let fx_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../zkpassport-core/tests/fixtures/facematch-attestation.json"
    );
    let fx: Value = serde_json::from_str(&std::fs::read_to_string(fx_path).unwrap()).unwrap();
    let client_data = base64::engine::general_purpose::STANDARD
        .decode(fx["client_data"].as_str().unwrap())
        .unwrap();
    let facematch = zkpassport_ffi::facematch_circuit_inputs_json(
        &json!({
            "aadhaar": aadhaar,
            "service_scope": "demo.zkpassport.id", "service_subscope": "",
            "current_date_timestamp": 1789000000,
            "salts": salts,
            "attestation": fx["attestation"],
            "clientData": client_data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(facematch["comm_in"], case["age"]["comm_in"]);

    let refused = json!({
        "aadhaar": aadhaar,
        "certificates": case["certs"]["certificates"],
        "certs_meta": request["certs_meta"],
        "query": { "nationality": { "in": ["IND"] } },
        "current_date_timestamp": 1789000000,
        "salts": salts,
    });
    let out: Value = serde_json::from_str(&generate_inputs_json(&refused.to_string())).unwrap();
    assert!(out["error"].as_str().unwrap().contains("nationality"), "{out}");
}

/// The sanctions request as the App Clip sends it: the tree is read from a file and must have
/// the registry's root.
#[test]
fn ffi_sanctions_circuit_inputs_assembles() {
    let v = load_vectors();
    let sod_case = &v["sod"].as_array().unwrap()[0];
    let id_case = v["idData"].as_array().unwrap().iter().find(|c| c["name"] == sod_case["name"]).unwrap();
    let oracle_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../zkpassport-core/tests/fixtures/sanctions-oracle.json"
    );
    let oracle: Value = serde_json::from_str(&std::fs::read_to_string(oracle_path).unwrap()).unwrap();
    let tree_path = std::env::temp_dir().join("zkpassport-ffi-sanctions-tree.json");
    std::fs::write(&tree_path, oracle["serialized_tree"].to_string()).unwrap();
    let request = |expected_root: &Value| {
        json!({
            "sod": sod_case["sod_base64"],
            "dg1": b64(&bytes_of(&id_case["dg1"])),
            "service_scope": "verifier.example.com", "service_subscope": "sub",
            "current_date_timestamp": 1789000000,
            "salt": "0x01",
            "tree_path": tree_path,
            "is_strict": true,
            "expected_root": expected_root,
        })
        .to_string()
    };

    let inputs = zkpassport_ffi::sanctions_circuit_inputs_json(&request(&oracle["root"])).unwrap();

    assert_eq!(inputs["root"], oracle["root"]);
    assert_eq!(inputs["is_strict"], 1);
    assert!(inputs["proofs"].is_object(), "{}", inputs["proofs"]);
    assert!(zkpassport_ffi::sanctions_circuit_inputs_json(&request(&json!("0x01"))).is_err());
}

/// The outer proof request as the App Clip sends it: the subproofs by name, placed with the
/// manifest's hashes.
#[test]
fn ffi_outer_request_names_the_circuit_and_carries_each_subproof() {
    let manifest_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../packages/zkpassport-utils/tests/fixtures/manifest.json"
    );
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(manifest_path).unwrap()).unwrap();
    let names = [
        "sig_check_dsc_tbs_700_rsa_pkcs_2048_sha256",
        "sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256",
        "data_check_integrity_sha256",
        "compare_age",
    ];
    let subproofs: Vec<Value> = (1u8..)
        .zip(names)
        .map(|(fill, name)| json!({ "name": name, "proof": hex::encode([fill; 320]), "vkey": b64(&[fill; 64]) }))
        .collect();
    let request = json!({ "subproofs": subproofs, "manifest": manifest, "evm": false, "chain_id": 1 });

    let outer: Value =
        serde_json::from_str(&zkpassport_ffi::build_outer_request_json(&request.to_string())).unwrap();

    assert_eq!(outer["error"], Value::Null, "{outer}");
    assert_eq!(outer["circuit_name"], "outer_count_4");
    assert_eq!(outer["circuit_registry_root"], manifest["root"]);
    let outer_circuit_hash = manifest["circuits"]["outer_count_4"]["hash"].as_str().unwrap();
    assert_eq!(
        outer["outer_circuit_url"],
        format!("https://circuits2.zkpassport.id/mainnet/by-hash/{outer_circuit_hash}.json")
    );
    let age_proof = &outer["inputs"]["disclosure_proofs"][0];
    assert_eq!(age_proof["key_hash"], manifest["circuits"]["compare_age"]["hash"]);
    assert_eq!(age_proof["proof"].as_array().unwrap().len(), 2, "10 fields less 8 public inputs");
    assert_eq!(age_proof["proof"][0], format!("0x{}", "04".repeat(32)));
    assert_eq!(age_proof["vkey"].as_array().unwrap().len(), 2);
}
