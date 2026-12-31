// C ABI for zkpassport-core (built from zkpassport-packages/rust).
// See crates/zkpassport-ffi/src/lib.rs for the JSON request/response contract.

#ifndef ZKPASSPORT_FFI_H
#define ZKPASSPORT_FFI_H

#ifdef __cplusplus
extern "C" {
#endif

// Generate all circuit inputs (dsc, id_data, integrity, age) from raw passport
// data. Takes and returns JSON strings. The returned string must be freed with
// zkpassport_free_string.
char *zkpassport_generate_inputs(const char *request_json);

// Free a string returned by zkpassport_generate_inputs.
void zkpassport_free_string(char *s);

// Build the outer/compression cloud-prover request inputs (compressed modes).
// Free result with zkpassport_free_string.
char *zkpassport_build_outer_request(const char *request_json);

// Facematch (clip): build client_data to App-Attest-sign.
// Request {appVersion,mode,dg2Hash(hex),dg2Faceprint[128],cosine,threshold?};
// response {clientData(hex),clientDataHashB64,dg2FaceprintHash(hex)}.
// Free result with zkpassport_free_string.
char *zkpassport_facematch_client_data(const char *request_json);

// Facematch (clip): attestation witness fields.
// Request {attestation(base64|hex),clientData(hex)}; response = witness fields.
// Free result with zkpassport_free_string.
char *zkpassport_facematch_attestation_inputs(const char *request_json);

// Facematch (clip): full circuit inputs (base disclosure + attestation), padded to
// the circuit ABI. Request {sod,dg1,dg2_hash?/dg2?,service_scope,service_subscope,
// nullifier_secret?,current_date_timestamp,salt?/salts?,attestation,clientData}.
// Free result with zkpassport_free_string.
char *zkpassport_facematch_circuit_inputs(const char *request_json);

// Sanctions (clip): exclusion_check_sanctions inputs (disclosure base + merkle non-membership
// proofs). Request = passport fields + {tree_path (local file with the tree JSON), is_strict}.
// Free result with zkpassport_free_string.
char *zkpassport_sanctions_circuit_inputs(const char *request_json);

// Registry URL helpers (returned strings must be freed with zkpassport_free_string).
char *zkpassport_manifest_url(unsigned long long chain_id, const char *version);
char *zkpassport_certificates_url(unsigned long long chain_id, const char *root);

// Latest certificate, circuit and sanctions roots of a chain's registry. The first returns
// {url, body} to POST as JSON; pass the reply to the second, which returns
// {certificates_root, circuits_root, sanctions_root}. Both return {error} on failure.
// Free results with zkpassport_free_string.
char *zkpassport_latest_roots_request(unsigned long long chain_id);
char *zkpassport_parse_latest_roots(const char *reply_json);

// The query of the SDKs' createRequest, as zkpassport_generate_inputs reads it.
// Request {query, bind?}; response {query} or {error}. Free result with zkpassport_free_string.
char *zkpassport_to_wire_query(const char *request_json);

// Bridge protocol (stateless; all hex strings; free results with zkbridge_free).
// envelope_version is the request link's `bv`, or 1 when the link has none.
char *zkbridge_pubkey(const char *verifier_pub_hex, const char *secret_hex);
char *zkbridge_connect_url(const char *base_url, const char *verifier_pub_hex,
                           const char *secret_hex, const char *entropy_hex,
                           unsigned int envelope_version);
char *zkbridge_encrypt(const char *verifier_pub_hex, const char *secret_hex,
                       const char *method, const char *params_json,
                       const char *entropy_hex, unsigned int envelope_version);
char *zkbridge_decrypt(const char *verifier_pub_hex, const char *secret_hex,
                       const char *frame_json, unsigned int envelope_version);
void zkbridge_free(char *s);


#ifdef __cplusplus
}
#endif

#endif // ZKPASSPORT_FFI_H
