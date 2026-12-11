//! An ID read by camera. It has no chip to sign its data, so the phone's attestation of the MRZ
//! it read and of the photo it matched the face against stands in for the chip's signatures.
//!
//! A port of `circuits/attested-id.ts` in `@zkpassport/utils`, and of `chiplessPassport.ts` and
//! `attestedIdInputs.ts` in the mobile app.

use crate::bytes::{pack_be_bytes_into_field_elems, right_pad_with_zeros};
use crate::commitments::IntegrityToDisclosureSalts;
use crate::disclosure::app_attest_inputs;
use crate::facematch::FacematchAttestationInputs;
use crate::facematch_android::AndroidAttestationInputs;
use crate::integrity::DG1_INPUT_SIZE;
use crate::poseidon2::poseidon2_hash;
use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The circuit of an iPhone's base proof.
pub const IOS_CIRCUIT_NAME: &str = "attested_id_ios";

/// The circuit of an Android phone's base proof, which depends on the phone's chain of certificates.
pub fn android_circuit_name(chain_name: &str) -> String {
    format!("attested_id_android_{chain_name}")
}

/// The EVM one commits to the attestation in the way a contract can check.
pub fn circuit_variant(name: &str, evm: bool) -> String {
    format!("{name}{}", if evm { "_evm" } else { "" })
}

const TD3_DG1_HEADER: [u8; 5] = [0x61, 0x5b, 0x5f, 0x1f, 0x58];
const TD1_DG1_HEADER: [u8; 5] = [0x61, 0x5d, 0x5f, 0x1f, 0x5a];
const NULLIFIER_DOCUMENT_NUMBER_LENGTH: usize = 24;
const FILLER: u8 = b'<';

/// The DG1 a chip would hold for this MRZ: a passport's two lines of 44 characters, which start with
/// "P", or a card's three lines of 30, which start with "I", "A" or "C".
pub fn dg1_from_mrz(mrz: &str) -> Result<Vec<u8>, String> {
    let header = match (mrz.len(), mrz.as_bytes().first()) {
        (88, Some(b'P')) => TD3_DG1_HEADER,
        (90, Some(b'I' | b'A' | b'C')) => TD1_DG1_HEADER,
        _ => return Err("the MRZ is not a passport's or an ID card's".into()),
    };
    Ok([header.as_slice(), mrz.as_bytes()].concat())
}

/// The hash of the ID's photo, in the bytes the camera read gave.
pub fn portrait_hash(portrait: &[u8]) -> Vec<u8> {
    Sha256::digest(portrait).to_vec()
}

/// What the phone attests for a camera-read ID, in the place of a chip ID's photo hash.
pub fn attested_digest(dg1: &[u8], portrait_hash: &[u8]) -> Vec<u8> {
    let mut attested = right_pad_with_zeros(dg1, DG1_INPUT_SIZE);
    attested.extend_from_slice(portrait_hash);
    Sha256::digest(attested).to_vec()
}

/// The secret a camera-read ID's unique identifiers are made from: the issuing country, the whole
/// document number and the date of birth, which carry checksums and read the same every time.
pub fn private_nullifier(dg1: &[u8]) -> BigUint {
    let dg1 = right_pad_with_zeros(dg1, DG1_INPUT_SIZE);
    let mrz = &dg1[5..];
    // A card fills the last two bytes the circuits take, a passport leaves them 0
    let is_card = dg1[93] != 0 && dg1[94] != 0;
    let (number_start, birth_date_start) = if is_card { (5, 30) } else { (44, 57) };

    let mut document_number = [FILLER; NULLIFIER_DOCUMENT_NUMBER_LENGTH];
    document_number[..9].copy_from_slice(&mrz[number_start..number_start + 9]);
    // A card's number of more than 9 characters goes on in the optional data
    if is_card && mrz[14] == FILLER {
        document_number[9..].copy_from_slice(&mrz[15..15 + NULLIFIER_DOCUMENT_NUMBER_LENGTH - 9]);
    }
    let issuing_country = if &mrz[2..5] == b"D<<" { b"DEU" } else { &mrz[2..5] };

    let fields =
        [b"ATTESTED_ID", issuing_country, &document_number, &mrz[birth_date_start..birth_date_start + 6]].concat();
    poseidon2_hash(&pack_be_bytes_into_field_elems(&fields, 31))
}

/// The inputs of the `attested_id_ios` circuit: the one base proof of a camera-read ID.
/// `attestation` is App Attest's, over client data that names `attested_digest`.
pub fn ios_inputs(
    mrz: &str,
    portrait: &[u8],
    salts: &IntegrityToDisclosureSalts,
    attestation: &FacematchAttestationInputs,
) -> Result<Value, String> {
    let mut inputs = id_inputs(mrz, portrait, salts)?;
    inputs.extend(app_attest_inputs(attestation));
    Ok(Value::Object(inputs))
}

/// The inputs of an `attested_id_android_*` circuit: the one base proof of a camera-read ID.
/// `attestation` is the hardware key's, over client data that names `attested_digest`.
pub fn android_inputs(
    mrz: &str,
    portrait: &[u8],
    salts: &IntegrityToDisclosureSalts,
    attestation: &AndroidAttestationInputs,
) -> Result<Value, String> {
    let mut inputs = id_inputs(mrz, portrait, salts)?;
    inputs.extend(attestation.inputs.clone());
    // The proof is dated by Google's verdict, so verifiers measure the age of the face scan
    inputs.insert("current_date".into(), json!(attestation.verdict_time));
    Ok(Value::Object(inputs))
}

/// The inputs about the ID, the same for both phones.
fn id_inputs(mrz: &str, portrait: &[u8], salts: &IntegrityToDisclosureSalts) -> Result<Map<String, Value>, String> {
    let dg1 = dg1_from_mrz(mrz)?;
    Ok(Map::from_iter([
        (
            "salted_dg1".into(),
            json!({
                "salt": field_hex(&salts.dg1_salt),
                "value": right_pad_with_zeros(&dg1, DG1_INPUT_SIZE),
                "hash": "0x0",
            }),
        ),
        ("expiry_date_salt".into(), json!(field_hex(&salts.expiry_date_salt))),
        ("dg2_hash_salt".into(), json!(field_hex(&salts.dg2_hash_salt))),
        ("private_nullifier_salt".into(), json!(field_hex(&salts.private_nullifier_salt))),
        ("portrait_hash".into(), json!(portrait_hash(portrait))),
    ]))
}

/// A salt as the field element the commitments hash. The public salt is a SHA-256 and can be above
/// the field's size.
fn field_hex(salt: &BigUint) -> String {
    format!("0x{:x}", salt % BigUint::from(Fr::MODULUS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::IdSource;
    use crate::dsc::PackagedCertsMeta;
    use crate::input_gen::{generate_inputs, InputGenSalts, InputsRequest};

    // The samples and expected values of the circuits' own tests (`attested_to_disclosure_commitment`)
    const PASSPORT_MRZ: &str =
        "P<FRADOE<<JANE<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<X12345678<FRA9002016F3004035<<<<<<<<<<<<<<04";
    const CARD_MRZ: &str =
        "I<UTOD231458907<<<<<<<<<<<<<<<7408122F1204159UTO<<<<<<<<<<<6ERIKSSON<<ANNA<MARIA<<<<<<<<<<";

    fn nullifier_of(mrz: &str) -> String {
        format!("{:064x}", private_nullifier(&dg1_from_mrz(mrz).unwrap()))
    }

    #[test]
    fn the_disclosure_proofs_of_a_camera_read_start_from_the_commitment_the_circuit_outputs() {
        let unused = || BigUint::from(0u8);
        let salts = InputGenSalts {
            dsc_salt: unused(),
            id_salt_in: unused(),
            id_salt_out: unused(),
            integrity_salt_in: unused(),
            disclosure: IntegrityToDisclosureSalts {
                dg1_salt: 1u8.into(),
                expiry_date_salt: 2u8.into(),
                dg2_hash_salt: 3u8.into(),
                private_nullifier_salt: 4u8.into(),
            },
        };
        let request = InputsRequest {
            id: IdSource::CameraRead { mrz: PASSPORT_MRZ, portrait: b"portrait" },
            certificates: None,
            certs_meta: &PackagedCertsMeta { version: 1, root: "", timestamp: 0, revocations: &[], masterlists: &[] },
            csca: None,
            cert_leaves: None,
            query: &json!({ "age": { "gte": 18 } }),
            evm: false,
            attested_id_circuit: Some(IOS_CIRCUIT_NAME),
            nullifier_secret: unused(),
            oprf_proof: None,
            hide_nullifier: false,
            service_scope: "client.example",
            service_subscope: "signup",
            current_date_timestamp: 1_790_000_000,
            manifest: None,
            chain_id: 1,
        };

        let inputs = generate_inputs(&request, &salts).unwrap();

        assert_eq!(inputs["circuits"]["list"], json!(["attested_id_ios", "compare_age"]));
        assert_eq!(
            inputs["disclosures"][0]["inputs"]["comm_in"],
            "0x2835c00a0035ee2e89cceb33c9f4d08020df39f910b3bb36a1d27bcebc258410"
        );
    }

    #[test]
    fn a_salt_above_the_field_size_reaches_the_circuit_as_the_value_the_commitment_hashes() {
        let field_size =
            BigUint::parse_bytes(b"30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001", 16).unwrap();
        assert_eq!(field_hex(&(field_size * 3u8 + 5u8)), "0x5");
    }

    #[test]
    fn the_unique_id_secret_reads_each_kind_of_mrz_as_the_circuit_does() {
        let german_passport = PASSPORT_MRZ.replacen("FRA", "D<<", 1);
        // "D23145890" goes on as "7342" in the optional data, with no checksum after the first part
        let card_with_long_number = CARD_MRZ.replacen("7<<<<<", "<7342<", 1);

        assert_eq!(nullifier_of(PASSPORT_MRZ), "1d7dc5da5df5c2bd5557d57aba828043a2b90eaf96d623c0e8ab49720ef7542e");
        assert_eq!(nullifier_of(CARD_MRZ), "2cb827c084093276ffc846f806d1c6b1c27b7fbd0f1ee0008d4778c66b95268a");
        assert_eq!(nullifier_of(&german_passport), "1f180760db638ff2c74cb7f862f10f4b19a76b742e307d714ac975acd736a6ca");
        assert_eq!(
            nullifier_of(&card_with_long_number),
            "065ac3643fddb079f4ba4dc9581aeb6985adeef1e48c2bba91dc5e69da45b8fb"
        );
    }
}
