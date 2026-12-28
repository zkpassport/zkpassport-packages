//! The Android side of a face match and of an ID read by camera: the proof inputs made from a hardware
//! key's certificates and Play Integrity's verdict.
//!
//! A port of `parseAndroidAttestationInputs` and `getFaceMatchCircuit` in the mobile app
//! (`src/services/facematch/circuit-input-generator.ts`, `src/lib/circuit-matcher.ts`) and of
//! `getAttestationRevocationProofs` in `@zkpassport/utils` 0.44.0.

use crate::barrett::redc_limbs_from_bytes;
use crate::bytes::{left_pad_with_zeros, right_pad_with_zeros};
use crate::der::{Reader, Tlv};
use crate::facematch::{
    child, ecdsa_signature_bytes, facematch_mode_from_client_data, pack_and_hash_poseidon2, subject_public_key_bits,
    tbs_bytes,
};
use crate::merkle::MerkleTree;
use crate::sanctions::bn254_modulus_minus_one;
use num_bigint::BigUint;
use num_traits::Zero;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The key Google signs the ZKPassport app's Play Integrity verdicts with, x then y (P-256). Each app
/// has its own in the Play Console, so another app's verdicts need that app's key here.
const PLAY_INTEGRITY_PUBLIC_KEY: [u8; 64] = [
    107, 48, 114, 237, 199, 76, 241, 189, 65, 24, 76, 66, 69, 105, 215, 118, 99, 120, 95, 228, 115, 59, 132, 26,
    127, 164, 243, 248, 131, 236, 116, 92, 128, 65, 122, 29, 121, 206, 219, 126, 163, 96, 28, 35, 13, 89, 99, 254,
    38, 211, 6, 124, 148, 77, 5, 49, 23, 104, 193, 198, 191, 90, 73, 156,
];

const ECDSA_INTERMEDIATE_TBS_MAX_LEN: usize = 700;
const RSA_INTERMEDIATE_TBS_MAX_LEN: usize = 1000;
const CREDENTIAL_TBS_MAX_LEN: usize = 1000;
const CLIENT_DATA_MAX_LEN: usize = 169;
const APP_ID_MAX_LEN: usize = 100;
const INTEGRITY_TOKEN_MAX_LEN: usize = 1024;
const REVOCATION_TREE_DEPTH: usize = 20;

/// A face match signed by a hardware key of the phone, with Play Integrity's verdict on the app and
/// the phone.
pub struct AndroidAttestation<'a> {
    /// The key's certificates as the keystore gives them: the key's own first, Google's root last (DER).
    pub key_certificates: &'a [Vec<u8>],
    /// The key's signature over the hash of the client data (DER).
    pub signature: &'a [u8],
    /// Play Integrity's verdict (JSON), in the exact bytes Google signed.
    pub integrity_token: &'a [u8],
    /// Google's signature over the verdict: r then s, 64 bytes.
    pub integrity_token_signature: &'a [u8],
}

/// What the face match and camera-read ID circuits need of an Android attestation, and what the proof
/// shows of it.
pub struct AndroidAttestationInputs {
    /// The part of the circuits' names for this chain of certificates, as in
    /// `rk_ecdsa_ik_count_1_ik_ecdsa_p256_sha256`.
    pub chain_name: String,
    /// The inputs both circuits take.
    pub inputs: Map<String, Value>,
    pub is_rsa_root: bool,
    pub is_production: bool,
    pub app_id: String,
    pub facematch_mode: u8,
    pub revocation_root: String,
    /// When Google made the verdict, in seconds, as the circuits read it.
    pub verdict_time: u64,
}

enum PublicKey {
    Rsa { modulus: Vec<u8> },
    Ecdsa { x_then_y: Vec<u8> },
}

impl PublicKey {
    fn bytes(&self) -> &[u8] {
        match self {
            PublicKey::Rsa { modulus } => modulus,
            PublicKey::Ecdsa { x_then_y } => x_then_y,
        }
    }

    fn is_rsa(&self) -> bool {
        matches!(self, PublicKey::Rsa { .. })
    }

    /// As the circuit names say it: `rsa_4096`, `ecdsa_p384`.
    fn circuit_name_part(&self) -> String {
        match self {
            PublicKey::Rsa { modulus } => format!("rsa_{}", modulus.len() * 8),
            PublicKey::Ecdsa { x_then_y } => format!("ecdsa_p{}", x_then_y.len() * 4),
        }
    }
}

struct Certificate<'a> {
    der: &'a [u8],
    key: PublicKey,
}

impl<'a> Certificate<'a> {
    fn read(der: &'a [u8]) -> Result<Self, String> {
        let key_bits = subject_public_key_bits(der)?;
        // An EC point here is 65 or 97 bytes, an RSA key is far longer
        let key = if key_bits.len() > 129 {
            let rsa_key = Reader::new(&key_bits).read()?;
            PublicKey::Rsa { modulus: child(&rsa_key, 0, "RSA modulus")?.as_biguint().to_bytes_be() }
        } else if key_bits.first() == Some(&0x04) && (key_bits.len() == 65 || key_bits.len() == 97) {
            PublicKey::Ecdsa { x_then_y: key_bits[1..].to_vec() }
        } else {
            return Err(format!("unexpected public key of {} bytes", key_bits.len()));
        };
        Ok(Self { der, key })
    }

    fn parts(&self) -> Result<Vec<Tlv<'a>>, String> {
        Reader::new(self.der).read()?.children()
    }

    /// The issuer's signature: an RSA signature as it is, an ECDSA one as r then s with a low s.
    fn signature(&self) -> Result<Vec<u8>, String> {
        let parts = self.parts()?;
        let signature = parts.get(2).ok_or("certificate: missing signature")?.bit_string_bytes()?;
        if signature.len() > 129 {
            Ok(signature.to_vec())
        } else {
            ecdsa_signature_bytes(signature)
        }
    }

    /// The hash the issuer signed this certificate with, as the circuit names say it.
    fn signature_hash(&self) -> Result<&'static str, String> {
        let parts = self.parts()?;
        let algorithm = parts.get(1).ok_or("certificate: missing signature algorithm")?;
        let oid = child(algorithm, 0, "signature algorithm")?.as_oid()?;
        Ok(match oid.as_str() {
            "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" => "sha1",
            "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => "sha224",
            "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => "sha256",
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "sha384",
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "sha512",
            other => return Err(format!("unknown signature algorithm {other}")),
        })
    }

    fn serial_number(&self) -> Result<BigUint, String> {
        let tbs = Reader::new(self.der).read().and_then(|certificate| child(&certificate, 0, "tbsCertificate"))?;
        let fields = tbs.children()?;
        let has_version = fields.first().is_some_and(|field| field.tag == 0xa0);
        let serial = fields.get(usize::from(has_version)).ok_or("certificate: missing serial number")?;
        Ok(serial.expect_tag(0x02, "serial number")?.as_biguint())
    }

    fn padded_tbs(&self, max_len: usize) -> Result<Vec<u8>, String> {
        padded(&tbs_bytes(self.der)?, max_len, "certificate")
    }
}

fn padded(bytes: &[u8], max_len: usize, what: &str) -> Result<Vec<u8>, String> {
    if bytes.len() > max_len {
        return Err(format!("{what} is {} bytes, more than the {max_len} the circuit takes", bytes.len()));
    }
    Ok(right_pad_with_zeros(bytes, max_len))
}

/// Play Integrity's verdict, as far as the proof inputs need it.
#[derive(Deserialize)]
struct IntegrityVerdict {
    #[serde(rename = "requestDetails")]
    request: RequestDetails,
    #[serde(rename = "appIntegrity")]
    app: AppIntegrity,
    #[serde(rename = "deviceIntegrity")]
    device: DeviceIntegrity,
}

#[derive(Deserialize)]
struct RequestDetails {
    #[serde(rename = "timestampMillis")]
    timestamp_millis: String,
}

#[derive(Deserialize)]
struct AppIntegrity {
    #[serde(rename = "packageName")]
    package_name: String,
    #[serde(rename = "appRecognitionVerdict")]
    recognition_verdict: String,
}

#[derive(Deserialize)]
struct DeviceIntegrity {
    #[serde(rename = "deviceRecognitionVerdict", default)]
    recognition_verdict: Vec<String>,
}

impl IntegrityVerdict {
    /// The circuit's rule: the app came from Google Play unchanged, and the phone passes Google's checks.
    fn is_production(&self) -> bool {
        self.app.recognition_verdict == "PLAY_RECOGNIZED"
            && self
                .device
                .recognition_verdict
                .iter()
                .any(|verdict| verdict == "MEETS_DEVICE_INTEGRITY" || verdict == "MEETS_STRONG_INTEGRITY")
    }
}

pub fn android_attestation_inputs(
    attestation: &AndroidAttestation,
    client_data: &[u8],
) -> Result<AndroidAttestationInputs, String> {
    let certificates: Vec<Certificate> =
        attestation.key_certificates.iter().map(|der| Certificate::read(der)).collect::<Result<_, _>>()?;
    let [credential, below_root @ .., root] = certificates.as_slice() else {
        return Err("the key has no certificate chain".into());
    };
    if below_root.is_empty() {
        return Err("the key's certificate chain has no intermediate certificate".into());
    }
    // The circuit takes the chain from the root down to the key
    let intermediates: Vec<&Certificate> = below_root.iter().rev().collect();

    let mut inputs = Map::new();
    inputs.insert("root_key".into(), json!(root.key.bytes()));
    if root.key.is_rsa() {
        inputs.insert("root_key_redc_param".into(), json!(redc_limbs_from_bytes(root.key.bytes())));
    }

    let serials: Vec<BigUint> = intermediates.iter().map(|certificate| certificate.serial_number()).collect::<Result<_, _>>()?;
    let revocation = revocation_proofs(&serials)?;
    let mut intermediate_names = Vec::new();
    for (position, certificate) in intermediates.iter().enumerate() {
        let input = |field: &str| format!("intermediate_{}_{field}", position + 1);
        let tbs_max_len =
            if certificate.key.is_rsa() { RSA_INTERMEDIATE_TBS_MAX_LEN } else { ECDSA_INTERMEDIATE_TBS_MAX_LEN };
        inputs.insert(input("sig"), json!(certificate.signature()?));
        inputs.insert(input("tbs"), json!(certificate.padded_tbs(tbs_max_len)?));
        inputs.insert(input("key"), json!(certificate.key.bytes()));
        if certificate.key.is_rsa() {
            inputs.insert(input("key_redc_param"), json!(redc_limbs_from_bytes(certificate.key.bytes())));
        }
        inputs.insert(input("revocation_proof"), revocation.proofs[position].clone());
        // The hash a certificate signs with is written in the certificate below it
        let signed_certificate = intermediates.get(position + 1).copied().unwrap_or(credential);
        intermediate_names
            .push(format!("ik_{}_{}", certificate.key.circuit_name_part(), signed_certificate.signature_hash()?));
    }
    inputs.insert("revocation_root".into(), json!(revocation.root));

    let PublicKey::Ecdsa { x_then_y: credential_key } = &credential.key else {
        return Err("the hardware key is not an elliptic curve key".into());
    };
    inputs.insert("credential_key".into(), json!(credential_key));
    inputs.insert("credential_sig".into(), json!(credential.signature()?));
    inputs.insert("credential_tbs".into(), json!(credential.padded_tbs(CREDENTIAL_TBS_MAX_LEN)?));
    inputs.insert("client_data".into(), json!(padded(client_data, CLIENT_DATA_MAX_LEN, "the client data")?));
    inputs.insert("client_data_sig".into(), json!(ecdsa_signature_bytes(attestation.signature)?));

    let verdict: IntegrityVerdict = serde_json::from_slice(attestation.integrity_token)
        .map_err(|error| format!("Play Integrity's verdict could not be read: {error}"))?;
    let verdict_time = verdict
        .request
        .timestamp_millis
        .parse::<u64>()
        .map_err(|_| "Play Integrity's verdict has no valid time")?
        / 1000;
    let app_id = verdict.app.package_name.clone();
    inputs.insert("environment".into(), json!(u8::from(verdict.is_production())));
    inputs.insert("app_id".into(), json!(padded(app_id.as_bytes(), APP_ID_MAX_LEN, "the app id")?));
    inputs.insert(
        "integrity_token".into(),
        json!(padded(attestation.integrity_token, INTEGRITY_TOKEN_MAX_LEN, "Play Integrity's verdict")?),
    );
    inputs.insert("integrity_token_signature".into(), json!(attestation.integrity_token_signature));
    inputs.insert("play_integrity_public_key".into(), json!(PLAY_INTEGRITY_PUBLIC_KEY.as_slice()));

    let root_type = if root.key.is_rsa() { "rsa" } else { "ecdsa" };
    Ok(AndroidAttestationInputs {
        chain_name: format!("rk_{root_type}_ik_count_{}_{}", intermediates.len(), intermediate_names.join("_")),
        inputs,
        is_rsa_root: root.key.is_rsa(),
        is_production: verdict.is_production(),
        app_id,
        facematch_mode: facematch_mode_from_client_data(client_data)?,
        revocation_root: revocation.root,
        verdict_time,
    })
}

/// The hash of the Play Integrity key, which the proof shows and verifiers compare with the key
/// they expect for the app.
pub fn play_integrity_public_key_hash() -> Vec<u8> {
    left_pad_with_zeros(&pack_and_hash_poseidon2(&PLAY_INTEGRITY_PUBLIC_KEY), 32)
}

/// The nonce of the Play Integrity request for a face match: it ties Google's verdict to the
/// hardware key's signature over the hash of the client data. 32 bytes.
pub fn play_integrity_nonce(client_data_hash: &[u8], signature: &[u8]) -> Result<Vec<u8>, String> {
    let mut signed = client_data_hash.to_vec();
    signed.extend(ecdsa_signature_bytes(signature)?);
    Ok(Sha256::digest(signed).to_vec())
}

struct RevocationProofs {
    root: String,
    /// One per serial number, as the circuits' `assert_serial_not_revoked` takes it.
    proofs: Vec<Value>,
}

/// Shows that no serial number is among the revoked ones. No revoked serial is published yet, so
/// the tree holds only its two ends, as in the mobile app.
fn revocation_proofs(serials: &[BigUint]) -> Result<RevocationProofs, String> {
    let ends = [BigUint::zero(), bn254_modulus_minus_one()];
    let tree = MerkleTree::new(REVOCATION_TREE_DEPTH, BigUint::zero(), &ends);
    let node = |value: &BigUint| format!("0x{value:064x}");
    let inclusion = |index: usize| {
        json!({
            "leaf": node(&ends[index]),
            "leaf_index": node(&BigUint::from(index)),
            "sibling_path": tree.siblings(index).iter().map(node).collect::<Vec<_>>(),
        })
    };
    let proofs = serials
        .iter()
        .map(|serial| {
            if *serial <= ends[0] || *serial >= ends[1] {
                return Err("a certificate's serial number is outside the revocation tree".to_string());
            }
            Ok(json!({ "left": inclusion(0), "right": inclusion(1) }))
        })
        .collect::<Result<_, _>>()?;
    Ok(RevocationProofs { root: node(tree.root()), proofs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_empty_revocation_tree_has_the_root_verifiers_accept() {
        // EMPTY_ATTESTATION_REVOCATION_ROOT in @zkpassport/utils
        let revocation = revocation_proofs(&[BigUint::from(0x1234u32)]).unwrap();
        assert_eq!(revocation.root, "0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525");
        assert_eq!(revocation.proofs[0]["left"]["sibling_path"].as_array().unwrap().len(), REVOCATION_TREE_DEPTH);
        assert_eq!(
            revocation.proofs[0]["right"]["leaf"],
            "0x2523648240000001ba344d80000000086121000000000013a700000000000012"
        );
        assert!(revocation_proofs(&[BigUint::zero()]).is_err());
    }

    #[test]
    fn the_play_integrity_key_has_the_hash_verifiers_pin() {
        // GOOGLE_PLAY_INTEGRITY_PUBKEY_HASH in @zkpassport/utils
        assert_eq!(
            hex::encode(play_integrity_public_key_hash()),
            "12e3dc7cc8fec0205b51ff21825630865028f3be5bc64a6eec9ee5e71221319f"
        );
    }
}
