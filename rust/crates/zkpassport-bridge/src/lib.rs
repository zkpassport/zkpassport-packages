//! ZKPassport bridge protocol — wire-compatible with `@obsidion/bridge` v0.13
//! (the channel between the prover device and the verifier SDK).
//!
//! Pure protocol layer: no sockets, no IO. The platform owns the WebSocket and
//! feeds frames in/out. Standalone by design so it can move to the bridge repo.
//!
//! Protocol facts (from the TS source; keep exactly):
//! - secp256k1 ECDH; pubkeys 33-byte compressed, hex on the wire.
//! - Envelope version 1: AES-256-GCM key = FIRST 32 BYTES of the raw compressed
//!   shared point (parity byte + 31 bytes of X) — no KDF. Nonce =
//!   sha256(bridge_id_hex_string)[0..12], constant per session.
//! - Envelope version 2: `0x02 ‖ nonce(12) ‖ ciphertext ‖ tag`, a fresh nonce per
//!   message. One key per direction: HKDF-SHA256(ikm = X of the shared point,
//!   salt = creator pubkey ‖ joiner pubkey, info = "obsidion-bridge v2 <direction>").
//!   AAD = `0x02 ‖ direction ‖ outer JSON-RPC id` (0x01 creator→joiner, 0x02 joiner→creator).
//! - The request link picks the version (`bv`); the handshake announces it as `v`.
//! - Inner messages: deflate(JSON) → base64, always chunk-tagged; outer frame
//!   is plaintext JSON-RPC `encryptedMessage` with base64 ciphertext payload.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hkdf::Hkdf;
use k256::ecdh::diffie_hellman;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub struct BridgeSession {
    /// bridge id = verifier (creator) compressed pubkey hex = QR `t`
    pub bridge_id: String,
    pub our_pubkey_hex: String,
    cipher: Cipher,
}

enum Cipher {
    V1 { key: [u8; 32], nonce: [u8; 12] },
    V2 { send_key: [u8; 32], receive_key: [u8; 32] },
}

const ENVELOPE_V2: u8 = 0x02;
const CREATOR_TO_JOINER: u8 = 0x01;
const JOINER_TO_CREATOR: u8 = 0x02;

fn associated_data(direction: u8, message_id: &str) -> Vec<u8> {
    [&[ENVELOPE_V2, direction], message_id.as_bytes()].concat()
}

fn seal_v2(
    key: &[u8; 32],
    nonce: &[u8; 12],
    direction: u8,
    message_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let aad = associated_data(direction, message_id);
    let sealed = Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: &aad })
        .map_err(|e| e.to_string())?;
    Ok([&[ENVELOPE_V2][..], nonce, &sealed].concat())
}

fn open_v2(
    key: &[u8; 32],
    direction: u8,
    message_id: &str,
    envelope: &[u8],
) -> Result<Vec<u8>, String> {
    if envelope.len() < 1 + 12 + 16 || envelope[0] != ENVELOPE_V2 {
        return Err("not a version 2 envelope".into());
    }
    let aad = associated_data(direction, message_id);
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(&envelope[1..13]), Payload { msg: &envelope[13..], aad: &aad })
        .map_err(|e| e.to_string())
}

fn message_nonce(entropy: &[u8; 32], label: &[u8], index: usize) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(label);
    hasher.update(entropy);
    hasher.update((index as u64).to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&hasher.finalize()[..12]);
    nonce
}

fn hex_id(entropy: &[u8]) -> String {
    hex::encode(&entropy[..16])
}

impl BridgeSession {
    /// `verifier_pubkey_hex` = QR `p` (== `t`); `our_secret` = 32 random bytes
    /// from the platform (SecRandomCopyBytes etc.); `envelope_version` = QR `bv`,
    /// or 1 when the link has none.
    pub fn new(
        verifier_pubkey_hex: &str,
        our_secret: &[u8; 32],
        envelope_version: u32,
    ) -> Result<Self, String> {
        let secret = SecretKey::from_slice(our_secret).map_err(|e| e.to_string())?;
        let remote = PublicKey::from_sec1_bytes(
            &hex::decode(verifier_pubkey_hex).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        // Raw compressed shared point, truncated to 32 bytes (TS: getSharedSecret().slice(0,32))
        let shared = diffie_hellman(secret.to_nonzero_scalar(), remote.as_affine());
        // k256's diffie_hellman returns only X; TS noble returns the compressed
        // point (parity ‖ X) — reconstruct it to match byte-for-byte.
        let shared_point = PublicKey::from_affine(
            (k256::ProjectivePoint::from(remote.as_affine()) * *secret.to_nonzero_scalar())
                .to_affine(),
        )
        .map_err(|e| e.to_string())?;
        let compressed = shared_point.to_encoded_point(true);
        let mut key = [0u8; 32];
        key.copy_from_slice(&compressed.as_bytes()[..32]);

        let our_pub = secret.public_key().to_encoded_point(true);
        let cipher = match envelope_version {
            1 => {
                let nonce_full = Sha256::digest(verifier_pubkey_hex.as_bytes());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&nonce_full[..12]);
                Cipher::V1 { key, nonce }
            }
            2 => {
                let salt = [remote.to_encoded_point(true).as_bytes(), our_pub.as_bytes()].concat();
                let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes());
                let derive = |direction: &str| -> Result<[u8; 32], String> {
                    let mut key = [0u8; 32];
                    hkdf.expand(format!("obsidion-bridge v2 {direction}").as_bytes(), &mut key)
                        .map_err(|e| e.to_string())?;
                    Ok(key)
                };
                Cipher::V2 {
                    send_key: derive("joiner-to-creator")?,
                    receive_key: derive("creator-to-joiner")?,
                }
            }
            other => return Err(format!("unsupported envelope version: {other}")),
        };
        Ok(Self {
            bridge_id: verifier_pubkey_hex.to_string(),
            our_pubkey_hex: hex::encode(our_pub.as_bytes()),
            cipher,
        })
    }

    /// `message_id` is the id of the outer JSON-RPC message that carries the result.
    /// `nonce` must never repeat within a session; version 1 ignores it.
    fn seal(&self, plaintext: &[u8], message_id: &str, nonce: &[u8; 12]) -> Result<Vec<u8>, String> {
        match &self.cipher {
            Cipher::V1 { key, nonce } => Aes256Gcm::new(key.into())
                .encrypt(Nonce::from_slice(nonce), Payload::from(plaintext))
                .map_err(|e| e.to_string()),
            Cipher::V2 { send_key, .. } => {
                seal_v2(send_key, nonce, JOINER_TO_CREATOR, message_id, plaintext)
            }
        }
    }

    fn open(&self, ciphertext: &[u8], message_id: &str) -> Result<Vec<u8>, String> {
        match &self.cipher {
            Cipher::V1 { key, nonce } => Aes256Gcm::new(key.into())
                .decrypt(Nonce::from_slice(nonce), Payload::from(ciphertext))
                .map_err(|e| e.to_string()),
            Cipher::V2 { receive_key, .. } => {
                open_v2(receive_key, CREATOR_TO_JOINER, message_id, ciphertext)
            }
        }
    }

    /// The websocket URL for the first connection (handshake in `moc`).
    /// `entropy` must be fresh random bytes on every call.
    pub fn connect_url(&self, base: &str, entropy: &[u8; 32]) -> Result<String, String> {
        let id = hex_id(entropy);
        let nonce = message_nonce(entropy, b"greeting", 0);
        let greeting = hex::encode(self.seal(b"hello", &id, &nonce)?);
        let mut handshake = json!({
            "jsonrpc": "2.0", "id": id, "method": "handshake",
            "params": { "pubkey": self.our_pubkey_hex, "greeting": greeting },
        });
        // A version 1 handshake carries no version, so that creators that predate versions accept it
        if matches!(self.cipher, Cipher::V2 { .. }) {
            handshake["params"]["v"] = json!(2);
        }
        let moc = B64.encode(handshake.to_string());
        let encoded: String = moc
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect();
        Ok(format!("{base}?id={}&v=1&moc={encoded}&ooc", self.bridge_id))
    }

    /// Build the outer JSON-RPC frame for an application message.
    /// Inner: deflate(params JSON) → base64 → chunk-tagged (single chunk; the
    /// clip's messages fit 16 KB), then AES-GCM, then the plaintext envelope.
    pub fn encrypt_message(
        &self,
        method: &str,
        params: &Value,
        entropy: &[u8; 32],
    ) -> Result<String, String> {
        Ok(self.encrypt_messages(method, params, entropy)?.remove(0))
    }

    /// One outer frame per 16 KB chunk of the deflated+base64 params
    /// (TS CHUNK_SIZE; frames above 32 KB are dropped by the transport).
    /// `entropy` must be fresh random bytes on every call.
    pub fn encrypt_messages(
        &self,
        method: &str,
        params: &Value,
        entropy: &[u8; 32],
    ) -> Result<Vec<String>, String> {
        const CHUNK_SIZE: usize = 16384;
        let frame = |inner: &Value, index: usize| -> Result<String, String> {
            let mut id_src = Sha256::new();
            id_src.update(&entropy[16..]);
            id_src.update((index as u64).to_be_bytes());
            let id = hex::encode(&id_src.finalize()[..16]);
            let nonce = message_nonce(entropy, b"message", index);
            let sealed = self.seal(inner.to_string().as_bytes(), &id, &nonce)?;
            Ok(json!({
                "jsonrpc": "2.0", "id": id,
                "method": "encryptedMessage",
                "params": { "payload": B64.encode(sealed) },
            })
            .to_string())
        };
        if params.is_null() {
            return Ok(vec![frame(&json!({ "method": method, "params": {} }), 0)?]);
        }
        let raw = serde_json::to_vec(params).map_err(|e| e.to_string())?;
        let compressed = B64.encode(miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6));
        let chunks: Vec<&str> = compressed
            .as_bytes()
            .chunks(CHUNK_SIZE)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let chunk_id = hex_id(entropy);
        let total = chunks.len();
        chunks
            .iter()
            .enumerate()
            .map(|(i, part)| {
                frame(
                    &json!({
                        "method": method,
                        "params": part,
                        "chunk": { "id": chunk_id, "index": i, "length": total },
                    }),
                    i,
                )
            })
            .collect()
    }

    /// Decrypt an incoming `encryptedMessage` frame → inner message with
    /// inflated params: {"method": ..., "params": ...}. Returns pass-through
    /// {"method":"ping"|...} for non-encrypted control frames.
    pub fn decrypt_frame(&self, frame: &str) -> Result<Value, String> {
        let outer: Value = serde_json::from_str(frame).map_err(|e| e.to_string())?;
        if outer["method"] != "encryptedMessage" {
            return Ok(outer);
        }
        let payload = outer["params"]["payload"]
            .as_str()
            .ok_or("missing payload")?;
        let plain = self.open(
            &B64.decode(payload).map_err(|e| e.to_string())?,
            outer["id"].as_str().unwrap_or_default(),
        )?;
        let mut inner: Value = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        if let Some(chunk) = inner.get("chunk") {
            if chunk["length"] == 1 {
                let data = B64
                    .decode(inner["params"].as_str().ok_or("missing params")?)
                    .map_err(|e| e.to_string())?;
                let inflated = miniz_oxide::inflate::decompress_to_vec_zlib(&data)
                    .map_err(|e| format!("{e:?}"))?;
                inner["params"] =
                    serde_json::from_slice(&inflated).map_err(|e| e.to_string())?;
            } else {
                return Err("multi-chunk messages not supported yet".into());
            }
        }
        Ok(inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-answer vector generated from @obsidion/bridge's own encryption.ts
    /// (priv=0x07…, peer priv=0x09…): key, bridgeId, and AES-GCM("hello").
    #[test]
    fn matches_obsidion_bridge_ts() {
        let s = BridgeSession::new(
            "0256b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967",
            &[7u8; 32],
            1,
        )
        .unwrap();
        let Cipher::V1 { key, .. } = &s.cipher else { panic!("expected version 1") };
        assert_eq!(
            hex::encode(key),
            "03f989420656df216794c7c591c40c2f9b7fb249e9ead3452217d9ec93217f94",
            "shared key (truncated compressed point incl. parity byte)"
        );
        assert_eq!(
            hex::encode(s.seal(b"hello", "", &[0u8; 12]).unwrap()),
            "72db6df8651ea177554399a55f9294837d6680b1de",
            "greeting ciphertext"
        );
    }

    // Round-trip with two sessions sharing the ECDH secret (creator side
    // simulated by swapping roles: same key derivation both ways).
    #[test]
    fn roundtrip_and_greeting() {
        let a_secret = [7u8; 32];
        let b_secret = [9u8; 32];
        let b_pub = hex::encode(
            SecretKey::from_slice(&b_secret)
                .unwrap()
                .public_key()
                .to_encoded_point(true)
                .as_bytes(),
        );
        let a = BridgeSession::new(&b_pub, &a_secret, 1).unwrap();
        // Peer session: same bridge_id (nonce source) — derive from a's pubkey.
        let b = BridgeSession::new(&a.our_pubkey_hex, &b_secret, 1).unwrap();
        let (Cipher::V1 { key: a_key, nonce: a_nonce }, Cipher::V1 { key: b_key, .. }) =
            (&a.cipher, &b.cipher)
        else {
            panic!("expected version 1")
        };
        assert_eq!(a_key, b_key, "ECDH keys must match");
        // ECDH keys must agree even though nonce sources differ per direction —
        // emulate the shared session by copying a's nonce basis:
        let b = BridgeSession {
            bridge_id: a.bridge_id.clone(),
            our_pubkey_hex: b.our_pubkey_hex.clone(),
            cipher: Cipher::V1 { key: *b_key, nonce: *a_nonce },
        };

        let entropy = [3u8; 32];
        let frame = a
            .encrypt_message("proof", &json!({"proof": "abc", "index": 0, "total": 4}), &entropy)
            .unwrap();
        let inner = b.decrypt_frame(&frame).unwrap();
        assert_eq!(inner["method"], "proof");
        assert_eq!(inner["params"]["total"], 4);

        let url = a.connect_url("wss://bridge.zkpassport.id", &entropy).unwrap();
        assert!(url.contains("&moc=") && url.contains(&format!("id={b_pub}")));
    }

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Vectors from @obsidion/bridge's tests/vectors/envelope-v2.json
    /// (creator priv=0x09…, joiner priv=0x07…).
    #[test]
    fn matches_obsidion_bridge_envelope_v2_vectors() {
        let s = BridgeSession::new(
            "0256b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967",
            &[7u8; 32],
            2,
        )
        .unwrap();
        let Cipher::V2 { send_key, receive_key } = &s.cipher else { panic!("expected version 2") };
        assert_eq!(
            hex::encode(send_key),
            "c40d56fc5585814c01dcc7e92532e8d2a9ee698bb05adff2b346bb44a7827071"
        );
        assert_eq!(
            hex::encode(receive_key),
            "2a3a34ab06c75551a8beb5f4a1b1dfa1ba8346cd3be3722bcbcf28c618441298"
        );

        let sent = [
            (
                "000102030405060708090a0b0c0d0e0f",
                "000000000000000000000001",
                "hello",
                "02000000000000000000000001820b4c4f78afba6095eed1137a92dbb6698ff63c1c",
            ),
            (
                "handshake-1",
                "ffffffffffffffffffffffff",
                "",
                "02ffffffffffffffffffffffff0f683477d32b7eb781860944120231f4",
            ),
        ];
        for (id, nonce, plaintext, envelope) in sent {
            let sealed = s.seal(plaintext.as_bytes(), id, &unhex(nonce)).unwrap();
            assert_eq!(hex::encode(sealed), envelope);
        }

        let received = hex::decode("02a0a1a2a3a4a5a6a7a8a9aaaba3ea0aa7adc1a4d59e34fa89e74f8ddaa0d4448863ee848ef35d74a523bb830c10b4580b53f4ecd73a708cfcc662").unwrap();
        let id = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
        assert_eq!(s.open(&received, id).unwrap(), br#"{"method":"hello","params":{}}"#);
        assert!(s.open(&received, "another-id").is_err());
    }

    #[test]
    fn envelope_v2_frames_do_not_share_a_nonce_and_cannot_be_reflected() {
        let s = BridgeSession::new(
            "0256b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967",
            &[7u8; 32],
            2,
        )
        .unwrap();
        // Barely compresses, so it is split into several chunks
        let mut x: u64 = 1;
        let noise: String = (0..80_000)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                char::from(b'a' + ((x >> 33) % 26) as u8)
            })
            .collect();
        let frames = s.encrypt_messages("proof", &json!({ "proof": noise }), &[3u8; 32]).unwrap();
        assert!(frames.len() > 1);
        let nonces: std::collections::HashSet<Vec<u8>> = frames
            .iter()
            .map(|frame| {
                let outer: Value = serde_json::from_str(frame).unwrap();
                B64.decode(outer["params"]["payload"].as_str().unwrap()).unwrap()[1..13].to_vec()
            })
            .collect();
        assert_eq!(nonces.len(), frames.len());
        assert!(s.decrypt_frame(&frames[0]).is_err(), "our own frame must not open as the peer's");

        let url = s.connect_url("wss://bridge.zkpassport.id", &[3u8; 32]).unwrap();
        let moc = url.split("&moc=").nth(1).unwrap().split('&').next().unwrap().replace("%3D", "=");
        let handshake: Value = serde_json::from_slice(&B64.decode(moc).unwrap()).unwrap();
        assert_eq!(handshake["params"]["v"], 2);
        assert!(BridgeSession::new(&s.bridge_id, &[7u8; 32], 3).is_err());
    }
}

pub mod ffi;
