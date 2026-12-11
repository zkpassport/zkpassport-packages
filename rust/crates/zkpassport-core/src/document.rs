//! The ID data the disclosure proofs are built on, from a chip read, an Aadhaar QR code or a camera read.

use crate::attested_id;
use crate::disclosure::DisclosureInput;
use crate::input_gen::{expiry_from_mrz, mrz_from_dg1, processed_sod_signature};
use crate::sod::{parse_sod, ParsedSod};
use num_bigint::BigUint;

/// Where an ID's data comes from.
pub enum IdSource<'a> {
    Chip {
        sod: &'a [u8],
        dg1: &'a [u8],
        /// `None` takes the photo's hash from the SOD.
        dg2_hash: Option<Vec<u8>>,
    },
    /// An Aadhaar Secure QR code: the decompressed data less its trailing 256-byte signature.
    Aadhaar { signed_data: &'a [u8], signature: &'a [u8] },
    /// An ID without a chip, read by camera: the lines of its MRZ joined, and its photo in the bytes the
    /// camera read gave.
    CameraRead { mrz: &'a str, portrait: &'a [u8] },
}

pub struct Document {
    pub dg1: Vec<u8>,
    pub e_content: Vec<u8>,
    pub sod_signature_processed: Vec<u8>,
    pub dg2_hash: Vec<u8>,
    pub mrz: String,
    pub expiry: String,
    pub private_nullifier: Option<BigUint>,
}

/// The photo's hash the SOD signs: the same value the integrity circuit checks.
pub fn sod_dg2_hash(parsed: &ParsedSod) -> Result<Vec<u8>, String> {
    parsed
        .dg_hashes
        .iter()
        .find(|(n, _)| *n == 2)
        .map(|(_, h)| h.clone())
        .ok_or_else(|| "SOD has no DG2 hash".into())
}

impl Document {
    pub fn resolve(id: &IdSource) -> Result<Self, String> {
        match id {
            IdSource::Chip { sod, dg1, dg2_hash } => Self::from_chip(sod, dg1, dg2_hash.clone()),
            IdSource::Aadhaar { signed_data, .. } => Self::from_aadhaar(signed_data),
            IdSource::CameraRead { mrz, portrait } => Self::from_camera_read(mrz, portrait),
        }
    }

    pub fn from_chip(sod: &[u8], dg1: &[u8], dg2_hash: Option<Vec<u8>>) -> Result<Self, String> {
        let parsed = parse_sod(sod)?;
        let dg2_hash = match dg2_hash {
            Some(hash) => hash,
            None => sod_dg2_hash(&parsed)?,
        };
        let mrz = mrz_from_dg1(dg1)?;
        Ok(Document {
            expiry: expiry_from_mrz(&mrz)?,
            mrz,
            private_nullifier: None,
            sod_signature_processed: processed_sod_signature(&parsed)?,
            e_content: parsed.e_content,
            dg1: dg1.to_vec(),
            dg2_hash,
        })
    }

    pub fn from_aadhaar(signed_data: &[u8]) -> Result<Self, String> {
        let parsed = crate::aadhaar::parse_aadhaar(signed_data)?;
        let mrz = parsed.mrz().to_string();
        Ok(Document {
            expiry: expiry_from_mrz(&mrz)?,
            mrz,
            private_nullifier: Some(parsed.private_nullifier()),
            dg1: parsed.dg1,
            dg2_hash: parsed.photo_hash,
            e_content: vec![],
            sod_signature_processed: vec![],
        })
    }

    /// What the phone attests stands in the place of the photo hash a chip's SOD signs.
    pub fn from_camera_read(mrz: &str, portrait: &[u8]) -> Result<Self, String> {
        let dg1 = attested_id::dg1_from_mrz(mrz)?;
        Ok(Document {
            expiry: expiry_from_mrz(mrz)?,
            mrz: mrz.to_string(),
            private_nullifier: Some(attested_id::private_nullifier(&dg1)),
            dg2_hash: attested_id::attested_digest(&dg1, &attested_id::portrait_hash(portrait)),
            dg1,
            e_content: vec![],
            sod_signature_processed: vec![],
        })
    }

    pub fn disclosure_input(&self, hide_nullifier: bool) -> DisclosureInput<'_> {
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
