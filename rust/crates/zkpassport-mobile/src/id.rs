use zkpassport_core::document::IdSource;

use crate::query::AllowedVerificationMethod;

/// The kinds of ID the SDK reads.
#[derive(Clone, Copy, Debug, PartialEq, uniffi::Enum)]
pub enum IdType {
    /// A passport or ID card, read from its chip.
    Chip,
    Aadhaar,
}

impl IdType {
    pub(crate) fn verification_method(self) -> AllowedVerificationMethod {
        match self {
            IdType::Chip => AllowedVerificationMethod::IcaoChip,
            IdType::Aadhaar => AllowedVerificationMethod::UidaiAadhaar,
        }
    }
}

/// The data of one ID that the proofs are made from.
#[derive(Clone, uniffi::Enum)]
pub enum IdData {
    Chip {
        sod: Vec<u8>,
        dg1: Vec<u8>,
        /// A test passport, which only the test network's registry knows.
        is_test_document: bool,
    },
    /// An Aadhaar Secure QR code, as `parse_aadhaar_qr` reads it.
    Aadhaar { signed_data: Vec<u8>, signature: Vec<u8> },
}

impl IdData {
    pub(crate) fn source(&self) -> IdSource<'_> {
        match self {
            IdData::Chip { sod, dg1, .. } => IdSource::Chip { sod, dg1, dg2_hash: None },
            IdData::Aadhaar { signed_data, signature } => IdSource::Aadhaar { signed_data, signature },
        }
    }

    pub(crate) fn is_aadhaar(&self) -> bool {
        matches!(self, IdData::Aadhaar { .. })
    }

    pub(crate) fn id_type(&self) -> IdType {
        match self {
            IdData::Chip { .. } => IdType::Chip,
            IdData::Aadhaar { .. } => IdType::Aadhaar,
        }
    }
}
