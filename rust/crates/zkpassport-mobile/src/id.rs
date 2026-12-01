use zkpassport_core::document::IdSource;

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
}
