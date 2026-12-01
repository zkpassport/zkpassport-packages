#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ZkPassportError {
    /// The request cannot be made, or `prove` lacks the face scan the request needs.
    #[error("Invalid request: {reason}")]
    InvalidRequest { reason: String },
    /// A download or upload failed, or a server answered with an error.
    #[error("Network problem: {reason}")]
    Network { reason: String },
    /// The registry's roots, manifest, certificates or a circuit file are not as expected.
    #[error("Unexpected registry data: {reason}")]
    Registry { reason: String },
    /// The base proofs cannot be built for this ID.
    #[error("This ID is not supported: {reason}")]
    UnsupportedId { reason: String },
    /// This kind of ID cannot answer this request.
    #[error("This ID cannot be used for this request: {reason}")]
    IdNotAccepted { reason: String },
    /// A check of the request rejected the ID's data.
    #[error("The ID does not pass the check {circuit}")]
    RequirementsNotMet { circuit: String },
    #[error("The face did not match the ID photo closely enough")]
    FaceDoesNotMatch,
    #[error("The proof could not be made: {reason}")]
    Prover { reason: String },
    #[error("The cloud prover failed: {reason}")]
    CloudProver { reason: String },
}

impl ZkPassportError {
    pub(crate) fn invalid_request(reason: impl ToString) -> Self {
        Self::InvalidRequest { reason: reason.to_string() }
    }

    pub(crate) fn registry(reason: impl ToString) -> Self {
        Self::Registry { reason: reason.to_string() }
    }

    pub(crate) fn unsupported_id(reason: impl ToString) -> Self {
        Self::UnsupportedId { reason: reason.to_string() }
    }
}
