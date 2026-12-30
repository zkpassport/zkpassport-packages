use zkpassport_core::query::NOT_EXPIRED;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ZkPassportError {
    /// The request cannot be made, `prove` lacks the face scan the request needs, or the OPRF nodes refuse its proofs.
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
    /// The ID fails a check of the request. `circuit` is the name of the check's circuit, or `not_expired`.
    #[error("The ID does not pass the check {circuit}")]
    RequirementsNotMet { circuit: String },
    #[error("The face did not match the ID photo closely enough")]
    FaceDoesNotMatch,
    #[error("The proof could not be made: {reason}")]
    Prover { reason: String },
    #[error("The cloud prover failed: {reason}")]
    CloudProver { reason: String },
    /// `cancel` stopped `prove`.
    #[error("The proofs were cancelled")]
    Cancelled,
}

#[uniffi::export]
impl ZkPassportError {
    /// The text for the failure screen. The error itself holds the cause, for the app's developer.
    pub fn message(&self) -> String {
        match self {
            Self::InvalidRequest { .. } => "This request cannot be answered. Please contact the app's support.",
            Self::Network { .. } => "Could not reach the server. Check your internet connection and try again.",
            Self::Registry { .. } => "Something went wrong. Please try again later.",
            Self::UnsupportedId { .. } => "This ID is not supported yet.",
            Self::IdNotAccepted { .. } => "This ID cannot be used for this request.",
            Self::RequirementsNotMet { circuit } => return requirements_not_met_message(circuit),
            Self::FaceDoesNotMatch => "Your face did not match the photo on your ID.",
            Self::Prover { .. } | Self::CloudProver { .. } => "The proof could not be made. Please try again.",
            Self::Cancelled => "The check was cancelled.",
        }
        .into()
    }

    /// A fixed name for the kind of failure, for callers that cannot match on the error itself, such
    /// as React Native.
    pub fn code(&self) -> String {
        match self {
            Self::InvalidRequest { .. } => "invalid-request",
            Self::Network { .. } => "network",
            Self::Registry { .. } => "registry",
            Self::UnsupportedId { .. } => "unsupported-id",
            Self::IdNotAccepted { .. } => "id-not-accepted",
            Self::RequirementsNotMet { .. } => "requirements-not-met",
            Self::FaceDoesNotMatch => "face-does-not-match",
            Self::Prover { .. } => "prover",
            Self::CloudProver { .. } => "cloud-prover",
            Self::Cancelled => "cancelled",
        }
        .into()
    }
}

fn requirements_not_met_message(circuit: &str) -> String {
    let subject = match circuit {
        NOT_EXPIRED => return "Your ID has expired.".into(),
        "compare_age" => "Your age",
        "compare_birthdate" => "Your date of birth",
        "compare_expiry" => "The expiry date of your ID",
        "inclusion_check_nationality" | "exclusion_check_nationality" => "Your nationality",
        "inclusion_check_issuing_country" | "exclusion_check_issuing_country" => "The country that issued your ID",
        _ => "Your ID",
    };
    format!("{subject} does not meet what this request asks for.")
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
