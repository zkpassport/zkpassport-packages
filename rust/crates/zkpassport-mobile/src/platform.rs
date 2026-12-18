//! What the core asks of each platform: send an HTTP request, open a WebSocket and prove a circuit.

use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, uniffi::Record)]
pub struct HttpRequest {
    pub url: String,
    pub headers: HashMap<String, String>,
    /// With a body the request is a POST, without one a GET.
    pub body: Option<Vec<u8>>,
    pub timeout_seconds: u32,
}

#[derive(uniffi::Record)]
pub struct HttpResponse {
    pub status: u16,
    /// Decoded as the server's `Content-Encoding` says.
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum HttpError {
    /// The core sends the same request again.
    #[error("the connection was lost")]
    ConnectionLost,
    #[error("{reason}")]
    Failed { reason: String },
    /// The server closed the WebSocket.
    #[error("closed with {code}: {reason}")]
    Closed { code: u16, reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for HttpError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        HttpError::Failed { reason: error.reason }
    }
}

#[uniffi::export(foreign)]
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    /// Sends one request and returns the response whatever its status.
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError>;

    /// Sends one request, writes the response's body straight to the file at `path` whatever its status, and returns
    /// the status. For files too large to hold in memory, such as the prover's setup file (128 MB or more).
    async fn download(&self, request: HttpRequest, path: String) -> Result<u16, HttpError>;

    /// Starts opening a WebSocket to a `wss://` URL, without waiting: a failure to connect is the error of the first
    /// `send` or `receive`. TACEO's OPRF nodes, which salt the unique identifier, answer only on a WebSocket.
    fn open_web_socket(&self, url: String) -> Arc<dyn WebSocketConnection>;
}

#[uniffi::export(foreign)]
#[async_trait::async_trait]
pub trait WebSocketConnection: Send + Sync {
    /// Sends a text message.
    async fn send(&self, text: String) -> Result<(), HttpError>;

    /// Waits for the next text message. A close by the server is a `Closed` error.
    async fn receive(&self) -> Result<String, HttpError>;

    fn disconnect(&self);
}

#[derive(uniffi::Record)]
pub struct CircuitToProve {
    pub name: String,
    /// The circuit file as the registry serves it (JSON).
    pub packaged_circuit: Vec<u8>,
    pub size: u32,
    pub inputs_json: String,
    pub vkey: Vec<u8>,
}

/// `reason` must not hold input values: they are the user's ID data.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ProverError {
    /// The inputs do not satisfy the circuit.
    #[error("{reason}")]
    InputsRejected { reason: String },
    #[error("{reason}")]
    Failed { reason: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for ProverError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        ProverError::Failed { reason: error.reason }
    }
}

#[uniffi::export(foreign)]
#[async_trait::async_trait]
pub trait Prover: Send + Sync {
    /// Loads the setup data (SRS) from the file the core downloaded. Called before the first
    /// proof, with a size big enough for every circuit this platform proves on the phone.
    async fn set_up(&self, srs_path: String, circuit_size: u32) -> Result<(), ProverError>;

    /// Makes one UltraHonk proof and returns it as noir_rs does: the first 4 bytes hold the
    /// number of public inputs.
    async fn prove(&self, circuit: CircuitToProve) -> Result<Vec<u8>, ProverError>;
}

#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum ProofProgress {
    GettingReady,
    CheckingId,
    Downloading,
    Proving { number: u32, total: u32 },
    CheckingSanctions,
    MatchingFace,
    FinishingUp,
}

#[uniffi::export]
impl ProofProgress {
    /// The text for the proving screen.
    pub fn message(&self) -> String {
        match self {
            ProofProgress::GettingReady => "Getting ready…".into(),
            ProofProgress::CheckingId => "Checking your ID…".into(),
            ProofProgress::Downloading => "Downloading what's needed…".into(),
            ProofProgress::Proving { number, total } => format!("Checking your ID ({number} of {total})…"),
            ProofProgress::CheckingSanctions => "Checking sanctions lists…".into(),
            ProofProgress::MatchingFace => "Matching your face to your ID photo…".into(),
            ProofProgress::FinishingUp => "Finishing up…".into(),
        }
    }
}

#[uniffi::export(foreign)]
pub trait ProgressListener: Send + Sync {
    fn on_progress(&self, progress: ProofProgress);
}
