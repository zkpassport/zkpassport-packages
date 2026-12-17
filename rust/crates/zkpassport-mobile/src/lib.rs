//! The logic of the ZKPassport mobile SDKs, exposed to Swift and Kotlin with UniFFI.
//!
//! Each platform implements [`HttpClient`], [`WebSocketConnection`] and [`Prover`] once. Everything else about a proof
//! request is decided here: the request, what the consent screen shows, and the proof flow.

uniffi::setup_scaffolding!();

mod aadhaar_qr;
mod consent;
mod countries_gen;
mod downloads;
mod error;
mod face_capture;
mod facematch;
mod flow;
mod id;
mod mrz;
mod oprf;
mod platform;
mod policy;
mod query;
mod sdk;

pub use aadhaar_qr::{parse_aadhaar_qr, AadhaarQr};
pub use consent::{BoundValue, Consent, ConsentCheck};
pub use error::ZkPassportError;
pub use face_capture::{
    face_is_centered, face_is_close_enough, head_circle_part_count, FaceInFrame, HeadCircle, HeadCircleProgress, HeadPose,
};
pub use facematch::{facematch_client_data, FaceScan, FacematchClientData, FacematchResult};
pub use id::{camera_read_names_accepted_countries, IdData, IdType};
pub use mrz::{
    alternative_document_numbers, chip_access_key, document_number_shape, scan_from_typed_details, typed_details,
    MrzReader, MrzScan, TypedDetails,
};
pub use platform::{
    CircuitToProve, HttpClient, HttpError, HttpRequest, HttpResponse, ProgressListener, ProofProgress, Prover,
    ProverError, WebSocketConnection,
};
pub use query::{
    AgeBounds, AllowedVerificationMethod, Bind, CalendarDate, Countries, DateBounds, Disclosure, FacematchMode,
    ProofMode, Query, Service, UniqueIdentifierType,
};
pub use sdk::{ProofResult, Request, ZkPassport};
