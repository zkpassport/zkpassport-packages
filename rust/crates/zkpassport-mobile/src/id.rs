use zkpassport_core::document::IdSource;

use crate::countries_gen::LISTED_STATES;
use crate::query::AllowedVerificationMethod;

/// The kinds of ID the SDK reads.
#[derive(Clone, Copy, Debug, PartialEq, uniffi::Enum)]
pub enum IdType {
    /// A passport or ID card, read from its chip.
    Chip,
    Aadhaar,
    /// A passport or ID card without a chip, read by camera.
    CameraRead,
}

impl IdType {
    pub(crate) fn verification_method(self) -> AllowedVerificationMethod {
        match self {
            IdType::Chip => AllowedVerificationMethod::IcaoChip,
            IdType::Aadhaar => AllowedVerificationMethod::UidaiAadhaar,
            // The phone's attestation proves a camera read, and each platform has its own
            IdType::CameraRead if cfg!(target_os = "android") => AllowedVerificationMethod::AttestedCaptureAndroid,
            IdType::CameraRead => AllowedVerificationMethod::AttestedCaptureIos,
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
    /// An ID without a chip, read by camera. `mrz` is the lines of its machine-readable zone joined: 88
    /// characters for a passport, 90 for a card. `portrait` is the ID's photo in the bytes the camera read gave.
    CameraRead { mrz: String, portrait: Vec<u8> },
}

impl IdData {
    pub(crate) fn source(&self) -> IdSource<'_> {
        match self {
            IdData::Chip { sod, dg1, .. } => IdSource::Chip { sod, dg1, dg2_hash: None },
            IdData::Aadhaar { signed_data, signature } => IdSource::Aadhaar { signed_data, signature },
            IdData::CameraRead { mrz, portrait } => IdSource::CameraRead { mrz, portrait },
        }
    }

    pub(crate) fn id_type(&self) -> IdType {
        match self {
            IdData::Chip { .. } => IdType::Chip,
            IdData::Aadhaar { .. } => IdType::Aadhaar,
            IdData::CameraRead { .. } => IdType::CameraRead,
        }
    }
}

/// The UN, its specialised agencies and the EU, as an MRZ codes them.
const ISSUING_BODIES: [&str; 3] = ["UNO", "UNA", "EUE"];
/// Nationalities an MRZ codes that are no country: the British national categories, stateless persons and refugees.
const NATIONALITY_CATEGORIES: [&str; 9] = ["GBD", "GBN", "GBO", "GBP", "GBS", "XXA", "XXB", "XXC", "XXX"];

/// Whether the SDK takes the issuer and the nationality in the MRZ of an ID read by camera, by the ZKPassport
/// app's rule. A chip's issuer is checked against the registry's certificates. A camera read has only this
/// list, and a code that no country uses would pass a request that excludes nationalities.
#[uniffi::export]
pub fn camera_read_names_accepted_countries(mrz: String) -> bool {
    names_accepted_countries(&mrz)
}

pub(crate) fn names_accepted_countries(mrz: &str) -> bool {
    let nationality_start = match mrz.len() {
        88 => 54,
        90 => 45,
        _ => return false,
    };
    if !mrz.is_ascii() {
        return false;
    }
    // Without filler, and Germany's one-letter code as its three-letter one
    let code = |start: usize| match mrz[start..start + 3].replace('<', "").as_str() {
        "D" => "DEU".to_string(),
        code => code.to_string(),
    };
    let is_listed = |code: &str| LISTED_STATES.binary_search(&code).is_ok();
    let (issuer, nationality) = (code(2), code(nationality_start));
    (is_listed(&issuer) || ISSUING_BODIES.contains(&issuer.as_str()))
        && (nationality.is_empty() || is_listed(&nationality) || NATIONALITY_CATEGORIES.contains(&nationality.as_str()))
}

#[cfg(test)]
mod tests {
    use super::names_accepted_countries;

    #[test]
    fn a_camera_read_must_name_an_issuer_and_a_nationality_the_sdk_accepts() {
        let passport = |issuer: &str, nationality: &str| {
            let names = format!("{:<<39}", "DOE<<JANE");
            format!("P<{issuer}{names}X12345678<{nationality}9002016F3004035<<<<<<<<<<<<<<04")
        };
        let card = |issuer: &str, nationality: &str| {
            let names = format!("{:<<30}", "ERIKSSON<<ANNA<MARIA");
            format!("I<{issuer}D231458907<<<<<<<<<<<<<<<7408122F1204159{nationality}<<<<<<<<<<<6{names}")
        };

        assert!(names_accepted_countries(&passport("FRA", "FRA")));
        assert!(names_accepted_countries(&passport("D<<", "D<<")));
        assert!(names_accepted_countries(&card("CZE", "CZE")));
        // A UN laissez-passer of a stateless person
        assert!(names_accepted_countries(&passport("UNO", "XXA")));
        // ICAO's code for specimen documents, and a code no country uses
        assert!(!names_accepted_countries(&passport("UTO", "FRA")));
        assert!(!names_accepted_countries(&card("CZE", "ZZZ")));
    }
}
