use num_bigint::BigUint;
use zkpassport_core::aadhaar::parse_aadhaar;

const SIGNATURE_LENGTH: usize = 256;

/// An Aadhaar Secure QR code. `signed_data` and `signature` make the proofs; the rest is for
/// showing the ID and for the face match.
#[derive(uniffi::Record)]
pub struct AadhaarQr {
    pub signed_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub name: String,
    /// YYMMDD, as on a chip ID.
    pub date_of_birth: String,
    /// YYMMDD. An Aadhaar has no expiry: the proofs use ten years from the signing date.
    pub date_of_expiry: String,
    pub gender: String,
    pub last_digits: String,
    /// A JPEG 2000 image.
    pub photo: Vec<u8>,
}

/// Reads the text of an Aadhaar Secure QR code. Gives nothing when the text is not one the
/// proofs can be made from.
#[uniffi::export]
pub fn parse_aadhaar_qr(qr_text: String) -> Option<AadhaarQr> {
    // The text is a decimal number: the compressed signed data followed by the signature
    let digits = qr_text.trim();
    if digits.len() <= 600 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let compressed = BigUint::parse_bytes(digits.as_bytes(), 10)?.to_bytes_be();
    let is_gzip = compressed.starts_with(&[0x1f, 0x8b]);
    let header_length = if is_gzip { 10 } else { 2 };
    let data = miniz_oxide::inflate::decompress_to_vec(compressed.get(header_length..)?).ok()?;
    let (signed_data, signature) = data.split_at_checked(data.len().checked_sub(SIGNATURE_LENGTH)?)?;
    let aadhaar = parse_aadhaar(signed_data).ok()?;

    // Fields end with a 255 byte. Version 2 starts with one more field than version 1.
    let first_field = usize::from(signed_data.starts_with(b"V2\xff"));
    let field = |position: usize| {
        let start = aadhaar.delimiter_indices[position - 1] + 1;
        String::from_utf8_lossy(&signed_data[start..aadhaar.delimiter_indices[position]]).into_owned()
    };
    let mrz = aadhaar.mrz();
    Some(AadhaarQr {
        signed_data: signed_data.to_vec(),
        signature: signature.to_vec(),
        name: field(first_field + 2),
        date_of_birth: mrz[57..63].to_string(),
        date_of_expiry: mrz[65..71].to_string(),
        gender: field(first_field + 4),
        last_digits: mrz[49..53].to_string(),
        photo: signed_data[aadhaar.photo.clone()].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn reads_the_qr_text_of_an_aadhaar() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../../../vectors/aadhaar.json")).unwrap();
        let case = &vectors["cases"][0];
        let decode =
            |field: &str| base64::engine::general_purpose::STANDARD.decode(case[field].as_str().unwrap()).unwrap();
        let (signed_data, signature) = (decode("signed_data"), decode("signature"));
        let gzip_header = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        let deflated = miniz_oxide::deflate::compress_to_vec(&[signed_data.clone(), signature.clone()].concat(), 6);
        let qr_text = BigUint::from_bytes_be(&[&gzip_header[..], &deflated].concat()).to_string();

        let qr = parse_aadhaar_qr(qr_text).unwrap();

        assert_eq!(qr.signed_data, signed_data);
        assert_eq!(qr.signature, signature);
        let mrz = case["mrz"].as_str().unwrap();
        assert_eq!(qr.date_of_birth, mrz[57..63]);
        assert_eq!(qr.date_of_expiry, mrz[65..71]);
        assert!(mrz.contains(&qr.last_digits) && qr.last_digits.len() == 4);
        assert!(!qr.name.is_empty() && !qr.photo.is_empty());
        assert_eq!(parse_aadhaar_qr("12345".into()).map(|qr| qr.name), None);
    }
}
