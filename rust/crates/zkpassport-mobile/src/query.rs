//! The request a client's app builds: the same fields as the JavaScript SDK's `createRequest`.

use crate::error::ZkPassportError;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use zkpassport_core::wire_query::to_wire_query;

/// What the proofs must show. A field left out is not asked.
#[derive(Clone, Default, uniffi::Record, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    #[uniffi(default = None)]
    pub age: Option<AgeBounds>,
    #[uniffi(default = None)]
    pub birthdate: Option<DateBounds>,
    #[uniffi(default = None)]
    pub expiry_date: Option<DateBounds>,
    #[uniffi(default = None)]
    pub nationality: Option<Countries>,
    #[uniffi(default = None)]
    pub issuing_country: Option<Countries>,
    #[uniffi(default = None)]
    pub document_type: Option<Disclosure>,
    #[uniffi(default = None)]
    pub firstname: Option<Disclosure>,
    #[uniffi(default = None)]
    pub lastname: Option<Disclosure>,
    #[uniffi(default = None)]
    pub fullname: Option<Disclosure>,
    #[uniffi(default = None)]
    pub gender: Option<Disclosure>,
    #[uniffi(default = None)]
    pub document_number: Option<Disclosure>,
    #[uniffi(default = false)]
    pub sanctions: bool,
    #[uniffi(default = None)]
    pub facematch: Option<FacematchMode>,
}

/// Inclusive bounds: "under 65" is `max: 64`.
#[derive(Clone, Default, uniffi::Record, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgeBounds {
    #[uniffi(default = None)]
    pub min: Option<u8>,
    #[uniffi(default = None)]
    pub max: Option<u8>,
}

/// Inclusive bounds. `disclose` reveals the date itself.
#[derive(Clone, Default, uniffi::Record, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DateBounds {
    #[uniffi(default = None)]
    pub min: Option<CalendarDate>,
    #[uniffi(default = None)]
    pub max: Option<CalendarDate>,
    #[uniffi(default = false)]
    pub disclose: bool,
}

/// A day as the ID prints it, without a time zone. In JSON it is written `"2007-12-31"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Record, Deserialize)]
#[serde(try_from = "String")]
pub struct CalendarDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

/// Countries as alpha-3 codes, such as "FRA". `disclose` reveals the country itself.
#[derive(Clone, Default, uniffi::Record, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Countries {
    #[uniffi(default = None)]
    pub included: Option<Vec<String>>,
    #[uniffi(default = None)]
    pub excluded: Option<Vec<String>>,
    #[uniffi(default = false)]
    pub disclose: bool,
}

/// Reveals a field's value. In JSON it is written `{ "disclose": true }`.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum Disclosure {
    Disclose,
}

/// A live face scan matched to the ID's photo. Strict mode adds a head turn. In JSON it is written
/// `true` (strict) or `{ "mode": "strict" | "regular" }`.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Enum)]
pub enum FacematchMode {
    Strict,
    Regular,
}

/// How the client's service checks the proofs. Its server checks them with the same values.
#[derive(Clone, uniffi::Record, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Service {
    /// A name for the check inside the domain, for example "signup".
    #[uniffi(default = "")]
    #[serde(default)]
    pub scope: String,
    /// The server checks proofs against the test network, which accepts test passports.
    #[uniffi(default = false)]
    #[serde(default)]
    pub dev_mode: bool,
    pub unique_identifier_type: UniqueIdentifierType,
    /// The ways of verifying an ID that the service accepts. Empty means data its issuer signed only (tier 1), as
    /// in the JavaScript SDK.
    #[uniffi(default = [])]
    #[serde(default)]
    pub allowed_verification_methods: Vec<AllowedVerificationMethod>,
    /// How old, in seconds, the server's `verify()` lets the proof of the ID's expiry date be. The phone does not
    /// use it: it always makes new proofs.
    #[uniffi(default = None)]
    #[serde(default)]
    pub validity: Option<u32>,
}

/// A way of verifying an ID: a tier stands for every method in it. The numbers are the JavaScript SDK's
/// (`VerificationTier` and `VerificationMethod` in `@zkpassport/utils`), which a request in JSON uses.
#[derive(Clone, Copy, Debug, PartialEq, uniffi::Enum, Deserialize)]
#[serde(try_from = "u16")]
pub enum AllowedVerificationMethod {
    /// Tier 1: data the ID's issuer signed.
    GovernmentSigned,
    /// Tier 2: an ID read by camera, attested by the phone.
    DeviceAttested,
    /// A passport or ID card read from its chip.
    IcaoChip,
    UidaiAadhaar,
    Jpki,
    IsoMdoc,
    AttestedCaptureIos,
    AttestedCaptureAndroid,
}

/// The unique id the proofs give the client's server: the same for one ID at one domain, or none.
#[derive(Clone, Copy, PartialEq, uniffi::Enum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UniqueIdentifierType {
    NonSalted,
    /// Salted with a secret from TACEO's OPRF nodes, so that nobody can work it out from the ID's data alone. Needs a
    /// strict face match and an ID with a chip or an Aadhaar.
    Salted,
    None,
}

/// How the proofs reach the client: several proofs checked on a server (fast), or one proof that
/// our cloud prover combines, which contracts can check (compressed on Aztec, compressed-evm on
/// EVM chains).
#[derive(Clone, Copy, PartialEq, uniffi::Enum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofMode {
    Fast,
    Compressed,
    CompressedEvm,
}

/// Data the proofs commit to. A one-time value from the client's server in `data` stops a proof
/// from being used twice.
#[derive(Clone, Default, uniffi::Record, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Bind {
    /// 0x and an even number of hex digits, such as a wallet address.
    #[uniffi(default = None)]
    pub account: Option<String>,
    #[uniffi(default = None)]
    pub chain_id: Option<u64>,
    #[uniffi(default = None)]
    pub data: Option<String>,
}

impl AllowedVerificationMethod {
    const ALL: [Self; 8] = [
        Self::GovernmentSigned,
        Self::DeviceAttested,
        Self::IcaoChip,
        Self::UidaiAadhaar,
        Self::Jpki,
        Self::IsoMdoc,
        Self::AttestedCaptureIos,
        Self::AttestedCaptureAndroid,
    ];

    fn number(self) -> u16 {
        match self {
            Self::GovernmentSigned => 1,
            Self::DeviceAttested => 2,
            Self::IcaoChip => 100,
            Self::UidaiAadhaar => 101,
            Self::Jpki => 102,
            Self::IsoMdoc => 103,
            Self::AttestedCaptureIos => 200,
            Self::AttestedCaptureAndroid => 201,
        }
    }

    /// Whether this entry accepts a method: the method itself, or its tier, the method's hundreds.
    pub(crate) fn accepts(self, method: AllowedVerificationMethod) -> bool {
        self == method || self.number() == method.number() / 100
    }
}

impl TryFrom<u16> for AllowedVerificationMethod {
    type Error = String;

    fn try_from(number: u16) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|entry| entry.number() == number)
            .ok_or_else(|| format!("unknown verification method {number}"))
    }
}

/// A whole request as JSON, with the field names of the JavaScript SDK's `createRequest`:
/// `{ "query": {...}, "service": {...}, "bind": {...}, "purpose": "...", "mode": "fast" }`, or with
/// `"policyId": "..."` in place of the query.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestJson {
    pub query: Option<Query>,
    /// A policy of the client's dashboard project, in place of the query.
    #[serde(rename = "policyId")]
    pub policy_id: Option<String>,
    pub service: Service,
    pub bind: Option<Bind>,
    pub purpose: Option<String>,
    pub mode: Option<ProofMode>,
}

impl<'de> Deserialize<'de> for Disclosure {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if Value::deserialize(deserializer)? == json!({ "disclose": true }) {
            Ok(Self::Disclose)
        } else {
            Err(D::Error::custom("expected { \"disclose\": true }"))
        }
    }
}

impl<'de> Deserialize<'de> for FacematchMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if value == json!(true) || value == json!({ "mode": "strict" }) {
            Ok(Self::Strict)
        } else if value == json!({ "mode": "regular" }) {
            Ok(Self::Regular)
        } else {
            Err(D::Error::custom("facematch: expected true or { \"mode\": \"strict\" | \"regular\" }"))
        }
    }
}

impl TryFrom<String> for CalendarDate {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        fn number<T: std::str::FromStr>(digits: &str, length: usize) -> Option<T> {
            let only_digits = digits.len() == length && digits.bytes().all(|byte| byte.is_ascii_digit());
            if only_digits { digits.parse().ok() } else { None }
        }
        let not_a_date = || format!("\"{text}\" is not a date like \"2007-12-31\"");
        let &[year, month, day] = text.split('-').collect::<Vec<_>>().as_slice() else {
            return Err(not_a_date());
        };
        Ok(Self {
            year: number(year, 4).ok_or_else(not_a_date)?,
            month: number(month, 2).ok_or_else(not_a_date)?,
            day: number(day, 2).ok_or_else(not_a_date)?,
        })
    }
}

impl FacematchMode {
    pub(crate) fn wire_name(self) -> &'static str {
        match self {
            FacematchMode::Strict => "strict",
            FacematchMode::Regular => "regular",
        }
    }

    /// The face match a query in the wire form asks for.
    pub(crate) fn of_wire_query(wire_query: &Value) -> Result<Option<Self>, ZkPassportError> {
        match &wire_query["facematch"] {
            Value::Null => Ok(None),
            facematch => [Self::Strict, Self::Regular]
                .into_iter()
                .find(|mode| facematch["mode"] == mode.wire_name())
                .map(Some)
                .ok_or_else(|| ZkPassportError::invalid_request("facematch: the mode is not strict or regular")),
        }
    }

    /// The mode's number in the face match circuit.
    pub(crate) fn circuit_value(self) -> u8 {
        match self {
            FacematchMode::Strict => 2,
            FacematchMode::Regular => 1,
        }
    }
}

impl ProofMode {
    pub(crate) fn is_compressed(self) -> bool {
        self != ProofMode::Fast
    }

    pub(crate) fn is_evm(self) -> bool {
        self == ProofMode::CompressedEvm
    }
}

impl CalendarDate {
    fn exists(self) -> bool {
        let year = self.year;
        let is_leap_year = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days_in_month = match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if is_leap_year => 29,
            2 => 28,
            _ => return false,
        };
        (1..=days_in_month).contains(&self.day)
    }

    /// UTC midnight, written as JavaScript writes a `Date`.
    fn iso(self) -> String {
        format!("{:04}-{:02}-{:02}T00:00:00.000Z", self.year, self.month, self.day)
    }
}

/// The query and bind in the form the circuits are planned from.
pub(crate) fn wire_query(query: &Query, bind: Option<&Bind>) -> Result<Value, ZkPassportError> {
    if let Some(AgeBounds { min: Some(min), max: Some(max) }) = &query.age {
        if min > max {
            return Err(ZkPassportError::invalid_request("age: min is above max"));
        }
    }
    for (field, bounds) in [("birthdate", &query.birthdate), ("expiry_date", &query.expiry_date)] {
        let Some(bounds) = bounds else { continue };
        if let Some(date) = [bounds.min, bounds.max].into_iter().flatten().find(|date| !date.exists()) {
            return Err(ZkPassportError::invalid_request(format!("{field}: {date:?} is not a date")));
        }
        if bounds.min.zip(bounds.max).is_some_and(|(min, max)| min > max) {
            return Err(ZkPassportError::invalid_request(format!("{field}: min is after max")));
        }
    }

    let date_bounds = |bounds: &DateBounds| {
        json!({
            "min": bounds.min.map(CalendarDate::iso),
            "max": bounds.max.map(CalendarDate::iso),
            "disclose": bounds.disclose,
        })
    };
    let countries = |set: &Countries| {
        json!({ "included": set.included, "excluded": set.excluded, "disclose": set.disclose })
    };
    let disclosure = |field: &Option<Disclosure>| field.map(|_| json!({ "disclose": true }));
    let public_query = json!({
        "age": query.age.as_ref().map(|age| json!({ "min": age.min, "max": age.max })),
        "birthdate": query.birthdate.as_ref().map(date_bounds),
        "expiry_date": query.expiry_date.as_ref().map(date_bounds),
        "nationality": query.nationality.as_ref().map(countries),
        "issuing_country": query.issuing_country.as_ref().map(countries),
        "document_type": disclosure(&query.document_type),
        "firstname": disclosure(&query.firstname),
        "lastname": disclosure(&query.lastname),
        "fullname": disclosure(&query.fullname),
        "gender": disclosure(&query.gender),
        "document_number": disclosure(&query.document_number),
        "sanctions": query.sanctions,
        "facematch": query.facematch.map(|mode| json!({ "mode": mode.wire_name() })),
    });
    to_wire_query(&public_query, public_bind(bind).as_ref()).map_err(ZkPassportError::invalid_request)
}

/// A dashboard policy's query with this request's bind, in the form the circuits are planned from.
pub(crate) fn policy_wire_query(policy_query: &Value, bind: Option<&Bind>) -> Result<Value, ZkPassportError> {
    zkpassport_core::wire_query::policy_wire_query(policy_query, public_bind(bind).as_ref())
        .map_err(ZkPassportError::invalid_request)
}

fn public_bind(bind: Option<&Bind>) -> Option<Value> {
    bind.map(|bind| json!({ "account": bind.account, "chainId": bind.chain_id, "data": bind.data }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(year: u16, month: u8, day: u8) -> CalendarDate {
        CalendarDate { year, month, day }
    }

    #[test]
    fn a_typed_request_becomes_the_query_the_circuits_read() {
        let query = Query {
            age: Some(AgeBounds { min: Some(18), max: None }),
            expiry_date: Some(DateBounds { min: Some(date(2027, 1, 1)), max: None, disclose: false }),
            nationality: Some(Countries { included: None, excluded: Some(vec!["PRK".into()]), disclose: true }),
            firstname: Some(Disclosure::Disclose),
            sanctions: true,
            facematch: Some(FacematchMode::Regular),
            ..Default::default()
        };
        let bind = Bind { account: Some("0xabcd".into()), chain_id: Some(8453), data: Some("nonce".into()) };

        let wire = wire_query(&query, Some(&bind)).unwrap();

        assert_eq!(
            wire,
            json!({
                "age": { "gte": 18 },
                "expiry_date": { "gte": "2027-01-01T00:00:00.000Z" },
                "nationality": { "out": ["PRK"], "disclose": true },
                "firstname": { "disclose": true },
                "document_type": { "disclose": true },
                "sanctions": { "strict": true },
                "facematch": { "mode": "regular" },
                "bind": { "user_address": "0xabcd", "chain": "base", "custom_data": "nonce" },
            })
        );
    }

    #[test]
    fn a_json_request_becomes_the_same_query_as_a_typed_one() {
        let request: RequestJson = serde_json::from_value(json!({
            "query": {
                "age": { "min": 18 },
                "expiry_date": { "min": "2027-01-01" },
                "nationality": { "excluded": ["PRK"], "disclose": true },
                "firstname": { "disclose": true },
                "sanctions": true,
                "facematch": { "mode": "regular" },
            },
            "service": {
                "scope": "signup",
                "uniqueIdentifierType": "non-salted",
                "allowedVerificationMethods": [1, 200],
                "validity": 86400,
            },
            "bind": { "account": "0xabcd", "chainId": 8453, "data": "nonce" },
            "mode": "compressed-evm",
        }))
        .unwrap();

        let wire = wire_query(&request.query.unwrap(), request.bind.as_ref()).unwrap();

        assert_eq!(
            wire,
            json!({
                "age": { "gte": 18 },
                "expiry_date": { "gte": "2027-01-01T00:00:00.000Z" },
                "nationality": { "out": ["PRK"], "disclose": true },
                "firstname": { "disclose": true },
                "document_type": { "disclose": true },
                "sanctions": { "strict": true },
                "facematch": { "mode": "regular" },
                "bind": { "user_address": "0xabcd", "chain": "base", "custom_data": "nonce" },
            })
        );
        assert_eq!(request.service.scope, "signup");
        assert!(!request.service.dev_mode);
        assert!(request.service.unique_identifier_type == UniqueIdentifierType::NonSalted);
        assert_eq!(
            request.service.allowed_verification_methods,
            [AllowedVerificationMethod::GovernmentSigned, AllowedVerificationMethod::AttestedCaptureIos]
        );
        assert_eq!(request.service.validity, Some(86_400));
        assert!(request.mode == Some(ProofMode::CompressedEvm));
    }

    #[test]
    fn a_json_request_with_a_misspelt_field_or_a_date_with_a_time_is_rejected() {
        let service = json!({ "uniqueIdentifierType": "none" });
        let misspelt = json!({ "query": { "nationalty": { "disclose": true } }, "service": service });
        let date_with_time =
            json!({ "query": { "birthdate": { "max": "2007-12-31T00:00:00.000Z" } }, "service": service });

        assert!(serde_json::from_value::<RequestJson>(misspelt).is_err());
        assert!(serde_json::from_value::<RequestJson>(date_with_time).is_err());
    }

    #[test]
    fn bounds_that_cannot_be_met_are_rejected() {
        let reversed_age = Query { age: Some(AgeBounds { min: Some(65), max: Some(18) }), ..Default::default() };
        let no_such_day = Query {
            birthdate: Some(DateBounds { min: Some(date(2001, 2, 29)), max: None, disclose: false }),
            ..Default::default()
        };

        assert!(matches!(wire_query(&reversed_age, None), Err(ZkPassportError::InvalidRequest { .. })));
        assert!(matches!(wire_query(&no_such_day, None), Err(ZkPassportError::InvalidRequest { .. })));
    }
}
