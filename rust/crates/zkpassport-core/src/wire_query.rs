//! The query of the SDKs' `createRequest` (`{ age: { min: 18 } }`) in the form the circuits are
//! planned from (`{ age: { gte: 18 } }`, read by `query.rs`).
//!
//! Port of `toWireQuery` in @zkpassport/ui (`src/query-wire.ts`) followed by `withDocumentType` in
//! @zkpassport/sdk (`src/public-input-checker.ts`). A cross-repo contract: keep them the same.
//! Unlike `toWireQuery`, countries must be alpha-3 codes, not English names.

use crate::disclosure::{format_bound_data, BoundData, COUNTRY_LIST_LENGTH};
use crate::network::chain_name;
use serde_json::{json, Map, Value};

const DATE_BOUNDS: [&str; 2] = ["birthdate", "expiry_date"];
const COUNTRY_SETS: [&str; 2] = ["nationality", "issuing_country"];
const DISCLOSE_ONLY: [&str; 6] = ["document_type", "firstname", "lastname", "fullname", "gender", "document_number"];
/// Disclosing one of these also discloses the document type, so the verifier can tell a
/// passport's text layout from an ID card's.
const NEEDS_DOCUMENT_TYPE: [&str; 8] =
    ["firstname", "lastname", "fullname", "birthdate", "expiry_date", "nationality", "gender", "document_number"];

pub fn to_wire_query(query: &Value, bind: Option<&Value>) -> Result<Value, String> {
    let mut wire = Map::new();

    if let Some(age) = field(query, "age") {
        insert_if_any(&mut wire, "age", bounds(age));
    }
    for key in DATE_BOUNDS {
        if let Some(value) = field(query, key) {
            let mut entry = bounds(value);
            if discloses(value) {
                entry.insert("disclose".into(), json!(true));
            }
            insert_if_any(&mut wire, key, entry);
        }
    }
    for key in COUNTRY_SETS {
        if let Some(value) = field(query, key) {
            let mut entry = Map::new();
            if let Some(included) = field(value, "included") {
                entry.insert("in".into(), countries(key, included)?);
            }
            if let Some(excluded) = field(value, "excluded") {
                entry.insert("out".into(), countries(key, excluded)?);
            }
            if discloses(value) {
                entry.insert("disclose".into(), json!(true));
            }
            insert_if_any(&mut wire, key, entry);
        }
    }
    for key in DISCLOSE_ONLY {
        if field(query, key).is_some_and(discloses) {
            wire.insert(key.into(), json!({ "disclose": true }));
        }
    }
    if field(query, "sanctions").and_then(Value::as_bool) == Some(true) {
        wire.insert("sanctions".into(), json!({ "strict": true }));
    }
    match field(query, "facematch") {
        Some(Value::Bool(true)) => {
            wire.insert("facematch".into(), json!({ "mode": "strict" }));
        }
        Some(Value::Object(facematch)) => {
            wire.insert("facematch".into(), json!({ "mode": facematch.get("mode") }));
        }
        _ => {}
    }
    with_bind_and_document_type(wire, bind)
}

/// A dashboard policy's query with a request's bind. A policy stores its query in the wire form already. A
/// `bind` of its own is dropped, as in the JavaScript SDK. A condition the SDKs cannot prove or show on their
/// consent screen is refused.
pub fn policy_wire_query(policy_query: &Value, bind: Option<&Value>) -> Result<Value, String> {
    let conditions = policy_query.as_object().ok_or("the policy has no query")?;
    let mut wire = Map::new();
    for (key, value) in conditions {
        let known_operators: &[&str] = match key.as_str() {
            "bind" => continue,
            _ if value.is_null() => continue,
            "sanctions" => &["countries", "lists", "strict"],
            "facematch" => &["mode"],
            "age" => &["gte", "lte"],
            key if DATE_BOUNDS.contains(&key) => &["gte", "lte", "disclose"],
            key if COUNTRY_SETS.contains(&key) => &["in", "out", "disclose"],
            key if DISCLOSE_ONLY.contains(&key) => &["disclose"],
            _ => return Err(format!("the policy checks \"{key}\", which this SDK cannot prove")),
        };
        let operators = value.as_object().ok_or_else(|| format!("the policy's \"{key}\" is not an object"))?;
        if let Some(operator) = operators.keys().find(|operator| !known_operators.contains(&operator.as_str())) {
            return Err(format!("the policy uses \"{key}.{operator}\", which this SDK cannot prove"));
        }
        for operator in ["in", "out"] {
            let count = operators.get(operator).and_then(Value::as_array).map_or(0, Vec::len);
            if count > COUNTRY_LIST_LENGTH {
                return Err(format!("the policy's \"{key}.{operator}\" has more than {COUNTRY_LIST_LENGTH} countries"));
            }
        }
        wire.insert(key.clone(), value.clone());
    }
    with_bind_and_document_type(wire, bind)
}

/// The last steps of `withDocumentType` and the bind, shared by both kinds of request.
fn with_bind_and_document_type(mut wire: Map<String, Value>, bind: Option<&Value>) -> Result<Value, String> {
    if let Some(bind) = bind.filter(|b| !b.is_null()) {
        insert_if_any(&mut wire, "bind", wire_bind(bind)?);
    }
    let needs_document_type = NEEDS_DOCUMENT_TYPE.iter().any(|key| wire.get(*key).is_some_and(discloses));
    if needs_document_type && !wire.get("document_type").is_some_and(discloses) {
        wire.insert("document_type".into(), json!({ "disclose": true }));
    }
    Ok(Value::Object(wire))
}

/// A query field, treating `null` as absent.
fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get(key).filter(|v| !v.is_null())
}

fn discloses(value: &Value) -> bool {
    value.get("disclose").and_then(Value::as_bool) == Some(true)
}

/// The circuits store inclusive bounds, so `min`/`max` are `gte`/`lte`, never `gt`/`lt`.
fn bounds(value: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(min) = field(value, "min") {
        out.insert("gte".into(), min.clone());
    }
    if let Some(max) = field(value, "max") {
        out.insert("lte".into(), max.clone());
    }
    out
}

fn countries(key: &str, list: &Value) -> Result<Value, String> {
    let codes = list.as_array().ok_or_else(|| format!("{key}: expected a list of countries"))?;
    for code in codes {
        let is_alpha3 = code.as_str().is_some_and(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase()));
        if !is_alpha3 {
            return Err(format!("{key}: use alpha-3 country codes such as \"FRA\", got {code}"));
        }
    }
    if codes.len() > COUNTRY_LIST_LENGTH {
        return Err(format!("{key}: at most {COUNTRY_LIST_LENGTH} countries"));
    }
    Ok(list.clone())
}

fn wire_bind(bind: &Value) -> Result<Map<String, Value>, String> {
    let mut wire = Map::new();
    if let Some(account) = field(bind, "account") {
        // The Rust and TypeScript encoders give the same bytes only for these
        let is_hex = account.as_str().and_then(|a| a.strip_prefix("0x")).is_some_and(|digits| {
            !digits.is_empty() && digits.len() % 2 == 0 && digits.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if !is_hex {
            return Err(format!("bind.account: expected 0x and an even number of hex digits, got {account}"));
        }
        wire.insert("user_address".into(), account.clone());
    }
    if let Some(chain_id) = field(bind, "chainId") {
        let id = chain_id.as_u64().ok_or_else(|| format!("bind.chainId: expected a number, got {chain_id}"))?;
        wire.insert("chain".into(), json!(chain_name(id)?));
    }
    if let Some(data) = field(bind, "data") {
        if data.as_str().is_none_or(str::is_empty) {
            return Err(format!("bind.data: expected text, got {data}"));
        }
        wire.insert("custom_data".into(), data.clone());
    }
    let wire_text = |key: &str| wire.get(key).and_then(Value::as_str).map(String::from);
    // Too long for the bind circuit: refused here rather than after the user scanned their ID
    let bound = BoundData {
        user_address: wire_text("user_address"),
        chain: wire_text("chain"),
        custom_data: wire_text("custom_data"),
    };
    format_bound_data(&bound)
        .map_err(|reason| format!("bind: {reason}"))?;
    Ok(wire)
}

fn insert_if_any(wire: &mut Map<String, Value>, key: &str, entry: Map<String, Value>) {
    if !entry.is_empty() {
        wire.insert(key.into(), Value::Object(entry));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(query: Value) -> Value {
        to_wire_query(&query, None).unwrap()
    }

    #[test]
    fn age_bounds_become_inclusive_comparisons() {
        assert_eq!(wire(json!({ "age": { "min": 18 } })), json!({ "age": { "gte": 18 } }));
        assert_eq!(wire(json!({ "age": { "min": 18, "max": 64 } })), json!({ "age": { "gte": 18, "lte": 64 } }));
        assert_eq!(wire(json!({ "age": { "max": 64 } })), json!({ "age": { "lte": 64 } }));
    }

    #[test]
    fn dates_pass_through_as_sent() {
        let query = json!({ "expiry_date": { "min": "2027-01-01T00:00:00Z" } });

        assert_eq!(wire(query), json!({ "expiry_date": { "gte": "2027-01-01T00:00:00Z" } }));
    }

    #[test]
    fn country_sets_become_in_and_out() {
        let query = json!({ "nationality": { "included": ["FRA"], "excluded": ["PRK"] } });

        assert_eq!(wire(query), json!({ "nationality": { "in": ["FRA"], "out": ["PRK"] } }));
    }

    #[test]
    fn country_names_are_rejected() {
        let error = to_wire_query(&json!({ "nationality": { "included": ["France"] } }), None).unwrap_err();

        assert!(error.contains("alpha-3"), "{error}");
    }

    #[test]
    fn disclosing_a_field_also_discloses_the_document_type() {
        assert_eq!(
            wire(json!({ "age": { "min": 18 }, "nationality": { "disclose": true } })),
            json!({ "age": { "gte": 18 }, "nationality": { "disclose": true }, "document_type": { "disclose": true } })
        );
        assert_eq!(
            wire(json!({ "firstname": { "disclose": true } })),
            json!({ "firstname": { "disclose": true }, "document_type": { "disclose": true } })
        );
        assert_eq!(
            wire(json!({ "document_type": { "disclose": true } })),
            json!({ "document_type": { "disclose": true } })
        );
    }

    #[test]
    fn a_policy_query_keeps_its_conditions_and_takes_the_request_bind() {
        let policy = json!({
            "age": { "gte": 18 },
            "nationality": { "in": ["CZE", "SVK"] },
            "sanctions": { "countries": "all", "lists": "all", "strict": true },
            "bind": { "custom_data": "from the policy" },
        });
        let bind = json!({ "data": "nonce" });

        assert_eq!(
            policy_wire_query(&policy, Some(&bind)).unwrap(),
            json!({
                "age": { "gte": 18 },
                "nationality": { "in": ["CZE", "SVK"] },
                "sanctions": { "countries": "all", "lists": "all", "strict": true },
                "bind": { "custom_data": "nonce" },
            })
        );
    }

    #[test]
    fn a_policy_condition_the_consent_screen_cannot_show_is_refused() {
        // One accepted country (`eq`) needs the field disclosed, which the core does not do yet
        let error = policy_wire_query(&json!({ "nationality": { "eq": "CZE" } }), None).unwrap_err();

        assert!(error.contains("nationality.eq"), "{error}");
    }

    #[test]
    fn a_query_that_proves_without_revealing_discloses_nothing() {
        let query = json!({ "age": { "min": 18 }, "nationality": { "excluded": ["PRK"] } });

        assert_eq!(wire(query), json!({ "age": { "gte": 18 }, "nationality": { "out": ["PRK"] } }));
    }

    #[test]
    fn sanctions_and_facematch_modes() {
        assert_eq!(
            wire(json!({ "sanctions": true, "facematch": true })),
            json!({ "sanctions": { "strict": true }, "facematch": { "mode": "strict" } })
        );
        assert_eq!(wire(json!({ "facematch": { "mode": "regular" } })), json!({ "facematch": { "mode": "regular" } }));
        assert_eq!(wire(json!({ "sanctions": false })), json!({}));
    }

    #[test]
    fn bind_maps_to_the_keys_the_circuits_read() {
        let bind = json!({ "account": "0xabcd", "chainId": 8453, "data": "nonce" });

        assert_eq!(
            to_wire_query(&json!({}), Some(&bind)).unwrap(),
            json!({ "bind": { "user_address": "0xabcd", "chain": "base", "custom_data": "nonce" } })
        );
    }

    #[test]
    fn a_request_the_circuits_cannot_prove_is_rejected() {
        let bind = |bind: Value| to_wire_query(&json!({}), Some(&bind));
        assert!(bind(json!({ "account": "0xabc" })).is_err());
        assert!(bind(json!({ "account": "abcd" })).is_err());
        assert!(bind(json!({ "data": "x".repeat(507) })).is_err());
        let countries = vec!["FRA"; COUNTRY_LIST_LENGTH + 1];
        assert!(to_wire_query(&json!({ "nationality": { "excluded": countries } }), None).is_err());
        assert!(policy_wire_query(&json!({ "nationality": { "out": countries } }), None).is_err());
    }

    #[test]
    fn an_unsupported_chain_id_is_rejected() {
        assert!(to_wire_query(&json!({}), Some(&json!({ "chainId": 999_999 }))).is_err());
    }
}
