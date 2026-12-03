//! What the consent screen tells the user about a request, worded as in the ZKPassport app.

use crate::countries_gen::COUNTRY_NAMES;
use serde_json::Value;

#[derive(Debug, PartialEq, uniffi::Record)]
pub struct Consent {
    /// The client's domain, which the proofs are bound to.
    pub domain: String,
    /// Why the client asks.
    pub purpose: Option<String>,
    /// The values the client receives, by name.
    pub shared: Vec<String>,
    /// What is checked without revealing the value.
    pub checks: Vec<ConsentCheck>,
    /// The wallet, network and data the proofs are tied to.
    pub bound_to: Vec<BoundValue>,
}

#[derive(Debug, PartialEq, uniffi::Record)]
pub struct ConsentCheck {
    pub text: String,
    /// A longer list behind the text, such as the accepted countries.
    pub detail: Option<String>,
}

#[derive(Debug, PartialEq, uniffi::Record)]
pub struct BoundValue {
    pub label: String,
    pub value: String,
}

const SHARED_FIELD_LABELS: [(&str, &str); 10] = [
    ("firstname", "First name"),
    ("lastname", "Last name"),
    ("fullname", "Full name"),
    ("gender", "Gender"),
    ("birthdate", "Date of birth"),
    ("document_type", "ID type"),
    ("document_number", "ID number"),
    ("nationality", "Nationality"),
    ("issuing_country", "ID issued by"),
    ("expiry_date", "ID expiry date"),
];

const MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
    "November", "December",
];

/// Up to this many countries are named in the text itself; more go into the detail.
const COUNTRIES_NAMED_IN_TEXT: usize = 3;

struct CountryWording {
    few: fn(&str) -> String,
    many: &'static str,
    list_title: &'static str,
}

pub(crate) fn consent(domain: &str, purpose: Option<&str>, wire_query: &Value) -> Consent {
    let discloses = |field: &str| wire_query[field]["disclose"] == true;
    let shares_full_name = discloses("fullname");
    let shared: Vec<String> = SHARED_FIELD_LABELS
        .iter()
        .filter(|(field, _)| discloses(field))
        .filter(|(field, _)| !(shares_full_name && matches!(*field, "firstname" | "lastname")))
        .map(|(_, label)| label.to_string())
        .collect();

    let mut checks = Vec::new();
    let mut check = |text: String, detail: Option<String>| checks.push(ConsentCheck { text, detail });
    if let Some(age) = wire_query["age"]["gte"].as_u64() {
        check(format!("You are {age} or older"), None);
    }
    if let Some(age) = wire_query["age"]["lte"].as_u64() {
        check(format!("You are {age} or younger"), None);
    }
    if let Some(date) = long_date(&wire_query["birthdate"]["gte"]) {
        check(format!("You were born on or after {date}"), None);
    }
    if let Some(date) = long_date(&wire_query["birthdate"]["lte"]) {
        check(format!("You were born on or before {date}"), None);
    }
    if let Some(date) = long_date(&wire_query["expiry_date"]["gte"]) {
        check(format!("Your ID is valid at least until {date}"), None);
    }
    if let Some(date) = long_date(&wire_query["expiry_date"]["lte"]) {
        check(format!("Your ID expires on or before {date}"), None);
    }
    let country_checks = [
        (&wire_query["nationality"]["in"], CountryWording {
            few: |countries| format!("You are a citizen of {countries}"),
            many: "You are a citizen of an accepted country",
            list_title: "Accepted countries",
        }),
        (&wire_query["nationality"]["out"], CountryWording {
            few: |countries| format!("You are not a citizen of {countries}"),
            many: "Your nationality is not on their blocked list",
            list_title: "Blocked countries",
        }),
        (&wire_query["issuing_country"]["in"], CountryWording {
            few: |countries| format!("Your ID was issued by {countries}"),
            many: "Your ID was issued by an accepted country",
            list_title: "Accepted countries",
        }),
        (&wire_query["issuing_country"]["out"], CountryWording {
            few: |countries| format!("Your ID was not issued by {countries}"),
            many: "Your ID was not issued by a blocked country",
            list_title: "Blocked countries",
        }),
    ];
    for (codes, wording) in country_checks {
        let Some(codes) = codes.as_array() else { continue };
        let names: Vec<&str> = codes.iter().filter_map(Value::as_str).map(country_name).collect();
        if names.len() <= COUNTRIES_NAMED_IN_TEXT {
            check((wording.few)(&joined_with_or(&names)), None);
        } else {
            let list = format!("{} ({}): {}", wording.list_title, names.len(), names.join(", "));
            check(wording.many.to_string(), Some(list));
        }
    }
    if !wire_query["sanctions"].is_null() {
        check("You are not on a sanctions list".into(), None);
    }
    if !wire_query["facematch"].is_null() {
        check("Your face matches the photo on your ID".into(), None);
    }
    // As in the app, the ID itself is mentioned only when nothing else is asked
    if shared.is_empty() && checks.is_empty() {
        checks.push(ConsentCheck { text: "You hold a valid, unexpired passport or ID card".into(), detail: None });
    }

    let bind = &wire_query["bind"];
    let bound_to = [
        ("Wallet", bind["user_address"].as_str().map(str::to_string)),
        ("Network", bind["chain"].as_str().map(chain_label)),
        ("Data", bind["custom_data"].as_str().map(str::to_string)),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some(BoundValue { label: label.into(), value: value? }))
    .collect();

    Consent { domain: domain.into(), purpose: purpose.map(str::to_string), shared, checks, bound_to }
}

fn country_name(code: &str) -> &str {
    match COUNTRY_NAMES.binary_search_by_key(&code, |(code, _)| code) {
        Ok(index) => COUNTRY_NAMES[index].1,
        Err(_) => code,
    }
}

fn joined_with_or(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => names.concat(),
    }
}

/// "2027-01-01T00:00:00.000Z" as "1 January 2027".
fn long_date(iso_date: &Value) -> Option<String> {
    let iso_date = iso_date.as_str()?;
    let year = iso_date.get(0..4)?;
    let month: usize = iso_date.get(5..7)?.parse().ok()?;
    let day: u8 = iso_date.get(8..10)?.parse().ok()?;
    Some(format!("{day} {} {year}", MONTHS.get(month.checked_sub(1)?)?))
}

/// "ethereum_sepolia" as "Ethereum Sepolia".
fn chain_label(chain: &str) -> String {
    let capitalised = |word: &str| {
        let mut letters = word.chars();
        letters.next().map_or_else(String::new, |first| first.to_uppercase().chain(letters).collect())
    };
    chain.split('_').map(capitalised).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(text: &str) -> ConsentCheck {
        ConsentCheck { text: text.into(), detail: None }
    }

    #[test]
    fn every_part_of_a_request_gets_a_line() {
        let wire_query = json!({
            "age": { "gte": 18, "lte": 64 },
            "birthdate": { "lte": "2007-12-31T00:00:00.000Z" },
            "expiry_date": { "gte": "2027-01-01T00:00:00.000Z", "disclose": true },
            "nationality": { "in": ["FRA", "DEU"], "disclose": true },
            "issuing_country": { "out": ["PRK", "IRN", "CUB", "BLR"] },
            "fullname": { "disclose": true },
            "firstname": { "disclose": true },
            "document_type": { "disclose": true },
            "sanctions": { "strict": true },
            "facematch": { "mode": "strict" },
            "bind": { "user_address": "0xabc", "chain": "ethereum_sepolia", "custom_data": "nonce" },
        });

        let consent = consent("client.example", Some("Age check"), &wire_query);

        assert_eq!(consent.shared, ["Full name", "ID type", "Nationality", "ID expiry date"]);
        assert_eq!(
            consent.checks,
            [
                check("You are 18 or older"),
                check("You are 64 or younger"),
                check("You were born on or before 31 December 2007"),
                check("Your ID is valid at least until 1 January 2027"),
                check("You are a citizen of France or Germany"),
                ConsentCheck {
                    text: "Your ID was not issued by a blocked country".into(),
                    detail: Some("Blocked countries (4): North Korea, Iran, Cuba, Belarus".into()),
                },
                check("You are not on a sanctions list"),
                check("Your face matches the photo on your ID"),
            ]
        );
        let bound_to: Vec<(&str, &str)> =
            consent.bound_to.iter().map(|bound| (bound.label.as_str(), bound.value.as_str())).collect();
        assert_eq!(bound_to, [("Wallet", "0xabc"), ("Network", "Ethereum Sepolia"), ("Data", "nonce")]);
    }

    #[test]
    fn a_request_that_asks_nothing_names_the_id_itself() {
        let consent = consent("client.example", None, &json!({}));

        assert_eq!(consent.checks, [check("You hold a valid, unexpired passport or ID card")]);
    }
}
