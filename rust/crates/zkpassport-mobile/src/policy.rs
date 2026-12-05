//! A policy of the client's project in the ZKPassport dashboard: a query the client's app cannot change.

use crate::downloads::{get, Downloads};
use crate::error::ZkPassportError;
use crate::platform::HttpRequest;
use serde::Deserialize;
use serde_json::Value;

const DASHBOARD_PROJECT_URL: &str = "https://dashboard-api.zkpassport.id/public/project";
const DASHBOARD_TIMEOUT_SECONDS: u32 = 10;

#[derive(Deserialize)]
struct DashboardConfig {
    /// Null for a domain without a project.
    project: Option<Value>,
    #[serde(default)]
    policies: Vec<Policy>,
}

#[derive(Deserialize)]
pub(crate) struct Policy {
    pub id: String,
    #[serde(default)]
    pub purpose: Option<String>,
    /// In the form the circuits are planned from, as the JavaScript SDK's query builder writes it.
    pub query: Value,
}

pub(crate) async fn fetch_policy(downloads: &Downloads, domain: &str, policy_id: &str) -> Result<Policy, ZkPassportError> {
    let url = format!("{DASHBOARD_PROJECT_URL}?domain={}", percent_encoded(domain));
    let answer = downloads.body(HttpRequest { timeout_seconds: DASHBOARD_TIMEOUT_SECONDS, ..get(url) }).await?;
    let config: DashboardConfig = serde_json::from_slice(&answer)
        .map_err(|_| ZkPassportError::Network { reason: "the dashboard's answer could not be read".into() })?;
    if config.project.is_none() {
        return Err(ZkPassportError::invalid_request(format!(
            "{domain} has no project in the ZKPassport dashboard (https://dashboard.zkpassport.id)"
        )));
    }
    config.policies.into_iter().find(|policy| policy.id == policy_id).ok_or_else(|| {
        ZkPassportError::invalid_request(format!("{domain} has no policy \"{policy_id}\" in the ZKPassport dashboard"))
    })
}

fn percent_encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}
