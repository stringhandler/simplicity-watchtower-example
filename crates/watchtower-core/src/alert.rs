//! Alerts: what the engine tells the operator. The engine has no clock, so an alert
//! carries no date: the host stamps it when it delivers it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

/// Rule names, as alert sinks and their filters see them.
pub mod rule {
    pub const WINDOW_OPENED: &str = "window-opened";
    pub const CLAIM_UNKNOWN: &str = "claim-unknown";
    pub const CLAIM_UPHELD: &str = "claim-upheld";
    pub const ANNOUNCE_MISMATCH: &str = "announce-mismatch";
    pub const FEE_OUTPUT_MISSING: &str = "fee-output-missing";
    pub const WINDOW_REPEATED: &str = "window-repeated";
    pub const WATCH_ENDED: &str = "watch-ended";
    pub const WATCH_LOCATED: &str = "watch-located";
    pub const WATCH_DISCOVERED: &str = "watch-discovered";
    pub const STATE_TRACKED: &str = "state-tracked";
    pub const RESPONSE_BUILT: &str = "response-built";
    pub const RESPONSE_HELD: &str = "response-held";
    pub const RESPONSE_BROADCAST: &str = "response-broadcast";
    pub const RESPONSE_CONFIRMED: &str = "response-confirmed";
    pub const BROADCAST_FAILED: &str = "broadcast-failed";
    pub const BUILD_FAILED: &str = "build-failed";
    pub const DEADLINE: &str = "deadline";
    pub const WINDOW_TOO_SHORT: &str = "window-too-short";
    pub const ATTESTATION_INVALID: &str = "attestation-invalid";
    pub const CERT_MISSING: &str = "cert-missing";
    pub const CHAIN_REORG: &str = "chain-reorg";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub severity: Severity,
    pub rule: String,
    pub watch: Option<String>,
    pub message: String,
    pub details: Value,
}
