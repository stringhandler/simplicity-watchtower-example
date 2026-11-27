//! Oracle attestations and where they come from, in the oracle attestation format v1 and
//! its key certificates. An attestation is an oracle's signed value at a time, such as a
//! BTC/USD price. A contract doesn't trust an oracle's key directly: it commits to a root
//! key, whose certificates vouch for oracle keys over a range of times, directly or through
//! a delegate, so oracles can change keys without the contract changing.
//!
//! An embedder that receives attestations its own way needs only [`RawAttestation`],
//! [`Attestation::verify`] and [`CertStore`]; the sources are for hosts that poll.

pub mod attestation;
pub mod cert;
pub mod crypto;
pub mod dir;
#[cfg(feature = "http")]
pub mod http;
pub mod provider;
pub mod witness;

use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::Value;

pub use attestation::{Attestation, RawAttestation};
pub use cert::{CertStore, Certificate, Chain};

/// Spec 7: where attestations come from.
pub trait OracleSource {
    fn latest(&self) -> Result<Vec<RawAttestation>>;
    fn history(&self, from: u64, to: u64) -> Result<Vec<RawAttestation>>;
    fn has_history(&self) -> bool;
}

/// One configured feed: a source, its certificates, and fetch pacing.
pub struct FeedOracle {
    pub feed: String,
    pub source: Box<dyn OracleSource>,
    pub certs: CertStore,
    pub heartbeat_secs: u64,
    pub poll_secs: u64,
    next_fetch: Option<Instant>,
    backoff: Duration,
    /// Wall-clock time an attestation newer than everything before it was last seen.
    pub last_new_at: Option<u64>,
    pub started_at: u64,
}

/// The outcome of one fetch: newly seen raw attestations and verification failures.
#[derive(Default)]
pub struct FetchResult {
    pub fetched: bool,
    pub attestations: Vec<Attestation>,
    pub invalid: Vec<(RawAttestation, String)>,
    pub error: Option<String>,
}

impl FeedOracle {
    pub fn new(
        feed: String,
        source: Box<dyn OracleSource>,
        certs: CertStore,
        heartbeat_secs: u64,
        poll_secs: u64,
    ) -> FeedOracle {
        FeedOracle {
            feed,
            source,
            certs,
            heartbeat_secs,
            poll_secs,
            next_fetch: None,
            backoff: Duration::ZERO,
            last_new_at: None,
            started_at: crate::crypto::now_secs(),
        }
    }

    /// Effective poll interval. Spec 4.3: "default 15 s, never below the oracle's heartbeat".
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.poll_secs.max(self.heartbeat_secs).max(1))
    }

    /// Fetch if the interval (or error backoff) has elapsed.
    pub fn poll(&mut self, force: bool) -> FetchResult {
        let now = Instant::now();
        if !force && self.next_fetch.is_some_and(|t| now < t) {
            return FetchResult::default();
        }
        let mut out = FetchResult { fetched: true, ..Default::default() };
        match self.source.latest() {
            Ok(raws) => {
                self.backoff = Duration::ZERO;
                self.next_fetch = Some(now + self.interval());
                for raw in raws {
                    match Attestation::verify(&raw) {
                        Ok(s) if s.feed == self.feed => out.attestations.push(s),
                        Ok(s) => out.invalid.push((raw, format!("attestation is for feed {}", s.feed))),
                        Err(e) => out.invalid.push((raw, format!("{e:#}"))),
                    }
                }
            }
            Err(e) => {
                // Spec 12: an outage must not become a tight retry loop.
                self.backoff = (self.backoff * 2).clamp(self.interval(), Duration::from_secs(300));
                self.next_fetch = Some(now + self.backoff);
                out.error = Some(format!("{e:#}"));
            }
        }
        out
    }
}

/// A source's JSON: one attestation, an array, or an object listing them under
/// `"attestations"`. Entries that are not attestation-shaped are dropped here and never
/// reach the verifier.
pub fn parse_body(body: Value) -> Vec<RawAttestation> {
    let items = match body {
        Value::Array(a) => a,
        Value::Object(ref o) if o.contains_key("attestations") => {
            o.get("attestations").and_then(Value::as_array).cloned().unwrap_or_default()
        }
        other => vec![other],
    };
    items
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect()
}
