//! HTTP JSON polling source: `GET <url>` returns one attestation or an array.
//!
//! A paid feed takes an `Authorization` header: for Mycelia Signal's L402 feed,
//! `L402 <macaroon>:<preimage>`. It is a bearer credential, so it's sent only to the
//! configured URLs and never logged.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde_json::Value;

pub use super::parse_body;
use super::{OracleSource, RawAttestation};

pub struct HttpSource {
    pub url: String,
    pub history_url: Option<String>,
    authorization: Option<String>,
    agent: ureq::Agent,
}

impl HttpSource {
    pub fn new(url: String, history_url: Option<String>) -> HttpSource {
        HttpSource::with_authorization(url, history_url, None)
    }

    /// `authorization` is the `Authorization` header's whole value.
    pub fn with_authorization(url: String, history_url: Option<String>, authorization: Option<String>) -> HttpSource {
        HttpSource {
            url,
            history_url,
            authorization,
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build(),
        }
    }

    fn get(&self, url: &str) -> Result<Vec<RawAttestation>> {
        let mut request = self.agent.get(url);
        if let Some(value) = &self.authorization {
            request = request.set("Authorization", value);
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(ureq::Error::Status(code @ (401 | 402), _)) => {
                return Err(anyhow!(
                    "GET {url}: HTTP {code}: {}",
                    match self.authorization {
                        Some(_) => "the oracle refused the credential; an L402 token expires and is tied to one path",
                        None => "the oracle wants payment; set authorization_file to a token for this feed",
                    }
                ))
            }
            Err(e) => return Err(e).with_context(|| format!("GET {url}")),
        };
        let body: Value = response
            .into_json()
            .with_context(|| format!("GET {url}: body is not JSON"))?;
        Ok(parse_body(body))
    }
}

impl OracleSource for HttpSource {
    fn latest(&self) -> Result<Vec<RawAttestation>> {
        self.get(&self.url)
    }

    fn history(&self, from: u64, to: u64) -> Result<Vec<RawAttestation>> {
        match &self.history_url {
            Some(h) => {
                let sep = if h.contains('?') { '&' } else { '?' };
                self.get(&format!("{h}{sep}from={from}&to={to}"))
            }
            None => Ok(Vec::new()),
        }
    }

    fn has_history(&self) -> bool {
        self.history_url.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_shapes() {
        let one = serde_json::json!({"key":"k","feed":"BTC/USD:2","value":"1","time":1,"info":"i","nonce":"n","sig":"s"});
        assert_eq!(parse_body(one.clone()).len(), 1);
        assert_eq!(parse_body(Value::Array(vec![one.clone(), one.clone()])).len(), 2);
        assert_eq!(parse_body(serde_json::json!({"attestations":[one]})).len(), 1);
        assert_eq!(parse_body(serde_json::json!({"nope":1})).len(), 0);
    }
}
