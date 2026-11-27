//! An oracle provider as a host configures it: where its attestations come from, the
//! certificates they are checked against, and the credential a paid feed needs.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::dir::DirSource;
use crate::{CertStore, OracleSource};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// Poll a URL that returns one attestation, an array, or `{"attestations": [...]}`.
    Http,
    /// Read `*.json` attestation files from a directory.
    Dir,
}

/// One `[[oracles]]` entry. Relative paths resolve against the config file's directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub feed: String,
    pub kind: ProviderKind,
    /// `http`: the latest-attestation URL.
    #[serde(default)]
    pub url: String,
    /// `dir`: the directory of attestation files.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// `http`: the history URL, queried with `?from=&to=`.
    #[serde(default)]
    pub history_url: Option<String>,
    /// `http`: a file holding the `Authorization` header's value, such as Mycelia Signal's
    /// `L402 <macaroon>:<preimage>`. A bearer credential: keep it out of the config file.
    #[serde(default)]
    pub authorization_file: Option<PathBuf>,
    /// `http`: the same, from this environment variable.
    #[serde(default)]
    pub authorization_env: Option<String>,
    /// Certificate files: the chains from contracts' root keys to oracle keys.
    pub certificates: Vec<PathBuf>,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u64,
    #[serde(default = "default_poll")]
    pub poll_secs: u64,
}

fn default_heartbeat() -> u64 {
    60
}

fn default_poll() -> u64 {
    15
}

impl ProviderConfig {
    /// The provider's attestation source. Fails if a credential can't be read.
    pub fn source(&self, base: &Path) -> Result<Box<dyn OracleSource>> {
        match self.kind {
            ProviderKind::Dir => {
                let dir = self.path.as_ref().with_context(|| format!("dir oracle for {} has no path", self.feed))?;
                Ok(Box::new(DirSource { dir: base.join(dir) }))
            }
            #[cfg(feature = "http")]
            ProviderKind::Http => {
                if self.url.is_empty() {
                    bail!("http oracle for {} has no url", self.feed);
                }
                Ok(Box::new(crate::http::HttpSource::with_authorization(
                    self.url.clone(),
                    self.history_url.clone(),
                    self.authorization(base)?,
                )))
            }
            #[cfg(not(feature = "http"))]
            ProviderKind::Http => bail!("http oracles need watchtower-oracle's `http` feature"),
        }
    }

    pub fn certificates(&self, base: &Path) -> CertStore {
        CertStore::new(self.certificates.iter().map(|c| base.join(c)).collect())
    }

    /// The `Authorization` header value, from the file or the environment variable.
    pub fn authorization(&self, base: &Path) -> Result<Option<String>> {
        let (value, from) = match (&self.authorization_file, &self.authorization_env) {
            (Some(_), Some(_)) => bail!("oracle for {} sets both authorization_file and authorization_env", self.feed),
            (None, None) => return Ok(None),
            _ if self.kind != ProviderKind::Http => bail!("oracle for {} is not http, so takes no authorization", self.feed),
            (Some(file), None) => {
                let path = base.join(file);
                let value = std::fs::read_to_string(&path)
                    .with_context(|| format!("cannot read authorization_file {}", path.display()))?;
                (value, format!("authorization_file {}", path.display()))
            }
            (None, Some(var)) => {
                let value = std::env::var(var)
                    .with_context(|| format!("authorization_env {var} is not set (oracle for {})", self.feed))?;
                (value, format!("authorization_env {var}"))
            }
        };
        let value = value.trim();
        if value.is_empty() {
            bail!("{from} is empty (oracle for {})", self.feed);
        }
        if value.contains(['\r', '\n']) {
            bail!("{from} must be one line (oracle for {})", self.feed);
        }
        Ok(Some(value.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(extra: &str) -> ProviderConfig {
        let toml = format!("feed = \"BTCUSD\"\nkind = \"http\"\nurl = \"https://x/latest\"\ncertificates = []\n{extra}");
        serde_json::from_value(toml_like(&toml)).unwrap()
    }

    /// The tests write TOML-shaped `key = value` lines; this crate has no TOML parser, so
    /// read them as JSON.
    fn toml_like(text: &str) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let (k, v) = line.split_once(" = ").unwrap();
            m.insert(k.trim().into(), serde_json::from_str(v.trim()).unwrap());
        }
        serde_json::Value::Object(m)
    }

    #[test]
    fn authorization_from_a_file_or_the_environment() {
        let dir = std::env::temp_dir().join(format!("watchtower-oracle-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "L402 mac:preimage\n").unwrap();
        std::fs::write(dir.join("two-lines"), "L402 mac:preimage\nsecond\n").unwrap();
        let var = format!("WATCHTOWER_ORACLE_TEST_AUTH_{}", std::process::id());
        std::env::set_var(&var, "L402 env:token");

        assert_eq!(provider("").authorization(&dir).unwrap(), None);
        // The newline an editor adds is not part of the header.
        assert_eq!(provider("authorization_file = \"token\"").authorization(&dir).unwrap().as_deref(), Some("L402 mac:preimage"));
        let from_env = provider(&format!("authorization_env = \"{var}\"")).authorization(&dir).unwrap();
        assert_eq!(from_env.as_deref(), Some("L402 env:token"));
        for bad in [
            format!("authorization_file = \"token\"\nauthorization_env = \"{var}\""),
            "authorization_file = \"missing\"".to_string(),
            "authorization_file = \"two-lines\"".to_string(),
            format!("authorization_env = \"{var}_UNSET\""),
        ] {
            assert!(provider(&bad).authorization(&dir).is_err(), "{bad}");
        }
        // Set but empty, as docker compose passes an unset variable.
        let empty = format!("{var}_EMPTY");
        std::env::set_var(&empty, "");
        let err = provider(&format!("authorization_env = \"{empty}\"")).authorization(&dir).unwrap_err();
        assert!(err.to_string().contains("is empty"), "{err:#}");
        std::env::remove_var(&empty);
        let mut dir_kind = provider("authorization_file = \"token\"");
        dir_kind.kind = ProviderKind::Dir;
        assert!(dir_kind.authorization(&dir).is_err());

        std::env::remove_var(&var);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
