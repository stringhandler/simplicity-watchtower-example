//! Directory source: every `*.json` in a directory is an attestation (or an array of them).
//! Saving an attestation the test oracle page signs into the directory publishes it: the
//! testing path.

use std::path::PathBuf;

use anyhow::{Context, Result};

use super::{parse_body, OracleSource, RawAttestation, Attestation};

pub struct DirSource {
    pub dir: PathBuf,
}

impl DirSource {
    fn read_all(&self) -> Result<Vec<RawAttestation>> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.dir)
            .with_context(|| format!("cannot read oracle directory {}", self.dir.display()))?;
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&p) else { continue };
            let Ok(v) = serde_json::from_str(&raw) else {
                tracing::warn!("{}: not JSON, skipped", p.display());
                continue;
            };
            out.extend(parse_body(v));
        }
        Ok(out)
    }
}

impl OracleSource for DirSource {
    /// Every attestation in the directory, newest first. The caller verifies them and keeps
    /// the newest that passes.
    fn latest(&self) -> Result<Vec<RawAttestation>> {
        let mut all = self.read_all()?;
        all.sort_by_key(|r| std::cmp::Reverse(Attestation::parse_unverified(r).map(|(_, t)| t).unwrap_or(0)));
        Ok(all)
    }

    fn history(&self, from: u64, to: u64) -> Result<Vec<RawAttestation>> {
        Ok(self
            .read_all()?
            .into_iter()
            .filter(|r| Attestation::parse_unverified(r).is_ok_and(|(_, t)| from <= u64::from(t) && u64::from(t) <= to))
            .collect())
    }

    fn has_history(&self) -> bool {
        true
    }
}
