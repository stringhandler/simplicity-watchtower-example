//! Oracle key certificates, v1. A contract commits to one root key, not to an oracle's key.
//! The root certifies oracle keys, or certifies a delegate that certifies them, so the root
//! stays offline and the oracles can change without new contracts:
//!
//! ```text
//! digest = SHA256(ctag ‖ ctag ‖ subject ‖ role ‖ feed_id ‖ valid_from ‖ valid_until)
//! ctag   = SHA256("simplicity-oracle/certificate/v1")
//! ```
//!
//! signed by the issuer with BIP-340. `subject` is the certified x-only key; `role` is 1 if
//! it signs attestations and 2 if it signs certificates; `feed_id` is the feed it may sign
//! for, or zero for any; the range bounds the attestation times it covers, as 4-byte
//! big-endian Unix seconds. There is no issuer field: a BIP-340 signature commits to its
//! signer's key, so a certificate verifies only under the key that issued it.
//!
//! An attestation is accepted under a root key with a chain of one certificate (root to
//! oracle, role 1) or two (root to delegate, role 2, then delegate to oracle, role 1), every
//! one covering the attestation's time and feed.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{anyhow, ensure, Context, Result};
use elements::secp256k1_zkp::{schnorr, Message, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

use crate::attestation::{feed_id, parse_key, parse_sig};
use crate::crypto::{secp, tagged_hash};

pub const CERTIFICATE_TAG: &str = "simplicity-oracle/certificate/v1";
/// The subject signs attestations.
pub const ROLE_ORACLE: u8 = 1;
/// The subject signs certificates.
pub const ROLE_DELEGATE: u8 = 2;

/// A certificate as an issuer publishes it, in JSON. `issuer` isn't signed: it tells a
/// reader which key to check against. `feed` is the name without padding, or `null` for any
/// feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    #[serde(default)]
    pub issuer: Option<String>,
    pub subject: String,
    pub role: u8,
    pub feed: Option<String>,
    pub valid_from: u32,
    pub valid_until: u32,
    pub sig: String,
}

impl Certificate {
    /// A certificate file's certificates: one, or an array of them, such as a delegate's
    /// certificate and the oracle's, so one file can hold a whole chain.
    pub fn load(path: &Path) -> Result<Vec<Certificate>> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(Certificate),
            Many(Vec<Certificate>),
        }
        let raw = std::fs::read_to_string(path).with_context(|| format!("cannot read certificate {}", path.display()))?;
        match serde_json::from_str(&raw).with_context(|| format!("cannot parse certificate {}", path.display()))? {
            OneOrMany::One(c) => Ok(vec![c]),
            OneOrMany::Many(cs) => Ok(cs),
        }
    }

    pub fn subject_key(&self) -> Result<XOnlyPublicKey> {
        parse_key(&self.subject).context("subject")
    }

    /// The feed's 32-byte id, or zero for any feed.
    pub fn feed_id(&self) -> Result<[u8; 32]> {
        self.feed.as_deref().map(feed_id).unwrap_or(Ok([0; 32]))
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        let subject = self.subject_key()?.serialize();
        Ok(tagged_hash(
            CERTIFICATE_TAG,
            &[&subject, &[self.role], &self.feed_id()?, &self.valid_from.to_be_bytes(), &self.valid_until.to_be_bytes()],
        ))
    }

    /// Check `issuer` signed it.
    pub fn verify(&self, issuer: &XOnlyPublicKey) -> Result<()> {
        ensure!(self.role == ROLE_ORACLE || self.role == ROLE_DELEGATE, "role {} is neither 1 nor 2", self.role);
        let msg = Message::from_digest_slice(&self.digest()?).expect("32 bytes");
        let sig = schnorr::Signature::from_slice(&parse_sig(&self.sig)?).map_err(|e| anyhow!("signature: {e}"))?;
        secp()
            .verify_schnorr(&sig, &msg, issuer)
            .map_err(|_| anyhow!("the certificate's signature does not verify under {}", hex::encode(issuer.serialize())))
    }

    /// Whether it covers an attestation for `feed` at `time`.
    pub fn covers(&self, feed: &str, time: u32) -> bool {
        self.valid_from <= time && time <= self.valid_until && self.feed.as_deref().is_none_or(|f| f == feed)
    }

    /// `(subject, feed_id, valid_from, valid_until, sig)`, a SimplicityHL literal: the
    /// `Certificate` type the covenant takes. The role isn't there: the certificate's place in
    /// the chain fixes it.
    pub fn witness(&self) -> Result<String> {
        Ok(format!(
            "(0x{}, 0x{}, {}, {}, 0x{})",
            hex::encode(self.subject_key()?.serialize()),
            hex::encode(self.feed_id()?),
            self.valid_from,
            self.valid_until,
            hex::encode(parse_sig(&self.sig)?)
        ))
    }
}

/// The certificates that let an oracle key sign for a root key: one from the root, or a
/// delegate's from the root and the oracle's from the delegate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chain {
    One(Certificate),
    Two(Certificate, Certificate),
}

impl Chain {
    /// The certificate that names the oracle key.
    pub fn last(&self) -> &Certificate {
        match self {
            Chain::One(c) | Chain::Two(_, c) => c,
        }
    }

    /// The last attestation time every certificate covers.
    pub fn valid_until(&self) -> u32 {
        match self {
            Chain::One(c) => c.valid_until,
            Chain::Two(link, c) => link.valid_until.min(c.valid_until),
        }
    }

    /// The `Chain` witness, `Either<Certificate, (Certificate, Certificate)>`.
    pub fn witness(&self) -> Result<String> {
        Ok(match self {
            Chain::One(c) => format!("Left({})", c.witness()?),
            Chain::Two(link, c) => format!("Right(({}, {}))", link.witness()?, c.witness()?),
        })
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Chain::One(_) => "one certificate",
            Chain::Two(..) => "a delegate's certificate and the oracle's",
        }
    }
}

/// One certificate file as last loaded: its path, its mtime then, and its certificates or
/// why it didn't load.
type LoadedFile = (PathBuf, Option<SystemTime>, Result<Vec<Certificate>, String>);

/// A feed's certificate files, reloaded when they change on disk.
pub struct CertStore {
    paths: Vec<PathBuf>,
    loaded: Vec<LoadedFile>,
}

impl CertStore {
    pub fn new(paths: Vec<PathBuf>) -> CertStore {
        let mut s = CertStore { paths, loaded: Vec::new() };
        s.reload_if_changed();
        s
    }

    pub fn from_certs(certs: Vec<Certificate>) -> CertStore {
        CertStore { paths: Vec::new(), loaded: vec![(PathBuf::new(), None, Ok(certs))] }
    }

    /// Reload any file whose mtime changed. Returns true if anything changed.
    pub fn reload_if_changed(&mut self) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        let mut changed = false;
        let mut next = Vec::new();
        for p in &self.paths {
            let mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
            match self.loaded.iter().find(|(q, _, _)| q == p) {
                Some((_, m, c)) if *m == mtime && mtime.is_some() => next.push((p.clone(), *m, c.clone())),
                _ => {
                    changed = true;
                    next.push((p.clone(), mtime, Certificate::load(p).map_err(|e| format!("{e:#}"))));
                }
            }
        }
        self.loaded = next;
        changed
    }

    pub fn load_errors(&self) -> Vec<(PathBuf, String)> {
        self.loaded.iter().filter_map(|(p, _, c)| c.as_ref().err().map(|e| (p.clone(), e.clone()))).collect()
    }

    pub fn certs(&self) -> impl Iterator<Item = &Certificate> {
        self.loaded.iter().filter_map(|(_, _, c)| c.as_ref().ok()).flatten()
    }

    /// Certificates with `role` that `issuer` signed and that cover `(feed, time)`.
    fn issued<'a>(&'a self, issuer: XOnlyPublicKey, role: u8, feed: &'a str, time: u32) -> impl Iterator<Item = &'a Certificate> {
        self.certs().filter(move |c| c.role == role && c.covers(feed, time) && c.verify(&issuer).is_ok())
    }

    /// A chain under `root` that lets `oracle` sign for `feed` at `time`: one certificate if
    /// there is one, else two.
    pub fn chain(&self, root: &XOnlyPublicKey, oracle: &XOnlyPublicKey, feed: &str, time: u32) -> Option<Chain> {
        let names = |c: &&Certificate| c.subject_key().is_ok_and(|k| &k == oracle);
        if let Some(c) = self.issued(*root, ROLE_ORACLE, feed, time).find(names) {
            return Some(Chain::One(c.clone()));
        }
        for link in self.issued(*root, ROLE_DELEGATE, feed, time) {
            let Ok(delegate) = link.subject_key() else { continue };
            if let Some(c) = self.issued(delegate, ROLE_ORACLE, feed, time).find(names) {
                return Some(Chain::Two(link.clone(), c.clone()));
            }
        }
        None
    }

    /// The last attestation time any chain under `root` covers for `feed`, whichever oracle
    /// key it names. Certificates are checked against their issuers, not against a time.
    pub fn newest_expiry(&self, root: &XOnlyPublicKey, feed: &str) -> Option<u32> {
        let mut best: Option<u32> = None;
        let mut consider = |t: u32| best = Some(best.map_or(t, |b| b.max(t)));
        let for_feed = |c: &&Certificate| c.feed.as_deref().is_none_or(|f| f == feed);
        for c in self.certs().filter(for_feed).filter(|c| c.verify(root).is_ok()) {
            match c.role {
                ROLE_ORACLE => consider(c.valid_until),
                _ => {
                    let Ok(delegate) = c.subject_key() else { continue };
                    for o in self.certs().filter(for_feed).filter(|o| o.role == ROLE_ORACLE && o.verify(&delegate).is_ok()) {
                        consider(c.valid_until.min(o.valid_until));
                    }
                }
            }
        }
        best
    }
}
