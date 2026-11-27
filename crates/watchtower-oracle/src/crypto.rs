//! Hash and curve helpers shared by the oracle codec, certificates and their users.

use std::sync::OnceLock;

use elements::hashes::{sha256 as sha256h, Hash, HashEngine};
use elements::secp256k1_zkp::{All, Secp256k1};

pub fn secp() -> &'static Secp256k1<All> {
    static CTX: OnceLock<Secp256k1<All>> = OnceLock::new();
    CTX.get_or_init(Secp256k1::new)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256h::Hash::hash(data).to_byte_array()
}

/// BIP-340 tagged hash: `sha256(sha256(tag) ‖ sha256(tag) ‖ parts…)`.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = sha256(tag.as_bytes());
    let mut e = sha256h::HashEngine::default();
    e.input(&t);
    e.input(&t);
    for p in parts {
        e.input(p);
    }
    sha256h::Hash::from_engine(e).to_byte_array()
}

pub fn hex32(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim().trim_start_matches("0x");
    let v = hex::decode(s)?;
    anyhow::ensure!(v.len() == 32, "expected 32 bytes of hex, got {}", v.len());
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
