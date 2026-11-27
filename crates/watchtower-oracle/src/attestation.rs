//! The oracle attestation format, v1: an oracle's BIP-340 signature over
//!
//! ```text
//! digest = SHA256(tag ‖ tag ‖ feed_id ‖ value ‖ time ‖ info ‖ nonce)
//! tag    = SHA256("simplicity-oracle/attestation/v1")
//! ```
//!
//! Every field is fixed width (108 bytes in all), so a covenant rebuilds the digest with a
//! few hash calls and checks it with `jet::bip_0340_verify`, parsing nothing.
//!
//! | Field | Bytes | |
//! |---|---|---|
//! | `feed_id` | 32 | the feed's name in printable ASCII, such as `BTC/USD:2`, zero-padded |
//! | `value` | 8 | unsigned, big-endian, scaled as the name says: `BTC/USD:2` is US cents per BTC |
//! | `time` | 4 | unsigned, big-endian: the Unix time the value applies to |
//! | `info` | 32 | SHA-256 of the oracle's published description of its method |
//! | `nonce` | 32 | zero for a public attestation, or a value tying it to one use |

use anyhow::{anyhow, ensure, Context, Result};
use elements::secp256k1_zkp::{schnorr, Message, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

use crate::crypto::{hex32, secp, tagged_hash};

pub const ATTESTATION_TAG: &str = "simplicity-oracle/attestation/v1";

/// An attestation as an oracle publishes it, in JSON. Bytes are lower-case hex, `feed` is
/// the name without its padding, and `value` is a decimal string, because JavaScript numbers
/// can't hold every 64-bit integer. Other fields an oracle adds are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAttestation {
    /// The oracle's x-only public key.
    pub key: String,
    pub feed: String,
    pub value: String,
    pub time: u32,
    pub info: String,
    pub nonce: String,
    pub sig: String,
}

/// A verified attestation: `key` signed it. Whether `key` is trusted is a separate question,
/// which each contract answers with its own root key and a certificate chain.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub feed: String,
    pub value: u64,
    pub time: u32,
    pub info: [u8; 32],
    pub nonce: [u8; 32],
    pub key: XOnlyPublicKey,
    pub sig: [u8; 64],
    pub raw: RawAttestation,
}

/// A feed's name as its 32-byte id: printable ASCII (`0x21` to `0x7e`), at most 32 bytes,
/// zero-padded.
pub fn feed_id(name: &str) -> Result<[u8; 32]> {
    let b = name.as_bytes();
    ensure!(!b.is_empty() && b.len() <= 32, "feed {name:?} is not 1 to 32 bytes");
    ensure!(b.iter().all(|c| (0x21..=0x7e).contains(c)), "feed {name:?} is not printable ASCII without spaces");
    let mut out = [0u8; 32];
    out[..b.len()].copy_from_slice(b);
    Ok(out)
}

/// The digest an oracle signs.
pub fn digest(feed_id: &[u8; 32], value: u64, time: u32, info: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    tagged_hash(ATTESTATION_TAG, &[feed_id, &value.to_be_bytes(), &time.to_be_bytes(), info, nonce])
}

pub fn parse_key(hex: &str) -> Result<XOnlyPublicKey> {
    XOnlyPublicKey::from_slice(&hex32(hex)?).map_err(|e| anyhow!("{hex:?} is not an x-only public key: {e}"))
}

pub fn parse_sig(hex: &str) -> Result<[u8; 64]> {
    let b = hex::decode(hex.trim().trim_start_matches("0x")).context("the signature is not hex")?;
    b.try_into().map_err(|_| anyhow!("the signature is not 64 bytes"))
}

impl Attestation {
    /// Parse and verify a raw attestation. Untrusted input: errors, never panics.
    pub fn verify(raw: &RawAttestation) -> Result<Attestation> {
        let fid = feed_id(&raw.feed)?;
        let value: u64 = raw.value.trim().parse().with_context(|| format!("value {:?} is not a u64", raw.value))?;
        let info = hex32(&raw.info).context("info")?;
        let nonce = hex32(&raw.nonce).context("nonce")?;
        let key = parse_key(&raw.key).context("key")?;
        let sig = parse_sig(&raw.sig)?;
        let msg = Message::from_digest_slice(&digest(&fid, value, raw.time, &info, &nonce)).expect("32 bytes");
        let schnorr = schnorr::Signature::from_slice(&sig).map_err(|e| anyhow!("signature: {e}"))?;
        secp()
            .verify_schnorr(&schnorr, &msg, &key)
            .map_err(|_| anyhow!("the BIP-340 signature does not verify under {}", raw.key))?;
        Ok(Attestation { feed: raw.feed.clone(), value, time: raw.time, info, nonce, key, sig, raw: raw.clone() })
    }

    /// Value and time, without checking the signature: for ordering what a source serves.
    pub fn parse_unverified(raw: &RawAttestation) -> Result<(u64, u32)> {
        Ok((raw.value.trim().parse()?, raw.time))
    }

    /// The digest the oracle signed, which names the attestation: by the format's first rule,
    /// one key signs one value per feed and time.
    pub fn digest(&self) -> [u8; 32] {
        digest(&feed_id(&self.feed).expect("checked by verify"), self.value, self.time, &self.info, &self.nonce)
    }

    /// The key and the digest, in hex.
    pub fn id(&self) -> String {
        format!("{}:{}", hex::encode(self.key.serialize()), hex::encode(self.digest()))
    }

    /// A public attestation, which anyone may use: its nonce is zero.
    pub fn is_public(&self) -> bool {
        self.nonce == [0; 32]
    }
}
