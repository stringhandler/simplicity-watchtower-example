//! A certified attestation as the witness values a covenant takes, so any contract that
//! checks attestations with the standard functions can be answered by the same code:
//!
//! | Witness | SimplicityHL type | |
//! |---|---|---|
//! | `ATTESTATION` | `(u64, u32, u256, Signature)` | value, time, info, signature |
//! | `CHAIN` | `Either<Certificate, (Certificate, Certificate)>` | the certificates under the contract's root key |
//!
//! where `Certificate` is `(Pubkey, u256, u32, u32, Signature)`: subject, feed id, valid
//! from, valid until, signature. The feed id and the root key are the contract's own
//! constants, and the nonce is zero: the standard check takes public attestations only.
//! An action that takes several attestations names each extra group with a prefix:
//! `P_ATTESTATION`, `P_CHAIN`.

use std::collections::BTreeMap;

use anyhow::{ensure, Result};

use crate::{Attestation, Chain};

/// The `codec` an extension names for these witnesses.
pub const SIMPLICITY_ORACLE_V1: &str = "simplicity-oracle-v1";

/// `ATTESTATION` and `CHAIN` for `att` and its chain, each a SimplicityHL literal, with
/// `prefix` prepended for an extra group (`""` for the default group).
pub fn attestation_params(prefix: &str, att: &Attestation, chain: &Chain) -> Result<BTreeMap<String, String>> {
    ensure!(att.is_public(), "the attestation's nonce ties it to one use; the standard check takes public attestations");
    ensure!(chain.last().subject_key()? == att.key, "the chain certifies another key than the attestation's");
    let group = |name: &str| if prefix.is_empty() { name.to_string() } else { format!("{prefix}_{name}") };
    let attestation = format!("({}, {}, 0x{}, 0x{})", att.value, att.time, hex::encode(att.info), hex::encode(att.sig));
    Ok(BTreeMap::from([(group("ATTESTATION"), attestation), (group("CHAIN"), chain.witness()?)]))
}
