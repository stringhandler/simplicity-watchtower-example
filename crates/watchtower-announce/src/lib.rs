//! Watchtower announcements, version 1.
//!
//! A covenant UTXO's address commits to its state params, such as a claim's price, but
//! the address alone doesn't reveal them. So a transaction into a window state (and,
//! optionally, one that changes a tracked state's params) carries an OP_RETURN that
//! publishes them. Its first push is
//!
//! ```text
//! "WTA" ‖ version (1) ‖ vout (1) ‖ tag (1) ‖ params (fixed width, big-endian)
//! ```
//!
//! The covenant guarantees the announcement is present (`standards/announce.simf`). It
//! never makes it trustworthy: a reader re-derives output `vout`'s address from the
//! decoded params and ignores the announcement if it does not match.

use std::collections::BTreeMap;

use anyhow::{bail, ensure, Result};
use elements::hashes::Hash;
use elements::opcodes::all::OP_RETURN;
use elements::script::{Builder, Instruction};
use elements::taproot::{LeafVersion, TapLeafHash};
use elements::{Script, Transaction, TxIn};

pub const MAGIC: [u8; 3] = *b"WTA";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 6;
/// The longest payload one immediate push carries (opcodes 0x01..=0x4b).
pub const MAX_PAYLOAD: usize = 75;

/// A field type in an announcement layout. Every type is fixed width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    U8,
    U16,
    U32,
    U64,
    /// 32 bytes as the program sees them, written in hex in the same order.
    Bytes32,
    /// An asset id: 32 bytes as the program sees them (Elements' internal order), but
    /// written in hex in display order, as instance files, explorers and `liquid.asset_id`
    /// params do. So the bytes are the hex reversed.
    AssetId,
}

impl FieldType {
    pub fn parse(s: &str) -> Result<FieldType> {
        Ok(match s {
            "u8" => FieldType::U8,
            "u16" => FieldType::U16,
            "u32" => FieldType::U32,
            "u64" => FieldType::U64,
            "bytes32" => FieldType::Bytes32,
            "asset_id" => FieldType::AssetId,
            other => bail!("announcement fields are u8, u16, u32, u64, bytes32 or asset_id, not {other:?}"),
        })
    }

    pub fn width(self) -> usize {
        match self {
            FieldType::U8 => 1,
            FieldType::U16 => 2,
            FieldType::U32 => 4,
            FieldType::U64 => 8,
            FieldType::Bytes32 | FieldType::AssetId => 32,
        }
    }

    /// Encode a param value as the manifest writes it: decimal for integers, hex
    /// (optionally `0x`-prefixed) for `bytes32` and `asset_id`.
    fn encode(self, value: &str, out: &mut Vec<u8>) -> Result<()> {
        let v = value.trim();
        let int = |max: u64| -> Result<u64> {
            let n: u64 = v.parse().map_err(|e| anyhow::anyhow!("{v:?} is not a decimal integer: {e}"))?;
            ensure!(n <= max, "{n} does not fit the field");
            Ok(n)
        };
        match self {
            FieldType::U8 => out.push(int(u8::MAX as u64)? as u8),
            FieldType::U16 => out.extend_from_slice(&(int(u16::MAX as u64)? as u16).to_be_bytes()),
            FieldType::U32 => out.extend_from_slice(&(int(u32::MAX as u64)? as u32).to_be_bytes()),
            FieldType::U64 => out.extend_from_slice(&int(u64::MAX)?.to_be_bytes()),
            FieldType::Bytes32 | FieldType::AssetId => {
                let mut b = hex::decode(v.trim_start_matches("0x"))?;
                ensure!(b.len() == 32, "{v:?} is not 32 bytes");
                if self == FieldType::AssetId {
                    b.reverse();
                }
                out.extend_from_slice(&b);
            }
        }
        Ok(())
    }

    fn decode(self, b: &[u8]) -> String {
        let mut word = [0u8; 8];
        match self {
            FieldType::Bytes32 => hex::encode(b),
            FieldType::AssetId => hex::encode(b.iter().rev().copied().collect::<Vec<u8>>()),
            _ => {
                word[8 - b.len()..].copy_from_slice(b);
                u64::from_be_bytes(word).to_string()
            }
        }
    }
}

/// The ordered params of one window's announcement, from the watch extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub fields: Vec<(String, FieldType)>,
}

impl Layout {
    pub fn body_len(&self) -> usize {
        self.fields.iter().map(|(_, t)| t.width()).sum()
    }

    /// Check the layout fits one immediate push.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            HEADER_LEN + self.body_len() <= MAX_PAYLOAD,
            "announcement is {} bytes; at most {MAX_PAYLOAD} fit one push",
            HEADER_LEN + self.body_len()
        );
        Ok(())
    }

    pub fn encode(&self, params: &BTreeMap<String, String>) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(self.body_len());
        for (name, ty) in &self.fields {
            let v = params.get(name).ok_or_else(|| anyhow::anyhow!("no value for {name}"))?;
            ty.encode(v, &mut body).map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
        }
        Ok(body)
    }

    /// Decode a body into the params, as the manifest writes them. `None` if the length
    /// is wrong.
    pub fn decode(&self, body: &[u8]) -> Option<BTreeMap<String, String>> {
        if body.len() != self.body_len() {
            return None;
        }
        let mut out = BTreeMap::new();
        let mut at = 0;
        for (name, ty) in &self.fields {
            out.insert(name.clone(), ty.decode(&body[at..at + ty.width()]));
            at += ty.width();
        }
        Some(out)
    }
}

/// A parsed announcement. `body` is undecoded until the tag's layout is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub vout: u8,
    pub tag: u8,
    pub body: Vec<u8>,
}

impl Announcement {
    pub fn payload(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(HEADER_LEN + self.body.len());
        p.extend_from_slice(&MAGIC);
        p.push(VERSION);
        p.push(self.vout);
        p.push(self.tag);
        p.extend_from_slice(&self.body);
        p
    }

    /// `OP_RETURN <payload>`, the scriptPubKey of the announcement output.
    pub fn script(&self) -> Script {
        Builder::new().push_opcode(OP_RETURN).push_slice(&self.payload()).into_script()
    }

    pub fn parse_payload(p: &[u8]) -> Option<Announcement> {
        if p.len() < HEADER_LEN || p[..3] != MAGIC || p[3] != VERSION {
            return None;
        }
        Some(Announcement { vout: p[4], tag: p[5], body: p[HEADER_LEN..].to_vec() })
    }

    /// The announcement in an OP_RETURN script: its first entry, pushed with any opcode.
    pub fn from_script(spk: &Script) -> Option<Announcement> {
        if !spk.is_op_return() {
            return None;
        }
        let mut it = spk.instructions();
        let _op_return = it.next()?;
        match it.next()?.ok()? {
            Instruction::PushBytes(p) => Announcement::parse_payload(p),
            Instruction::Op(_) => None,
        }
    }

    /// Every announcement in a transaction, with the index of the output carrying it.
    pub fn find(tx: &Transaction) -> Vec<(usize, Announcement)> {
        tx.output
            .iter()
            .enumerate()
            .filter_map(|(i, o)| Announcement::from_script(&o.script_pubkey).map(|a| (i, a)))
            .collect()
    }
}

/// Simplicity's tapleaf version on Elements.
pub const SIMPLICITY_LEAF_VERSION: u8 = 0xbe;

/// The program leaf a Simplicity input runs, which routes an announcement to its watch
/// without following outpoints. A reader that registered late, scans history, or lost the
/// contract's outpoint can still find it this way.
///
/// A Simplicity spend's witness is `[witness, program, cmr, control_block]`, optionally
/// tracked by an annex. The CMR is the tapscript, and `TapLeafHash(cmr, 0xbe)` is the
/// same leaf the watchtower computes for the instance at registration. `None` for any
/// other kind of input.
pub fn simplicity_program_leaf(input: &TxIn) -> Option<[u8; 32]> {
    let mut stack: &[Vec<u8>] = &input.witness.script_witness;
    if stack.len() >= 2 && stack.last().is_some_and(|a| a.first() == Some(&0x50)) {
        stack = &stack[..stack.len() - 1]; // annex
    }
    let [_, _, cmr, control_block] = stack else { return None };
    if cmr.len() != 32 || control_block.first().map(|b| b & 0xfe) != Some(SIMPLICITY_LEAF_VERSION) {
        return None;
    }
    let version = LeafVersion::from_u8(SIMPLICITY_LEAF_VERSION).ok()?;
    Some(TapLeafHash::from_script(&Script::from(cmr.clone()), version).to_byte_array())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three u64 params, as a claim of a price at a time against a debt might announce.
    pub fn example_layout() -> Layout {
        Layout { fields: ["A", "B", "C"].into_iter().map(|n| (n.to_string(), FieldType::U64)).collect() }
    }

    fn params() -> BTreeMap<String, String> {
        [("A", "1741514400"), ("B", "6000000"), ("C", "151500000")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn round_trip() {
        let layout = example_layout();
        layout.validate().unwrap();
        let a = Announcement { vout: 0, tag: 1, body: layout.encode(&params()).unwrap() };
        let payload = a.payload();
        assert_eq!(payload.len(), 30);
        assert_eq!(&payload[..6], &[0x57, 0x54, 0x41, 0x01, 0x00, 0x01]);
        assert_eq!(&payload[6..14], &1_741_514_400u64.to_be_bytes());
        let back = Announcement::from_script(&a.script()).unwrap();
        assert_eq!(back, a);
        assert_eq!(layout.decode(&back.body).unwrap(), params());
    }

    #[test]
    fn any_push_opcode_is_read() {
        let a = Announcement { vout: 0, tag: 1, body: vec![7; 24] };
        // OP_RETURN OP_PUSHDATA1 <len> <payload>: a non-minimal push of the same bytes.
        let p = a.payload();
        let mut raw = vec![0x6a, 0x4c, p.len() as u8];
        raw.extend_from_slice(&p);
        assert_eq!(Announcement::from_script(&Script::from(raw)), Some(a));
    }

    #[test]
    fn rejects_other_data() {
        let not_op_return = Script::from(vec![0x51, 0x20]);
        assert_eq!(Announcement::from_script(&not_op_return), None);
        let bare = Builder::new().push_opcode(OP_RETURN).into_script();
        assert_eq!(Announcement::from_script(&bare), None);
        let other = Builder::new().push_opcode(OP_RETURN).push_slice(b"WTB\x01\x00\x01").into_script();
        assert_eq!(Announcement::from_script(&other), None);
        let v2 = Builder::new().push_opcode(OP_RETURN).push_slice(b"WTA\x02\x00\x01").into_script();
        assert_eq!(Announcement::from_script(&v2), None);
        assert_eq!(example_layout().decode(&[0; 23]), None);
    }

    #[test]
    fn an_asset_id_is_announced_as_the_program_sees_it() {
        // Liquid testnet's L-BTC, in display order as explorers and instance files write it.
        let lbtc = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
        let layout = Layout { fields: vec![("ASSET".into(), FieldType::AssetId), ("KEY".into(), FieldType::Bytes32)] };
        let values: BTreeMap<String, String> = [("ASSET", lbtc), ("KEY", lbtc)].into_iter().map(|(k, v)| (k.into(), v.into())).collect();
        let body = layout.encode(&values).unwrap();
        assert_eq!(body[0], 0x49, "an asset id's bytes are its display hex reversed");
        assert_eq!(body[31], 0x14);
        assert_eq!(body[32], 0x14, "bytes32 keeps the hex's order");
        assert_eq!(layout.decode(&body).unwrap(), values);
        assert_eq!(FieldType::parse("asset_id").unwrap(), FieldType::AssetId);
    }

    #[test]
    fn layout_limits() {
        let big = Layout { fields: (0..3).map(|i| (format!("H{i}"), FieldType::Bytes32)).collect() };
        assert!(big.validate().is_err());
        assert!(FieldType::U8.encode("256", &mut Vec::new()).is_err());
        assert!(FieldType::parse("u128").is_err());
    }
}
