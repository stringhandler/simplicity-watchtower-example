//! The covenant side of announcements and the watchtower fee: run the reference checks in
//! `standards/announce.simf` against real transactions, through the wallet library's
//! dry run, with the announcement built by this crate. If the Rust encoder
//! and the covenant disagree on a single byte, `valid_start_passes` fails.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use lwk_wollet::elements::confidential::{Asset, Nonce, Value};
use lwk_wollet::elements::hashes::{sha256, Hash};
use lwk_wollet::elements::{AssetId, BlockHash, LockTime, Script, Transaction, TxIn, TxOut, TxOutWitness};
use tx_manifest_lib::chain::ChainFamily;
use tx_manifest_lib::covenant::{dry_run_covenant, CompileOpts};
use tx_manifest_lib::programs::ProgramSource;
use watchtower_announce::{Announcement, FieldType, Layout};

const TESTNET_LBTC: &str = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
const MAINNET_LBTC: &str = "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d";
const FEE: u64 = 1_000;
// The announced state's three params: any values will do.
const A: u64 = 1_741_514_400;
const B: u64 = 6_000_000;
const C: u64 = 151_500_000;

fn lbtc() -> AssetId {
    TESTNET_LBTC.parse().unwrap()
}

fn out(spk: Script, asset: AssetId, value: u64) -> TxOut {
    TxOut {
        asset: Asset::Explicit(asset),
        value: Value::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: spk,
        witness: TxOutWitness::default(),
    }
}

/// The watchtower's address for this contract: any script will do; the covenant holds
/// its SHA256.
fn watchtower_spk() -> Script {
    let mut b = vec![0x00, 0x14];
    b.extend_from_slice(&[0xab; 20]);
    Script::from(b)
}

fn layout() -> Layout {
    Layout {
        fields: vec![
            ("A".into(), FieldType::U64),
            ("B".into(), FieldType::U64),
            ("C".into(), FieldType::U64),
        ],
    }
}

fn announcement(b: u64) -> Announcement {
    let params: BTreeMap<String, String> = [("A", A), ("B", b), ("C", C)]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    Announcement { vout: 0, tag: 1, body: layout().encode(&params).unwrap() }
}

/// A claim-shaped transaction: the window state's output, another output, the
/// announcement, the watchtower fee, the network fee.
fn start_tx() -> Transaction {
    let pending = Script::from([vec![0x51, 0x20], vec![0x11; 32]].concat());
    let nft: AssetId = "11".repeat(32).parse().unwrap();
    Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![
            out(pending, lbtc(), 3_000),
            out(watchtower_spk(), nft, 1),
            out(announcement(B).script(), lbtc(), 0),
            out(watchtower_spk(), lbtc(), FEE),
            out(Script::new(), lbtc(), 300),
        ],
    }
}

fn run(tx: Transaction) -> anyhow::Result<()> {
    let program = ProgramSource::read_unpinned(Path::new(env!("CARGO_MANIFEST_DIR")).join("standards/announce.simf"))?;
    let spk_hash = sha256::Hash::hash(watchtower_spk().as_bytes());
    let params: HashMap<String, String> = [
        ("WATCHTOWER_SCRIPT_HASH", hex::encode(spk_hash.to_byte_array())),
        ("WATCHTOWER_FEE", FEE.to_string()),
        ("FEE_ASSET_ID", TESTNET_LBTC.to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let hints: HashMap<String, String> = [
        ("WATCHTOWER_SCRIPT_HASH", "bytes32"),
        ("WATCHTOWER_FEE", "u64"),
        ("FEE_ASSET_ID", "liquid.asset_id"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let witnesses = serde_json::json!({
        "A": { "type": "simplicityhl", "value": A.to_string() },
        "B": { "type": "simplicityhl", "value": B.to_string() },
        "C": { "type": "simplicityhl", "value": C.to_string() },
    });
    let utxo = out(Script::from(vec![0x51, 0x20]), lbtc(), 3_000);
    let genesis: BlockHash = "00".repeat(32).parse().unwrap();
    dry_run_covenant(
        &program,
        &params,
        &hints,
        &[],
        Some(&witnesses),
        None,
        Arc::new(tx),
        &[utxo],
        0,
        genesis,
        ChainFamily::Elements,
        false,
        CompileOpts::default(),
    )
}

#[test]
fn valid_start_passes() {
    run(start_tx()).expect("the reference checks accept the encoder's announcement");
}

#[test]
fn tampered_announcement_fails() {
    let mut tx = start_tx();
    tx.output[2].script_pubkey = announcement(B + 1).script();
    assert!(run(tx).is_err());
}

#[test]
fn missing_or_misplaced_announcement_fails() {
    let mut tx = start_tx();
    tx.output.swap(2, 3);
    assert!(run(tx).is_err(), "announcement and fee swapped");

    let mut tx = start_tx();
    tx.output[2].script_pubkey = Script::from(vec![0x6a]);
    assert!(run(tx).is_err(), "bare OP_RETURN");
}

#[test]
fn any_push_and_trailing_data_pass() {
    // Readers take the first push whatever its opcode, so the covenant must too.
    let p = announcement(B).payload();
    let mut raw = vec![0x6a, 0x4c, p.len() as u8];
    raw.extend_from_slice(&p);
    raw.extend_from_slice(&[0x01, 0xff]);
    let mut tx = start_tx();
    tx.output[2].script_pubkey = Script::from(raw);
    run(tx).expect("OP_PUSHDATA1 and a trailing push are accepted");
}

#[test]
fn bad_watchtower_fee_fails() {
    let mut tx = start_tx();
    tx.output[3].value = Value::Explicit(FEE - 1);
    assert!(run(tx).is_err(), "fee below WATCHTOWER_FEE");

    let mut tx = start_tx();
    tx.output[3].script_pubkey = Script::from(vec![0x00, 0x14, 0xcd, 0xcd]);
    assert!(run(tx).is_err(), "fee to another script");

    let mut tx = start_tx();
    tx.output[3].asset = Asset::Explicit(MAINNET_LBTC.parse().unwrap());
    assert!(run(tx).is_err(), "fee in another asset");

    let mut tx = start_tx();
    tx.output[3].value = Value::Explicit(FEE + 500);
    run(tx).expect("overpaying is fine");
}
