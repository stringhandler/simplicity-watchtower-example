//! Routing a transaction to its contract by the program leaf a Simplicity input reveals.
//!
//! Checked against the lending_v4 README's testnet transactions, stored as hex in
//! `tests/fixtures/<txid>.hex` by `scripts/fetch-fixtures.sh`; skipped if absent. For
//! every Simplicity input that spends another fixture's output, the leaf read from the
//! witness must be committed in that output's taproot key, and all of one loan's spends
//! must share one leaf.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use lwk_wollet::elements::schnorr::TweakedPublicKey;
use lwk_wollet::elements::secp256k1_zkp::{Secp256k1, XOnlyPublicKey};
use lwk_wollet::elements::taproot::{ControlBlock, TapLeafHash};
use lwk_wollet::elements::hashes::Hash;
use lwk_wollet::elements::{Script, Transaction, Txid};
use watchtower_announce::simplicity_program_leaf;

const README_TXS: [&str; 5] = [
    "88ed904ddca2a64f8a718ddb43ebd445f060c93ce2cf7409dd8df586a4a4579f", // AcceptOffer
    "6ceb7f96e8f6f75f340aac7f2f82adf492f843885f390557534a121cf61f75e7", // StartLiquidation
    "74948e4f5f8fc15f1de44a1d2a7d9c0044ac923b1bf7b37e63552aedb72f29bb", // CancelLiquidation
    "8259dd1aaee8e81bfff44f19e21f43ae56e294269d1688acba4a69e440961b9d", // StartLiquidation
    "73cd23e7399ab9b80c862fb9078a1273efbedf2ceb19d3158bf16d1bf481293f", // FinishLiquidation
];

fn decode_tx_hex(h: &str) -> Transaction {
    lwk_wollet::elements::encode::deserialize(&hex::decode(h).unwrap()).unwrap()
}

fn fixtures() -> Option<Vec<Transaction>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    README_TXS
        .iter()
        .map(|t| std::fs::read_to_string(dir.join(format!("{t}.hex"))).ok().map(|h| decode_tx_hex(h.trim())))
        .collect()
}

#[test]
fn program_leaf_is_committed_in_the_spent_output() {
    let Some(txs) = fixtures() else {
        eprintln!("skipped: run scripts/fetch-fixtures.sh");
        return;
    };
    let by_txid: HashMap<Txid, &Transaction> = txs.iter().map(|t| (t.txid(), t)).collect();
    let secp = Secp256k1::verification_only();
    let mut leaves = BTreeSet::new();
    let mut checked = 0;
    for tx in &txs {
        for input in &tx.input {
            let Some(prev) = by_txid.get(&input.previous_output.txid) else { continue };
            let Some(leaf) = simplicity_program_leaf(input) else { continue };
            let stack = &input.witness.script_witness;
            let cmr = Script::from(stack[2].clone());
            let cb = ControlBlock::from_slice(&stack[3]).unwrap();
            assert_eq!(TapLeafHash::from_script(&cmr, cb.leaf_version).to_byte_array(), leaf);

            let spk = &prev.output[input.previous_output.vout as usize].script_pubkey;
            let key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..]).unwrap();
            assert!(
                cb.verify_taproot_commitment(&secp, &TweakedPublicKey::new(key), &cmr),
                "{}: the witness's program is not committed in the spent output",
                tx.txid()
            );
            leaves.insert(leaf);
            checked += 1;
        }
    }
    // Start, cancel, start, finish: each spends the previous transaction's loan output.
    assert_eq!(checked, 4, "lending inputs that spend a fixture output");
    assert_eq!(leaves.len(), 1, "every state of one loan runs the same program leaf");
}

#[test]
fn other_inputs_have_no_leaf() {
    let Some(txs) = fixtures() else { return };
    // Wallet inputs (lender NFT, fees) end in a signature or a pubkey, not a Simplicity
    // control block.
    let is_simplicity = |w: &Vec<Vec<u8>>| w.last().is_some_and(|cb| cb.len() >= 33 && cb[0] & 0xfe == 0xbe);
    let mut others = 0;
    for input in txs.iter().flat_map(|t| &t.input) {
        let shape: Vec<usize> = input.witness.script_witness.iter().map(Vec::len).collect();
        if is_simplicity(&input.witness.script_witness) {
            assert!(simplicity_program_leaf(input).is_some(), "Simplicity input {shape:?}");
        } else {
            eprintln!("non-Simplicity input, witness element sizes {shape:?}");
            assert_eq!(simplicity_program_leaf(input), None, "{shape:?}");
            others += 1;
        }
    }
    assert!(others > 0, "the fixtures include wallet inputs");
}
