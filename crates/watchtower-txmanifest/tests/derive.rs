//! The deriver on lending_v5's real manifest and program: one program behind every state,
//! and an address for each state that moves with its state params.
//!
//! lending_v5 isn't in this repository: `LENDING_V5_DIR` names a checkout of its directory,
//! and without it the test is skipped.

use std::path::PathBuf;

use watchtower_core::engine::AddressDeriver;
use watchtower_core::{Fields, WatchExtension};
use watchtower_txmanifest::{ElementsNetwork, TxManifestDeriver};

const ACTIVE: &str = "lending_collateral_active";
const PENDING: &str = "lending_collateral_liquidating";

fn contract() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var("LENDING_V5_DIR").ok()?);
    dir.join("txmanifest.watch.json").is_file().then_some(dir)
}

/// An instance with a distinct value in every template field, as the wallet library's own
/// lending_v5 derivation test makes one.
fn instance(dir: &std::path::Path) -> Fields {
    let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("txmanifest.json")).unwrap()).unwrap();
    let fields = m["contract_templates"]["lending_contract"]["fields"].as_object().unwrap();
    let mut f: Fields = fields
        .iter()
        .enumerate()
        .map(|(i, (name, def))| {
            let value = match def["type"].as_str().unwrap_or_default() {
                "u8" => (i as u64 % 200).to_string(),
                "u16" | "u32" | "u64" => (1_000 + i as u64).to_string(),
                "string" => format!("not-a-compile-param-{i}"),
                _ => format!("{:02x}", i as u8 + 1).repeat(32),
            };
            (name.clone(), value)
        })
        .collect();
    f.insert("CURRENT_DEBT".into(), "151500000".into());
    f
}

fn fields(pairs: &[(&str, &str)]) -> Fields {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn lending_v5_addresses() {
    let Some(dir) = contract() else {
        eprintln!("skipped: no lending_v5 (set LENDING_V5_DIR to its directory)");
        return;
    };
    let ext = WatchExtension::load(dir.join("txmanifest.watch.json")).unwrap();
    let inst = instance(&dir);
    let d = TxManifestDeriver::new(ElementsNetwork::LiquidTestnet);

    // One program behind both states: a spend of either reveals the same leaf.
    let leaf = d.program_leaf(&ext, ACTIVE, &inst).unwrap();
    assert_eq!(d.program_leaf(&ext, PENDING, &inst).unwrap(), leaf);

    // The active address commits to the debt.
    let active = d.derive(&ext, ACTIVE, &inst, &fields(&[("CURRENT_DEBT", "151500000")])).unwrap();
    assert_eq!(d.derive(&ext, ACTIVE, &inst, &fields(&[("CURRENT_DEBT", "151500000")])).unwrap(), active, "deterministic");
    assert_ne!(d.derive(&ext, ACTIVE, &inst, &fields(&[("CURRENT_DEBT", "100000000")])).unwrap(), active);
    assert!(active.is_v1_p2tr(), "a taproot output");

    // Each claim is its own pending address.
    let claim = |ts: &str, price: &str| {
        d.derive(&ext, PENDING, &inst, &fields(&[("CLAIM_TIMESTAMP", ts), ("CLAIM_PRICE", price), ("CURRENT_DEBT", "151500000")]))
            .unwrap()
    };
    let pending = claim("1741514400", "6000000");
    assert_ne!(pending, active);
    assert_ne!(claim("1741514400", "5900000"), pending);
    assert_ne!(claim("1741514460", "6000000"), pending);

    // A claim without its state can't be derived.
    assert!(d.derive(&ext, PENDING, &inst, &Fields::new()).is_err());
}
