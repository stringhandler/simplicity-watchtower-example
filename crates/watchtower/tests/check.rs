//! `watchtower check` on a lending-shaped setup: a stand-in manifest, a watch extension, an
//! instance, and a `dir` oracle serving the oracle attestation format's test vector 1, with
//! the test root key's certificate for its key (vector C1).

use std::path::Path;
use std::process::Command;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../watchtower-oracle/tests/fixtures");
/// After the attestation (1792742400) and inside the certificate (to 1794700799).
const NOW: u64 = 1_792_742_450;
const ROOT: &str = "02690003b8eb4acc4d85df482b63a0e84e065927f77b38043df17ef1561bfad4";
/// tex1q… for the script 0014 99…99, and its script's SHA-256.
const FEE_ADDRESS: &str = "tex1qnxvenxvenxvenxvenxvenxvenxvenxve5k0gxd";
const FEE_HASH: &str = "1bde08e1436746d12b5ca12efc490fe7eec5eefd5e79eb096fc1e4d1b6389f2d";

fn sha256_hex(bytes: &[u8]) -> String {
    use elements::hashes::{sha256, Hash};
    hex::encode(sha256::Hash::hash(bytes).to_byte_array())
}

struct Setup {
    dir: tempfile::TempDir,
}

impl Setup {
    fn new(root: &str, window: u64, fee_hash: &str) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let manifest = br#"{"utxo_types": {"active": {}, "pending": {}},
            "contract_templates": {"lending_contract": {"actions": {"CancelLiquidation": {}}}}}"#;
        std::fs::write(p.join("txmanifest.json"), manifest).unwrap();
        let extension = format!(
            r#"{{
  "watch_version": 1,
  "manifest": {{ "path": "txmanifest.json", "sha256": "{}" }},
  "template": "lending_contract",
  "track": [ {{ "utxo_type": "active", "tag": 2, "announce": [ {{ "name": "CURRENT_DEBT", "type": "u64" }} ],
                 "instance_updates": {{ "CURRENT_DEBT": "state.CURRENT_DEBT" }} }} ],
  "windows": [ {{
    "tag": 1, "utxo_type": "pending",
    "announce": [ {{ "name": "CLAIM_TIMESTAMP", "type": "u64" }}, {{ "name": "CLAIM_PRICE", "type": "u64" }},
                  {{ "name": "CURRENT_DEBT", "type": "u64" }} ],
    "respond": {{ "action": "CancelLiquidation",
                 "params": {{ "CLAIM_TIMESTAMP": "state.CLAIM_TIMESTAMP", "CLAIM_PRICE": "state.CLAIM_PRICE" }},
                 "instance_updates": {{ "CURRENT_DEBT": "state.CURRENT_DEBT" }} }},
    "oracle": {{ "codec": "simplicity-oracle-v1", "feed": "BTC/USD:2", "prefix": "", "root_key": "instance.ROOT_KEY",
                "newer_than": "state.CLAIM_TIMESTAMP", "max_future_seconds": "instance.MAX_FUTURE_SECONDS" }},
    "deadline_blocks": "instance.WINDOW_BLOCKS",
    "fee_output": {{ "script_hash": "instance.WATCHTOWER_SCRIPT_HASH" }},
    "plugin": null, "plugin_may_veto": false
  }} ]
}}"#,
            sha256_hex(manifest)
        );
        std::fs::write(p.join("txmanifest.watch.json"), extension).unwrap();
        let instance = serde_json::json!({"instance": {"template": "lending_contract", "fields": {
            "ROOT_KEY": root, "MAX_FUTURE_SECONDS": "300", "WINDOW_BLOCKS": window.to_string(),
            "CURRENT_DEBT": "1010", "WATCHTOWER_SCRIPT_HASH": fee_hash,
        }}});
        std::fs::write(p.join("loan.instance.json"), instance.to_string()).unwrap();
        std::fs::create_dir(p.join("oracle")).unwrap();
        let copy = |from: &str, to: &Path| std::fs::copy(Path::new(FIXTURES).join(from), to).unwrap();
        copy("attestation_vector1.json", &p.join("oracle/attestation.json"));
        copy("cert_c1_root_oracle.json", &p.join("cert.json"));
        std::fs::write(
            p.join("watchtower.toml"),
            format!(
                r#"network = "liquidtestnet"
poll_secs = 5

[[oracles]]
feed = "BTC/USD:2"
kind = "dir"
path = "oracle"
certificates = ["cert.json"]

[[watches]]
id = "loan-1"
extension = "txmanifest.watch.json"
instance = "loan.instance.json"
fee_address = "{FEE_ADDRESS}"
"#
            ),
        )
        .unwrap();
        Setup { dir }
    }

    fn check(&self, now: u64) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_watchtower"))
            .args(["--config", self.dir.path().join("watchtower.toml").to_str().unwrap(), "--now", &now.to_string(), "check"])
            .output()
            .unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

#[test]
fn a_good_setup_passes() {
    let (ok, out) = Setup::new(ROOT, 10, FEE_HASH).check(NOW);
    assert!(ok, "{out}");
    assert!(out.contains("BTC/USD:2 8423150 at 1792742400 (50s ago, public): signed by de7664e3"), "{out}");
    assert!(out.contains("certified for loan-1 by one certificate"), "{out}");
    assert!(out.contains("fee_address tex1q"), "{out}");
    assert!(out.contains("10 blocks to respond"), "{out}");
}

#[test]
fn faults_are_reported() {
    // A root key that certified nothing: the watch couldn't respond. (The test delegate key.)
    let other = "24e0f8125220c0a1c279c20cf79d0f203698e6bc6863bfb8f8d54a128f36a09d";
    let (ok, out) = Setup::new(other, 10, FEE_HASH).check(NOW);
    assert!(!ok && out.contains("NOT certified for loan-1") && out.contains("no certificate chain verifies"), "{out}");

    // A fee address the instance doesn't commit to.
    let (ok, out) = Setup::new(ROOT, 10, &"00".repeat(32)).check(NOW);
    assert!(!ok && out.contains("fee_address hashes to"), "{out}");

    // An expired certificate.
    let (ok, out) = Setup::new(ROOT, 10, FEE_HASH).check(1_794_700_800);
    assert!(!ok && out.contains("expired"), "{out}");

    // A short window warns but passes.
    let (ok, out) = Setup::new(ROOT, 5, FEE_HASH).check(NOW);
    assert!(ok && out.contains("warn") && out.contains("under two blocks"), "{out}");

    // A manifest edited since the extension pinned it.
    let s = Setup::new(ROOT, 10, FEE_HASH);
    std::fs::write(s.dir.path().join("txmanifest.json"), b"{}").unwrap();
    let (ok, out) = s.check(NOW);
    assert!(!ok && out.contains("re-pin"), "{out}");
}

/// An open watch on price_floor's real contract: no instance, so a claim must announce every
/// instance field the watch needs, and it must have a fee address.
#[test]
fn an_open_watch_must_learn_every_field_it_needs() {
    let contract = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/price_floor/contract");
    let setup = |extension: serde_json::Value, fee_address: Option<&str>| {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        for f in ["txmanifest.json", "price_floor.simf"] {
            std::fs::copy(contract.join(f), p.join(f)).unwrap();
        }
        std::fs::write(p.join("txmanifest.watch.json"), extension.to_string()).unwrap();
        std::fs::create_dir(p.join("oracle")).unwrap();
        std::fs::copy(Path::new(FIXTURES).join("attestation_vector1.json"), p.join("oracle/attestation.json")).unwrap();
        std::fs::copy(Path::new(FIXTURES).join("cert_c1_root_oracle.json"), p.join("cert.json")).unwrap();
        let fee = fee_address.map(|a| format!("fee_address = \"{a}\"")).unwrap_or_default();
        std::fs::write(
            p.join("watchtower.toml"),
            format!(
                "network = \"liquidtestnet\"\n[[oracles]]\nfeed = \"BTC/USD:2\"\nkind = \"dir\"\npath = \"oracle\"\n\
                 certificates = [\"cert.json\"]\n[[watches]]\nid = \"vaults\"\nextension = \"txmanifest.watch.json\"\n{fee}\n"
            ),
        )
        .unwrap();
        Setup { dir }.check(NOW)
    };
    let extension: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(contract.join("txmanifest.watch.json")).unwrap()).unwrap();

    let (ok, out) = setup(extension.clone(), Some(FEE_ADDRESS));
    assert!(ok, "{out}");
    assert!(out.contains("open: every price_floor contract that pays tex1q") && out.contains("every instance field the watch needs"), "{out}");

    let (ok, out) = setup(extension.clone(), None);
    assert!(!ok && out.contains("no fee_address"), "{out}");

    // Without the keys' announcement, the watch can't learn them.
    let mut partial = extension;
    partial["instance_announcements"].as_array_mut().unwrap().remove(0);
    let (ok, out) = setup(partial, Some(FEE_ADDRESS));
    assert!(!ok && out.contains("no instance announcement carries BENEFICIARY_SCRIPT_HASH, ROOT_KEY"), "{out}");
}
