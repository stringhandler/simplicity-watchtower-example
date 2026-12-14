//! price_floor end to end on Liquid testnet, with the real daemon and no terminal: lock a
//! vault, claim it with a stale price, and wait for the watchtower's cancel to reach the
//! mempool. The watchtower is given an open watch and nothing else, so it learns the vault
//! from the claim and builds the cancel through the wallet library's headless run, which
//! the offline tests replace with a stand-in.
//!
//! Ignored by default: it needs the network, a funded wallet and a few minutes of blocks.
//!
//! ```sh
//! scripts/e2e-testnet.sh
//! ```
//!
//! The first run creates a wallet under `target/e2e-testnet/` and stops with the address to
//! fund from <https://liquidtestnet.com/faucet>. Each run spends about 6,500 sat: the vault
//! (5,000) stays locked, and the claim pays the watchtower's fee (1,000).
//!
//! | variable | default | |
//! |---|---|---|
//! | `E2E_DIR` | `target/e2e-testnet` | wallets, their sync caches, and a directory per run |
//! | `E2E_WALLET` | `$E2E_DIR/wallet.json` | the owner's and claimant's wallet, funded |
//! | `E2E_ESPLORA` | liquid.network's | the Esplora both wallets and the daemon use |
//!
//! The oracle and root keys are fixed test keys, written below: testnet only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::{Keypair, Message, Secp256k1, SecretKey};
use serde_json::json;
use tx_manifest_lib::backend::Backend;
use tx_manifest_lib::lifecycle::{self, HeadlessUtxo, MissingField};
use tx_manifest_lib::programs::Unpinned;
use tx_manifest_lib::target::Target;
use tx_manifest_lib::{config, wallet};
use watchtower_oracle::attestation::{digest, feed_id};
use watchtower_oracle::witness::attestation_params;
use watchtower_oracle::{Attestation, Certificate, Chain, RawAttestation};

const TESTNET_LBTC: &str = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
const FEED: &str = "BTC/USD:2";
const VAULT: &str = "price_floor_vault";
const AMOUNT: u64 = 5_000;
const WATCHTOWER_FEE: u64 = 1_000;
/// The vault, the watchtower's fee, and room for two transactions' network fees.
const NEEDED: u64 = 8_000;
const FEE_RATE: &str = "0.2";
/// How long the cancel may take to reach the mempool. It waits for the claim to confirm,
/// and testnet makes a block a minute.
const CANCEL_WITHIN: Duration = Duration::from_secs(15 * 60);

fn step(msg: &str) {
    eprintln!("\n==> {msg}");
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A fixed test key: its secret is `byte` repeated, so anyone can sign with it.
fn test_key(byte: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
}

fn xonly_hex(key: &Keypair) -> String {
    hex::encode(key.x_only_public_key().0.serialize())
}

/// The root key's certificate for the oracle key, for a day either side of `at`.
fn certify(root: &Keypair, oracle: &Keypair, at: u64) -> Certificate {
    let mut cert = Certificate {
        issuer: Some(xonly_hex(root)),
        subject: xonly_hex(oracle),
        role: 1,
        feed: Some(FEED.into()),
        valid_from: (at - 86_400) as u32,
        valid_until: (at + 86_400) as u32,
        sig: String::new(),
    };
    let msg = Message::from_digest_slice(&cert.digest().unwrap()).unwrap();
    cert.sig = hex::encode(Secp256k1::new().sign_schnorr_no_aux_rand(&msg, root).as_ref());
    cert
}

/// A public attestation of `cents` at `time`, as a feed serves it.
fn attest(oracle: &Keypair, cents: u64, time: u64) -> RawAttestation {
    let (info, nonce) = (sha256::Hash::hash(b"e2e").to_byte_array(), [0u8; 32]);
    let d = digest(&feed_id(FEED).unwrap(), cents, time as u32, &info, &nonce);
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest_slice(&d).unwrap(), oracle);
    RawAttestation {
        key: xonly_hex(oracle),
        feed: FEED.into(),
        value: cents.to_string(),
        time: time as u32,
        info: hex::encode(info),
        nonce: hex::encode(nonce),
        sig: hex::encode(sig.as_ref()),
    }
}

/// A wallet file with its sync cache, bound to the testnet config.
struct Wallet {
    path: PathBuf,
    data: PathBuf,
    file: wallet::WalletFile,
    target: Target,
}

impl Wallet {
    /// Loads the wallet at `path`, creating it if there is none.
    fn open(path: PathBuf, data: PathBuf, config: &Path) -> Wallet {
        if !path.exists() {
            wallet::save_wallet(&wallet::create_wallet(false).unwrap(), &path).unwrap();
        }
        let file = wallet::load_wallet(&path).unwrap();
        let target = Target::bind(config::load_from(config).unwrap(), Some((&path, &file)), None).unwrap();
        Wallet { path, data, file, target }
    }

    fn address(&self) -> String {
        wallet::wallet_info(&self.file).unwrap().receive_address
    }

    fn backend(&self) -> (tx_manifest_lib::backend::BackendKind, &str) {
        (self.target.config.backend_kind(), self.target.config.backend_url())
    }

    /// Syncs, and returns the wallet's L-BTC.
    fn sync(&self) -> u64 {
        let (kind, url) = self.backend();
        wallet::sync(&self.file, kind, url, &self.data).unwrap();
        let utxos = wallet::utxos(&self.file, &self.data).unwrap();
        utxos.iter().filter(|u| u.unblinded.asset.to_string() == TESTNET_LBTC).map(|u| u.unblinded.value).sum()
    }

    fn broadcast(&self, tx_hex: &str) -> String {
        let tx: elements::Transaction = elements::encode::deserialize(&hex::decode(tx_hex.trim()).unwrap()).unwrap();
        let (kind, url) = self.backend();
        let backend = Backend::connect(kind, url, wallet::elements_network(&self.file)).unwrap();
        backend.broadcast(&tx).unwrap().to_string()
    }
}

fn wait_confirmed(esplora: &str, txid: &str) {
    let deadline = Instant::now() + Duration::from_secs(10 * 60);
    loop {
        let status = ureq::get(&format!("{esplora}/tx/{txid}/status")).call().ok().and_then(|r| r.into_json::<serde_json::Value>().ok());
        if status.is_some_and(|s| s["confirmed"] == true) {
            return;
        }
        assert!(Instant::now() < deadline, "{txid} didn't confirm in ten minutes");
        std::thread::sleep(Duration::from_secs(10));
    }
}

/// The transaction spending output 0 of `txid`, once Esplora has seen one.
fn spender(esplora: &str, txid: &str) -> Option<String> {
    let spend: serde_json::Value = ureq::get(&format!("{esplora}/tx/{txid}/outspend/0")).call().ok()?.into_json().ok()?;
    spend["txid"].as_str().map(String::from)
}

/// The daemon, stopped when the test ends however it ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The `watchtower` binary on `config`, with no terminal: stdin is closed, and its output
/// goes to `log`.
fn watchtower(config: &Path, log: &Path, command: &str) -> Command {
    let out = std::fs::OpenOptions::new().create(true).append(true).open(log).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_watchtower"));
    cmd.arg("--config").arg(config).arg(command);
    cmd.stdin(Stdio::null()).stdout(out.try_clone().unwrap()).stderr(out);
    cmd
}

/// The alerts written so far, as (rule, message).
fn alerts(file: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let parsed = text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok());
    parsed.map(|a| (a["rule"].as_str().unwrap_or_default().to_string(), a["message"].as_str().unwrap_or_default().to_string())).collect()
}

#[test]
#[ignore = "needs Liquid testnet and a funded wallet: run scripts/e2e-testnet.sh"]
fn a_headless_watchtower_cancels_a_stale_claim_on_testnet() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap();
    let contract = repo.join("examples/price_floor/contract");
    let manifest = contract.join("txmanifest.json");
    let home = std::env::var_os("E2E_DIR").map(PathBuf::from).unwrap_or_else(|| repo.join("target/e2e-testnet"));
    let esplora = std::env::var("E2E_ESPLORA").unwrap_or_else(|_| "https://liquid.network/liquidtestnet/api".into());
    std::fs::create_dir_all(&home).unwrap();
    let home = home.canonicalize().unwrap();

    let wallet_config = home.join("wallet-config.json");
    let config_json = json!({"default_network": "testnet", "default_backend": "esplora", "default_esplora": esplora});
    std::fs::write(&wallet_config, config_json.to_string()).unwrap();

    step("wallets");
    let owner_path = std::env::var_os("E2E_WALLET").map(PathBuf::from).unwrap_or_else(|| home.join("wallet.json"));
    let owner = Wallet::open(owner_path, home.join("wallet-data"), &wallet_config);
    let tower = Wallet::open(home.join("watchtower-wallet.json"), home.join("watchtower-data"), &wallet_config);
    let balance = owner.sync();
    eprintln!("owner      {} ({balance} sat)\nwatchtower {}", owner.address(), tower.address());
    assert!(
        balance >= NEEDED,
        "the owner's wallet has {balance} sat of L-BTC and a run needs {NEEDED}: send some to {} from \
         https://liquidtestnet.com/faucet, wait for it to confirm, and run this again",
        owner.address()
    );

    // One directory per run: the daemon's config, store, alerts and log, and the files a
    // person following the README would write by hand.
    let started = now();
    let run = home.join(format!("run-{started}"));
    std::fs::create_dir_all(run.join("attestations")).unwrap();
    let (oracle, root) = (test_key(1), test_key(2));
    let chain = Chain::One(certify(&root, &oracle, started));
    std::fs::write(run.join("cert.json"), serde_json::to_string(chain.last()).unwrap()).unwrap();
    // The feed's only price: current, and above the floor.
    let current = attest(&oracle, 8_423_150, started - 30);
    std::fs::write(run.join("attestations/now.json"), serde_json::to_string(&current).unwrap()).unwrap();
    let toml = format!(
        r#"network = "liquidtestnet"
poll_secs = 5
store = "sqlite://state.db"
alert_file = "alerts.jsonl"

[chain]
esplora_url = "{esplora}"

[wallet]
path = "{tower_wallet}"
config = "{wallet_config}"
data_dir = "{tower_data}"
fee_rate = "{FEE_RATE}"

[[oracles]]
feed = "{FEED}"
kind = "dir"
path = "attestations"
certificates = ["cert.json"]
poll_secs = 5

[[watches]]
id = "vaults"
extension = "{extension}"
fee_address = "{fee_address}"
"#,
        tower_wallet = tower.path.display(),
        wallet_config = wallet_config.display(),
        tower_data = tower.data.display(),
        extension = contract.join("txmanifest.watch.json").display(),
        fee_address = tower.address(),
    );
    let (config, log, alert_file) = (run.join("watchtower.toml"), run.join("watchtower.log"), run.join("alerts.jsonl"));
    std::fs::write(&config, toml).unwrap();

    step("lock a vault with a floor of $70,000.00");
    let lock_params = json!({
        "AMOUNT": AMOUNT.to_string(),
        "FLOOR_PRICE": "7000000",
        "BENEFICIARY_ADDRESS": owner.address(),
        "BENEFICIARY_SCRIPT_HASH": wallet::script_hash_of_address(&owner.address()).unwrap(),
        "WATCHTOWER_ADDRESS": tower.address(),
        "WATCHTOWER_SCRIPT_HASH": wallet::script_hash_of_address(&tower.address()).unwrap(),
        "WATCHTOWER_FEE": WATCHTOWER_FEE.to_string(),
        "ROOT_KEY": xonly_hex(&root),
        "MAX_FUTURE_SECONDS": "300",
        "WINDOW_BLOCKS": "6",
        "FEE_ASSET_ID": TESTNET_LBTC,
        "fee_rate": FEE_RATE,
    });
    let (params, instance) = (run.join("lock.json"), run.join("vault.instance.json"));
    std::fs::write(&params, lock_params.to_string()).unwrap();
    // The Lock is a constructor, which the headless run can't write an instance for, so it
    // goes through `run` itself, exported instead of broadcast.
    lifecycle::run(
        &manifest,
        "Lock",
        &owner.target,
        Some(&params),
        None,
        None,
        Some(&instance),
        None,
        Some(&run.join("vault.state.json")),
        &HashMap::new(),
        &owner.path,
        &owner.data,
        false,
        Some(&run.join("lock.pset")),
        false,
        Unpinned::Refuse,
        MissingField::LeaveUnset,
    )
    .unwrap();
    let lock = owner.broadcast(&std::fs::read_to_string(run.join("lock.tx.hex")).unwrap());
    eprintln!("lock {lock}, waiting for it to confirm");
    wait_confirmed(&esplora, &lock);

    step("check and start the watchtower, with no terminal");
    let check = watchtower(&config, &log, "check").status().unwrap();
    assert!(check.success(), "`watchtower check` failed: see {}", log.display());
    let _daemon = Daemon(watchtower(&config, &log, "run").spawn().unwrap());

    step("claim with a stale price: $60,000.00, an hour old");
    // Not saved into attestations/: as far as the feed knows, the price is still $84,231.50.
    let stale = attest(&oracle, 6_000_000, started - 3_600);
    let mut claim: HashMap<String, String> = attestation_params("", &Attestation::verify(&stale).unwrap(), &chain).unwrap().into_iter().collect();
    claim.insert("CLAIM_PRICE".into(), stale.value.clone());
    claim.insert("CLAIM_TIMESTAMP".into(), stale.time.to_string());
    claim.insert("fee_rate".into(), FEE_RATE.into());
    owner.sync();
    let vault = HeadlessUtxo { utxo_type: VAULT.into(), txid: lock.clone(), vout: 0, amount_sat: AMOUNT, asset: TESTNET_LBTC.into() };
    let built = lifecycle::run_headless(&manifest, "Claim", &owner.target, Some(&instance), &owner.path, &owner.data, &[vault], &claim).unwrap();
    let claim = owner.broadcast(&built.tx_hex);
    eprintln!("claim {claim}");

    step("wait for the watchtower's cancel");
    let deadline = Instant::now() + CANCEL_WITHIN;
    let mut seen = 0;
    loop {
        let all = alerts(&alert_file);
        for (rule, message) in &all[seen..] {
            eprintln!("{rule}: {message}");
        }
        seen = all.len();
        // The watchtower's own word isn't enough, and neither is any cancel: the fee address
        // is shared between runs, so a new store also finds earlier runs' claims. The cancel
        // must be the transaction the chain says spent this run's claim.
        if let Some(cancel) = spender(&esplora, &claim) {
            if all.iter().any(|(rule, message)| rule == "response-broadcast" && message.contains(&cancel)) {
                eprintln!("\ncancel {cancel} spent the claim");
                break;
            }
        }
        // Each of these means the cancel isn't coming.
        for fatal in ["claim-upheld", "announce-mismatch", "watch-ended"] {
            assert!(!all.iter().any(|(rule, _)| rule == fatal), "the watchtower raised {fatal}: see {}", run.display());
        }
        assert!(Instant::now() < deadline, "no cancel after {CANCEL_WITHIN:?}: see {}", run.display());
        std::thread::sleep(Duration::from_secs(5));
    }
    eprintln!("This run's files: {}", run.display());
}
