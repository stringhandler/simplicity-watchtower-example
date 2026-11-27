//! The host on a fake chain, a mock deriver and a real SQLite store: what it reports to the
//! engine, what it persists, and what survives a restart.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;

use anyhow::Result;
use elements::confidential::{Asset, Nonce, Value};
use elements::hashes::{sha256, Hash};
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Transaction, TxIn, TxOut, TxOutWitness, Txid};
use serde_json::json;
use watchtower::alerts::Alerts;
use watchtower::chain::{Chain, TxInfo};
use watchtower::config::Config;
use watchtower::host::Host;
use watchtower_core::alert::rule;
use watchtower_core::engine::{BroadcastError, BuildError, BuiltResponse, AddressDeriver, ResponseBuilder, ResponseRequest};
use watchtower_announce::{Announcement, Layout};
use watchtower_core::{Alert, Effect, Engine, ExtensionId, Fields, NoPlugins, Phase, Seen, Severity, Tip, WatchExtension};

const NOW: u64 = 1_792_660_000;
const ACTIVE: &str = "lending_collateral_active";

// ---------------------------------------------------------------------------
// The fake chain
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Inner {
    tip: u32,
    hashes: HashMap<u32, BlockHash>,
    txs: Vec<TxInfo>,
    broadcasts: Vec<Transaction>,
}

#[derive(Clone, Default)]
struct FakeChain(Rc<RefCell<Inner>>);

fn block(height: u32, fork: u8) -> BlockHash {
    BlockHash::from_byte_array(sha256::Hash::hash(&[height.to_be_bytes().as_slice(), &[fork]].concat()).to_byte_array())
}

impl FakeChain {
    fn mine_to(&self, height: u32, fork: u8) {
        let mut c = self.0.borrow_mut();
        c.tip = height;
        for h in 0..=height {
            c.hashes.entry(h).or_insert_with(|| block(h, fork));
        }
    }

    fn add(&self, tx: Transaction, seen: Seen) {
        self.0.borrow_mut().txs.push(TxInfo { tx, seen });
    }
}

impl Chain for FakeChain {
    fn tip(&self) -> Result<Tip> {
        let c = self.0.borrow();
        Ok(Tip { height: c.tip, hash: c.hashes[&c.tip], mediantime: NOW })
    }

    fn block_hash(&self, height: u32) -> Result<BlockHash> {
        Ok(self.0.borrow().hashes[&height])
    }

    fn tx(&self, txid: &Txid) -> Result<Option<TxInfo>> {
        Ok(self.0.borrow().txs.iter().find(|t| t.tx.txid() == *txid).cloned())
    }

    fn spender(&self, op: &OutPoint) -> Result<Option<(Txid, Option<u32>)>> {
        let c = self.0.borrow();
        let spends = |t: &&TxInfo| t.tx.input.iter().any(|i| i.previous_output == *op);
        Ok(c.txs.iter().find(spends).map(|t| (t.tx.txid(), t.seen.height())))
    }

    fn script_txs(&self, script: &Script) -> Result<Vec<(Txid, Option<u32>)>> {
        let c = self.0.borrow();
        let pays = |t: &&TxInfo| t.tx.output.iter().any(|o| o.script_pubkey == *script);
        Ok(c.txs.iter().filter(pays).map(|t| (t.tx.txid(), t.seen.height())).collect())
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(), BroadcastError> {
        self.0.borrow_mut().broadcasts.push(tx.clone());
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The contract, mocked
// ---------------------------------------------------------------------------

fn p2tr(seed: &[u8]) -> Script {
    Script::from([&[0x51, 0x20][..], &sha256::Hash::hash(seed).to_byte_array()].concat())
}

/// An address from the type and its state: what a real deriver commits to, without the program.
struct MockDeriver;

impl AddressDeriver for MockDeriver {
    fn derive(&self, _: &WatchExtension, utxo_type: &str, _: &Fields, state: &Fields) -> Result<Script> {
        Ok(p2tr(format!("{utxo_type}|{}", serde_json::to_string(state)?).as_bytes()))
    }

    fn program_leaf(&self, _: &WatchExtension, _: &str, _: &Fields) -> Result<[u8; 32]> {
        Ok([7; 32])
    }
}

struct NoBuilds;

impl ResponseBuilder for NoBuilds {
    fn build(&self, _: &ResponseRequest<'_>) -> Result<BuiltResponse, BuildError> {
        Err(BuildError::Other("no builds in these tests".into()))
    }
}

fn active_address() -> Script {
    MockDeriver
        .derive(&dummy_ext(), ACTIVE, &Fields::new(), &Fields::from([("CURRENT_DEBT".into(), "151500000".into())]))
        .unwrap()
}

fn dummy_ext() -> WatchExtension {
    // MockDeriver ignores the extension; any loaded one will do.
    let dir = tempfile::tempdir().unwrap();
    write_contract(dir.path());
    WatchExtension::load(dir.path().join("txmanifest.watch.json")).unwrap()
}

fn tx(spend: OutPoint, to: Script) -> Transaction {
    let out = TxOut {
        asset: Asset::Explicit(AssetId::from_slice(&[0x14; 32]).unwrap()),
        value: Value::Explicit(3_000),
        nonce: Nonce::Null,
        script_pubkey: to,
        witness: TxOutWitness::default(),
    };
    Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![TxIn { previous_output: spend, ..Default::default() }], output: vec![out] }
}

/// lending_v5's extension beside a stand-in manifest it pins.
fn write_contract(dir: &Path) {
    let manifest = b"{\"stand-in\": true}";
    std::fs::write(dir.join("txmanifest.json"), manifest).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../watchtower-core/tests/fixtures/lending_v5.watch.json");
    let mut ext: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(fixture).unwrap()).unwrap();
    ext["manifest"]["sha256"] = json!(hex::encode(sha256::Hash::hash(manifest).to_byte_array()));
    std::fs::write(dir.join("txmanifest.watch.json"), ext.to_string()).unwrap();
}

/// A watchtower directory: config, contract and instance, watching the loan at `active`.
fn setup(dir: &Path, active: OutPoint) {
    write_contract(dir);
    let instance = json!({ "instance": { "template": "lending_contract", "fields": {
        "ROOT_KEY": "02690003b8eb4acc4d85df482b63a0e84e065927f77b38043df17ef1561bfad4",
        "MAX_FUTURE_SECONDS": "300", "WINDOW_BLOCKS": "10", "CURRENT_DEBT": "151500000"
    }}});
    std::fs::write(dir.join("loan.instance.json"), instance.to_string()).unwrap();
    let config = format!(
        r#"store = "sqlite://state.db"

[[watches]]
id = "loan-1"
extension = "txmanifest.watch.json"
instance = "loan.instance.json"
outpoint = "{}:{}"
"#,
        active.txid, active.vout
    );
    std::fs::write(dir.join("watchtower.toml"), config).unwrap();
}

/// What `run` does before its loop, with the mocks: a new engine or the stored one.
fn host(dir: &Path, chain: &FakeChain) -> (Host<FakeChain>, Config, HashMap<String, ExtensionId>) {
    let cfg = Config::load(&dir.join("watchtower.toml")).unwrap();
    let mut store = cfg.store_url().unwrap().open().unwrap();
    let (d, b, p) = (Box::new(MockDeriver), Box::new(NoBuilds), Box::new(NoPlugins));
    let mut engine = match store.load().unwrap() {
        Some(snap) => Engine::restore(cfg.engine_config(), snap, d, b, p).unwrap(),
        None => Engine::new(cfg.engine_config(), d, b, p),
    };
    let mut exts = HashMap::new();
    for w in &cfg.watches {
        exts.insert(w.id.clone(), engine.load_extension(WatchExtension::load(cfg.resolve(&w.extension)).unwrap()));
    }
    let mut alerts = Alerts::new(None, "");
    alerts.quiet = true;
    (Host::new(engine, store, chain.clone(), alerts, vec![]), cfg, exts)
}

fn rules(h: &Host<FakeChain>) -> Vec<&str> {
    h.alerts.emitted.iter().map(|a| a.rule.as_str()).collect()
}

fn phase(h: &Host<FakeChain>) -> Phase {
    h.engine.watch_state("loan-1").unwrap().pos.phase
}

/// A chain with the loan confirmed at 90, and the tip at 100.
fn chain_with_loan() -> (FakeChain, OutPoint) {
    let chain = FakeChain::default();
    chain.mine_to(100, 0);
    let accept = tx(OutPoint { txid: Txid::from_byte_array([0xaa; 32]), vout: 0 }, active_address());
    let active = OutPoint { txid: accept.txid(), vout: 0 };
    chain.add(accept, Seen::Block { height: 90, time: NOW - 600 });
    (chain, active)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn a_spend_ends_the_watch_once_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, active) = chain_with_loan();
    setup(dir.path(), active);

    let (mut h, cfg, exts) = host(dir.path(), &chain);
    h.start(&cfg, &exts, NOW).unwrap();
    h.poll(NOW).unwrap();
    assert_eq!(phase(&h), Phase::Tracking);

    // Repaid: the loan's UTXO is spent into nothing the extension knows.
    chain.add(tx(active, p2tr(b"borrower")), Seen::Mempool);
    h.poll(NOW + 5).unwrap();
    assert_eq!(phase(&h), Phase::Ended);
    assert_eq!(rules(&h).iter().filter(|r| **r == rule::WATCH_ENDED).count(), 1, "{:?}", rules(&h));
    assert!(h.store.pending().unwrap().is_empty(), "every effect delivered");
    drop(h);

    // Restarted: the stored state says it ended, and nothing is raised again.
    let (mut h, cfg, exts) = host(dir.path(), &chain);
    assert_eq!(phase(&h), Phase::Ended);
    h.start(&cfg, &exts, NOW + 10).unwrap();
    h.poll(NOW + 10).unwrap();
    assert!(!rules(&h).contains(&rule::WATCH_ENDED), "{:?}", rules(&h));
}

#[test]
fn committed_effects_survive_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, active) = chain_with_loan();
    setup(dir.path(), active);
    let (mut h, cfg, exts) = host(dir.path(), &chain);
    h.start(&cfg, &exts, NOW).unwrap();

    // Committed, then the process dies before delivering.
    let response = tx(active, p2tr(b"response"));
    let alert = Alert { severity: Severity::High, rule: "test".into(), watch: Some("loan-1".into()), message: "m".into(), details: json!({}) };
    h.commit(&[Effect::Broadcast { watch: "loan-1".into(), tx: response.clone() }, Effect::Alert(alert.clone())]).unwrap();
    drop(h);
    assert!(chain.0.borrow().broadcasts.is_empty());

    let (mut h, cfg, exts) = host(dir.path(), &chain);
    h.start(&cfg, &exts, NOW + 10).unwrap();
    assert_eq!(chain.0.borrow().broadcasts, [response], "broadcast on restart");
    assert!(h.alerts.emitted.contains(&alert), "alerted on restart");
    assert!(h.store.pending().unwrap().is_empty());
}

#[test]
fn a_reorg_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, active) = chain_with_loan();
    setup(dir.path(), active);
    let (mut h, cfg, exts) = host(dir.path(), &chain);
    h.start(&cfg, &exts, NOW).unwrap();
    h.poll(NOW).unwrap();
    assert!(!rules(&h).contains(&rule::CHAIN_REORG));

    // Block 100 is replaced, and the chain grows on the other branch.
    {
        let mut c = chain.0.borrow_mut();
        c.hashes.insert(100, block(100, 1));
        c.hashes.insert(101, block(101, 1));
        c.tip = 101;
    }
    h.poll(NOW + 5).unwrap();
    assert!(rules(&h).contains(&rule::CHAIN_REORG), "{:?}", rules(&h));
    assert_eq!(phase(&h), Phase::Tracking, "the loan's block is below the fork");
}

/// An open watch: a fee address, no instance, and an extension whose claims announce the
/// instance. What it discovers isn't in the config, but stays as long as it is.
#[test]
fn an_open_watch_keeps_what_it_discovered() {
    const FEE_ADDRESS: &str = "tex1qnxvenxvenxvenxvenxvenxvenxvenxve5k0gxd";
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    write_contract(p);
    let path = p.join("txmanifest.watch.json");
    let mut ext: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    ext["instance_announcements"] = json!([{ "tag": 3, "announce": [
        { "name": "ROOT_KEY", "type": "bytes32" }, { "name": "MAX_FUTURE_SECONDS", "type": "u32" }, { "name": "WINDOW_BLOCKS", "type": "u16" }
    ] }]);
    std::fs::write(&path, ext.to_string()).unwrap();
    let config = format!("store = \"sqlite://state.db\"\n\n[[watches]]\nid = \"loans\"\nextension = \"txmanifest.watch.json\"\nfee_address = \"{FEE_ADDRESS}\"\n");
    std::fs::write(p.join("watchtower.toml"), config).unwrap();
    let chain = FakeChain::default();
    chain.mine_to(100, 0);
    let (mut h, cfg, exts) = host(p, &chain);
    h.start(&cfg, &exts, NOW).unwrap();
    assert_eq!(h.engine.watch_state("loans").unwrap().pos.phase, Phase::Discovering);

    // A claim that pays the fee address, announcing itself and the loan's terms.
    let ext = WatchExtension::load(&path).unwrap();
    let fields = |kv: &[(&str, &str)]| -> Fields { kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() };
    let state = fields(&[("CLAIM_TIMESTAMP", "1792659000"), ("CLAIM_PRICE", "6000000"), ("CURRENT_DEBT", "151500000")]);
    let terms = fields(&[("ROOT_KEY", &"b8".repeat(32)), ("MAX_FUTURE_SECONDS", "300"), ("WINDOW_BLOCKS", "10")]);
    let (window, announced) = (ext.windows[0].announced.as_ref().unwrap(), &ext.instance_announcements[0]);
    let announce = |tag, layout: &Layout, values: &Fields| Announcement { vout: 0, tag, body: layout.encode(values).unwrap() }.script();
    let pending = MockDeriver.derive(&ext, &ext.windows[0].utxo_type, &Fields::new(), &state).unwrap();
    let mut claim = tx(OutPoint { txid: Txid::from_byte_array([0xbb; 32]), vout: 0 }, pending);
    for script in [announce(window.tag, &window.layout, &state), announce(announced.tag, &announced.layout, &terms), cfg.fee_script(FEE_ADDRESS).unwrap()] {
        claim.output.push(TxOut { script_pubkey: script, ..claim.output[0].clone() });
    }
    chain.add(claim, Seen::Mempool);
    h.poll(NOW + 5).unwrap();
    assert!(rules(&h).contains(&rule::WATCH_DISCOVERED), "{:?}", rules(&h));
    let found = "loans/070707070707";
    assert_eq!(h.engine.watch_state(found).unwrap().pos.phase, Phase::WindowOpen);
    assert_eq!(h.engine.watch_state(found).unwrap().instance["WINDOW_BLOCKS"], "10");
    drop(h);

    // Restarted: not in the config, but its open watch is, so it stays.
    let (mut h, cfg, exts) = host(p, &chain);
    h.start(&cfg, &exts, NOW + 10).unwrap();
    assert_eq!(h.engine.watch_state(found).unwrap().pos.phase, Phase::WindowOpen);
    drop(h);

    // The open watch removed from the config: what it discovered goes with it.
    std::fs::write(p.join("watchtower.toml"), "store = \"sqlite://state.db\"\n").unwrap();
    let (mut h, cfg, exts) = host(p, &chain);
    h.start(&cfg, &exts, NOW + 20).unwrap();
    assert_eq!(h.engine.watches().count(), 0);
    drop(h);
    let (h, _, _) = host(p, &chain);
    assert_eq!(h.engine.watches().count(), 0, "the removal was persisted");
}

#[test]
fn the_config_is_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, active) = chain_with_loan();
    setup(dir.path(), active);
    let (mut h, cfg, exts) = host(dir.path(), &chain);
    h.start(&cfg, &exts, NOW).unwrap();
    assert!(h.engine.watch_state("loan-1").is_some());
    drop(h);

    // Removed from the config: unwatched on the next start.
    let text = std::fs::read_to_string(dir.path().join("watchtower.toml")).unwrap();
    let without = text.split("[[watches]]").next().unwrap().to_string();
    std::fs::write(dir.path().join("watchtower.toml"), without).unwrap();
    let (mut h, cfg, exts) = host(dir.path(), &chain);
    assert!(h.engine.watch_state("loan-1").is_some(), "still stored");
    h.start(&cfg, &exts, NOW + 10).unwrap();
    assert!(h.engine.watch_state("loan-1").is_none());
    drop(h);
    let (h, _, _) = host(dir.path(), &chain);
    assert!(h.engine.watch_state("loan-1").is_none(), "the removal was persisted");
}
