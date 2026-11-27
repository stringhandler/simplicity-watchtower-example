//! The engine against a lending_v5-shaped contract, with a mock deriver and a mock builder
//! that plays the covenant: a cancel is accepted only with an attestation at or above the
//! liquidation threshold, $63,125.00. Attestations and certificates are really signed.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::rc::Rc;

use anyhow::Result;
use elements::confidential::{Asset, Nonce, Value};
use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::{Keypair, Message, Secp256k1, SecretKey};
use elements::taproot::{LeafVersion, TapLeafHash};
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, TxOutWitness, Txid};
use watchtower_announce::{Announcement, FieldType, Layout};
use watchtower_core::alert::rule;
use watchtower_core::engine::{BroadcastError, BuildError, BuiltResponse, AddressDeriver, ResponseBuilder, ResponseRequest};
use watchtower_core::{
    Changes, Effect, Engine, EngineConfig, Fields, NoPlugins, Phase, ResponseStatus, Seen, Severity, Snapshot, Tip, Utxo,
    WatchExtension, WatchRequest,
};
use watchtower_oracle::attestation::{digest, feed_id};
use watchtower_oracle::{CertStore, Certificate, RawAttestation};

const NOW: u64 = 1_792_660_000;
const DEBT: u64 = 151_500_000;
const ACTIVE: &str = "lending_collateral_active";
const PENDING: &str = "lending_collateral_liquidating";

// ---------------------------------------------------------------------------
// The contract
// ---------------------------------------------------------------------------

fn extension_json(manifest_sha256: &str) -> String {
    format!(
        r#"{{
  "watch_version": 1,
  "manifest": {{ "path": "txmanifest.json", "sha256": "{manifest_sha256}" }},
  "template": "lending_contract",
  "track": [
    {{ "utxo_type": "{ACTIVE}", "tag": 2,
       "announce": [ {{ "name": "CURRENT_DEBT", "type": "u64" }} ],
       "instance_updates": {{ "CURRENT_DEBT": "state.CURRENT_DEBT" }} }}
  ],
  "windows": [
    {{ "tag": 1, "utxo_type": "{PENDING}",
       "announce": [
         {{ "name": "CLAIM_TIMESTAMP", "type": "u64" }},
         {{ "name": "CLAIM_PRICE", "type": "u64" }},
         {{ "name": "CURRENT_DEBT", "type": "u64" }}
       ],
       "respond": {{
         "action": "CancelLiquidation",
         "params": {{ "CLAIM_TIMESTAMP": "state.CLAIM_TIMESTAMP", "CLAIM_PRICE": "state.CLAIM_PRICE" }},
         "instance_updates": {{ "CURRENT_DEBT": "state.CURRENT_DEBT" }}
       }},
       "oracle": {{ "codec": "simplicity-oracle-v1", "feed": "{FEED}", "prefix": "",
                   "root_key": "instance.ROOT_KEY", "newer_than": "state.CLAIM_TIMESTAMP",
                   "max_future_seconds": "instance.MAX_FUTURE_SECONDS" }},
       "deadline_blocks": "instance.WINDOW_BLOCKS",
       "fee_output": {{ "script_hash": "instance.WATCHTOWER_SCRIPT_HASH" }},
       "plugin": null,
       "plugin_may_veto": false }}
  ]
}}"#
    )
}

/// An extension in a temporary directory beside a stand-in manifest.
fn load_extension(dir: &Path, json: impl FnOnce(&str) -> String) -> Result<WatchExtension> {
    let manifest = b"{\"stand-in\": true}";
    std::fs::write(dir.join("txmanifest.json"), manifest).unwrap();
    let pin = hex::encode(sha256::Hash::hash(manifest).to_byte_array());
    std::fs::write(dir.join("txmanifest.watch.json"), json(&pin)).unwrap();
    WatchExtension::load(dir.join("txmanifest.watch.json"))
}

fn p2tr(seed: &[u8]) -> Script {
    Script::from([&[0x51, 0x20][..], &sha256::Hash::hash(seed).to_byte_array()].concat())
}

/// As lending's addresses do, an address depends on the type, the debt, and the state.
fn address(utxo_type: &str, debt: u64, state: &Fields) -> Script {
    let mut f = Fields::from([("CURRENT_DEBT".to_string(), debt.to_string())]);
    f.extend(state.clone());
    p2tr(format!("{utxo_type}|{}", serde_json::to_string(&f).unwrap()).as_bytes())
}

fn claim_state(timestamp: u64, price: u64, debt: u64) -> Fields {
    Fields::from([
        ("CLAIM_TIMESTAMP".into(), timestamp.to_string()),
        ("CLAIM_PRICE".into(), price.to_string()),
        ("CURRENT_DEBT".into(), debt.to_string()),
    ])
}

fn active_address(debt: u64) -> Script {
    address(ACTIVE, debt, &Fields::from([("CURRENT_DEBT".into(), debt.to_string())]))
}

struct MockDeriver;

impl AddressDeriver for MockDeriver {
    fn derive(&self, _: &WatchExtension, utxo_type: &str, instance: &Fields, state: &Fields) -> Result<Script> {
        Ok(address(utxo_type, instance["CURRENT_DEBT"].parse()?, state))
    }

    fn program_leaf(&self, _: &WatchExtension, _: &str, _: &Fields) -> Result<[u8; 32]> {
        Ok(program_leaf())
    }
}

/// The instance's program: every type shares it, as in lending.
const CMR: [u8; 32] = [0x42; 32];

fn program_leaf() -> [u8; 32] {
    TapLeafHash::from_script(&Script::from(CMR.to_vec()), LeafVersion::from_u8(0xbe).unwrap()).to_byte_array()
}

#[derive(Debug, Clone)]
struct Request {
    action: String,
    instance: Fields,
    params: Fields,
    claim: OutPoint,
    fee_input: Option<OutPoint>,
}

/// Plays the covenant: a cancel at a price at or above the threshold, returning the loan to
/// its active address at the build's debt.
struct MockBuilder {
    log: Rc<RefCell<Vec<Request>>>,
    lock_time: u32,
    fail: Rc<RefCell<Option<BuildError>>>,
}

impl ResponseBuilder for MockBuilder {
    fn build(&self, req: &ResponseRequest<'_>) -> Result<BuiltResponse, BuildError> {
        self.log.borrow_mut().push(Request {
            action: req.action.into(),
            instance: req.instance.clone(),
            params: req.params.clone(),
            claim: req.claim,
            fee_input: req.fee_input,
        });
        if let Some(e) = self.fail.borrow().clone() {
            return Err(e);
        }
        // ATTESTATION is `(value, time, info, sig)`; the value is in US cents.
        let value: u64 = req.params["ATTESTATION"].trim_start_matches('(').split(',').next().unwrap().parse().unwrap();
        if value < 6_312_500 {
            return Err(BuildError::Rejected { input: 0, detail: "Assertion failed".into() });
        }
        let debt: u64 = req.instance["CURRENT_DEBT"].parse().unwrap();
        let mut inputs = vec![spend(req.claim)];
        inputs.extend(req.fee_input.map(spend));
        let mut tx = tx(inputs, vec![out(active_address(debt), 3_000)]);
        if self.lock_time != 0 {
            tx.lock_time = LockTime::from_consensus(self.lock_time);
            tx.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        }
        Ok(BuiltResponse { tx })
    }
}

// ---------------------------------------------------------------------------
// Transactions, attestations, certificates
// ---------------------------------------------------------------------------

fn lbtc() -> AssetId {
    AssetId::from_slice(&[0x14; 32]).unwrap()
}

fn out(script: Script, value: u64) -> TxOut {
    TxOut {
        asset: Asset::Explicit(lbtc()),
        value: Value::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey: script,
        witness: TxOutWitness::default(),
    }
}

fn spend(op: OutPoint) -> TxIn {
    TxIn { previous_output: op, ..Default::default() }
}

/// A spend of `op` that runs the instance's Simplicity program, revealing its leaf.
fn covenant_spend(op: OutPoint) -> TxIn {
    let mut input = spend(op);
    input.witness.script_witness = vec![vec![], vec![], CMR.to_vec(), vec![0xbe]];
    input
}

fn tx(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction { version: 2, lock_time: LockTime::ZERO, input, output }
}

fn funding() -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([0xaa; 32]), vout: 0 }
}

fn fee_script() -> Script {
    Script::from([&[0x00, 0x14][..], &[0x99; 20]].concat())
}

fn announce(tag: u8, vout: u8, layout: &[&str], values: &Fields) -> TxOut {
    let layout = Layout { fields: layout.iter().map(|n| (n.to_string(), FieldType::U64)).collect() };
    out(Announcement { vout, tag, body: layout.encode(values).unwrap() }.script(), 0)
}

/// A StartLiquidation: the pending loan, the announcement of `announced`, the fee.
fn start(active: OutPoint, claim: Fields, announced: Fields) -> Transaction {
    tx(
        vec![spend(active)],
        vec![
            out(address(PENDING, claim["CURRENT_DEBT"].parse().unwrap(), &claim), 3_000),
            out(p2tr(b"lender"), 1),
            announce(1, 0, &["CLAIM_TIMESTAMP", "CLAIM_PRICE", "CURRENT_DEBT"], &announced),
            out(fee_script(), 1_000),
        ],
    )
}

struct Keys {
    oracle: Keypair,
    root: Keypair,
}

fn keys() -> Keys {
    let secp = Secp256k1::new();
    let key = |b: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());
    Keys { oracle: key(1), root: key(2) }
}

const FEED: &str = "BTC/USD:2";

/// A public attestation of `price` (dollars, such as "84231.50") at `time`.
fn attestation(price: &str, time: u64, oracle: &Keypair) -> RawAttestation {
    attest(FEED, price.replace('.', "").parse().unwrap(), time, oracle)
}

fn attest(feed: &str, value: u64, time: u64, oracle: &Keypair) -> RawAttestation {
    let (info, nonce) = (sha256::Hash::hash(b"median|binance,kraken").to_byte_array(), [0u8; 32]);
    let d = digest(&feed_id(feed).unwrap(), value, time as u32, &info, &nonce);
    let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest_slice(&d).unwrap(), oracle);
    RawAttestation {
        key: hex::encode(oracle.x_only_public_key().0.serialize()),
        feed: feed.into(),
        value: value.to_string(),
        time: time as u32,
        info: hex::encode(info),
        nonce: hex::encode(nonce),
        sig: hex::encode(sig.as_ref()),
    }
}

/// The root key's certificate for the oracle key, for a day either side of NOW.
fn certificate(k: &Keys) -> Certificate {
    let mut c = Certificate {
        issuer: None,
        subject: hex::encode(k.oracle.x_only_public_key().0.serialize()),
        role: 1,
        feed: Some(FEED.into()),
        valid_from: (NOW - 86_400) as u32,
        valid_until: (NOW + 86_400) as u32,
        sig: String::new(),
    };
    let msg = Message::from_digest_slice(&c.digest().unwrap()).unwrap();
    c.sig = hex::encode(Secp256k1::new().sign_schnorr_no_aux_rand(&msg, &k.root).as_ref());
    c
}

// ---------------------------------------------------------------------------
// The harness
// ---------------------------------------------------------------------------

/// The engine, checking that its change sets add up to its state: every mutable
/// use first folds the last call's changes into a mirror and compares, as does dropping it.
struct Checked {
    engine: Engine,
    mirror: Snapshot,
}

impl Checked {
    fn new(mut engine: Engine) -> Checked {
        engine.take_changes();
        let mirror = engine.snapshot();
        Checked { engine, mirror }
    }

    fn check(&mut self) {
        self.take();
    }

    /// The changes since the last check, checked.
    fn take(&mut self) -> Changes {
        let changes = self.engine.take_changes();
        self.mirror.apply(&changes);
        assert!(self.mirror == self.engine.snapshot(), "the change sets don't add up to the engine's state: {changes:#?}");
        changes
    }
}

impl Deref for Checked {
    type Target = Engine;
    fn deref(&self) -> &Engine {
        &self.engine
    }
}

impl DerefMut for Checked {
    fn deref_mut(&mut self) -> &mut Engine {
        self.check();
        &mut self.engine
    }
}

impl Drop for Checked {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.check();
        }
    }
}

struct Harness {
    engine: Checked,
    log: Rc<RefCell<Vec<Request>>>,
    fail: Rc<RefCell<Option<BuildError>>>,
    keys: Keys,
    active: OutPoint,
    _dir: tempfile::TempDir,
}

fn instance(k: &Keys, window: u64) -> Fields {
    Fields::from([
        ("ROOT_KEY".into(), hex::encode(k.root.x_only_public_key().0.serialize())),
        ("MAX_FUTURE_SECONDS".into(), "300".into()),
        ("WINDOW_BLOCKS".into(), window.to_string()),
        ("CURRENT_DEBT".into(), DEBT.to_string()),
        ("WATCHTOWER_SCRIPT_HASH".into(), hex::encode(sha256::Hash::hash(fee_script().as_bytes()).to_byte_array())),
    ])
}

fn harness_with(lock_time: u32, window: u64, located: bool) -> (Harness, Vec<Effect>) {
    let dir = tempfile::tempdir().unwrap();
    let ext = load_extension(dir.path(), extension_json).unwrap();
    let log = Rc::new(RefCell::new(Vec::new()));
    let fail = Rc::new(RefCell::new(None));
    let builder = MockBuilder { log: log.clone(), lock_time, fail: fail.clone() };
    let mut engine =
        Checked::new(Engine::new(EngineConfig::default(), Box::new(MockDeriver), Box::new(builder), Box::new(NoPlugins)));
    let ext = engine.load_extension(ext);
    let k = keys();
    engine.set_certificates(FEED, CertStore::from_certs(vec![certificate(&k)]));
    engine.tick(NOW);
    let active = OutPoint { txid: Txid::from_byte_array([0x01; 32]), vout: 0 };
    let fx = engine
        .watch(WatchRequest {
            id: "loan-1".into(),
            ext,
            instance: instance(&k, window),
            utxo: located.then(|| Utxo { outpoint: active, script_pubkey: active_address(DEBT), height: Some(90) }),
            fee_script: Some(fee_script()),
            label: None,
        })
        .unwrap();
    (Harness { engine, log, fail, keys: k, active, _dir: dir }, fx)
}

fn harness() -> Harness {
    harness_with(0, 10, true).0
}

fn tip(height: u32) -> Tip {
    Tip { height, hash: BlockHash::all_zeros(), mediantime: NOW }
}

fn rules(fx: &[Effect]) -> Vec<&str> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Alert(a) => Some(a.rule.as_str()),
            _ => None,
        })
        .collect()
}

fn broadcasts(fx: &[Effect]) -> Vec<&Transaction> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Broadcast { tx, .. } => Some(tx),
            _ => None,
        })
        .collect()
}

fn phase(h: &Harness) -> Phase {
    h.engine.watch_state("loan-1").unwrap().pos.phase
}

/// A crash claimed at NOW, honestly announced, confirmed at height 100.
fn claim(h: &mut Harness) -> Transaction {
    let claim = claim_state(NOW, 6_000_000, DEBT);
    let start = start(h.active, claim.clone(), claim);
    let fx = h.engine.on_tx(&start, Seen::Mempool);
    assert!(rules(&fx).contains(&rule::WINDOW_OPENED), "{fx:?}");
    h.engine.on_tx(&start, Seen::Block { height: 100, time: NOW + 30 });
    h.engine.on_tip(tip(100));
    start
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn a_stale_claim_is_cancelled() {
    let mut h = harness();
    let start = claim(&mut h);
    assert_eq!(phase(&h), Phase::WindowOpen);
    assert!(h.log.borrow().is_empty(), "no attestation yet");

    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    let sent = broadcasts(&fx);
    assert_eq!(sent.len(), 1, "{fx:?}");
    let req = h.log.borrow()[0].clone();
    assert_eq!(req.action, "CancelLiquidation");
    assert_eq!(req.claim, OutPoint { txid: start.txid(), vout: 0 });
    assert_eq!(req.fee_input, Some(OutPoint { txid: start.txid(), vout: 3 }), "the claim's fee output funds the cancel");
    assert_eq!(req.params["CLAIM_TIMESTAMP"], NOW.to_string());
    assert_eq!(req.params["CLAIM_PRICE"], "6000000");
    assert!(req.params["ATTESTATION"].starts_with(&format!("(8423150, {}, 0x", NOW + 60)), "{}", req.params["ATTESTATION"]);
    assert!(req.params["CHAIN"].starts_with("Left((0x"), "one certificate, from the root key");
    assert_eq!(req.instance["CURRENT_DEBT"], DEBT.to_string());

    // The node accepts it, and it confirms: the loan is active again, at the same debt.
    let cancel = sent[0].clone();
    h.engine.on_broadcast(cancel.txid(), Ok(()));
    let fx = h.engine.on_tx(&cancel, Seen::Mempool);
    assert!(rules(&fx).contains(&rule::STATE_TRACKED));
    let w = h.engine.watch_state("loan-1").unwrap();
    assert_eq!((w.pos.phase, w.pos.utxo_type.as_deref()), (Phase::Tracking, Some(ACTIVE)));
    assert_eq!(w.responses[0].status, ResponseStatus::Mempool);
    let fx = h.engine.on_tx(&cancel, Seen::Block { height: 101, time: NOW + 90 });
    assert!(rules(&fx).contains(&rule::RESPONSE_CONFIRMED));
    assert_eq!(h.engine.watch_state("loan-1").unwrap().responses[0].status, ResponseStatus::Confirmed);
}

#[test]
fn an_honest_claim_is_left_alone_until_a_newer_attestation() {
    let mut h = harness();
    claim(&mut h);
    let fx = h.engine.on_attestation(FEED, attestation("61000.00", NOW + 60, &h.keys.oracle));
    assert!(broadcasts(&fx).is_empty());
    assert!(rules(&fx).contains(&rule::CLAIM_UPHELD), "{fx:?}");
    // The verdict is kept: neither a tick nor a tip builds again with the same attestation.
    h.engine.tick(NOW + 10);
    h.engine.on_tip(tip(101));
    assert_eq!(h.log.borrow().len(), 1);
    // An older attestation is never used once a newer one exists, even one that would cancel.
    let fx = h.engine.on_attestation(FEED, attestation("90000.00", NOW + 30, &h.keys.oracle));
    assert!(broadcasts(&fx).is_empty());
    assert_eq!(h.log.borrow().len(), 1);
    // A newer one that contradicts the claim is acted on.
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 120, &h.keys.oracle));
    assert_eq!(broadcasts(&fx).len(), 1);
}

#[test]
fn only_certified_and_newer_attestations_are_used() {
    let mut h = harness();
    claim(&mut h);
    // Not newer than the claim.
    h.engine.on_attestation(FEED, attestation("84231.50", NOW, &h.keys.oracle));
    assert!(h.log.borrow().is_empty());
    // Signed by a key the root key never certified.
    let stranger = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[9; 32]).unwrap());
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &stranger));
    assert!(rules(&fx).contains(&rule::CERT_MISSING), "{fx:?}");
    assert!(h.log.borrow().is_empty());
    // Dated beyond MAX_FUTURE_SECONDS plus the clock skew allowance.
    h.engine.on_attestation(FEED, attestation("84231.50", NOW + 400, &h.keys.oracle));
    assert!(h.log.borrow().is_empty());
    // Another feed's attestation, reported as BTC/USD:2.
    let eth = attest("ETH/USD:2", 8_423_150, NOW + 60, &h.keys.oracle);
    let fx = h.engine.on_attestation(FEED, eth);
    assert!(rules(&fx).contains(&rule::ATTESTATION_INVALID), "{fx:?}");
    assert!(h.log.borrow().is_empty());
    // A forged one is refused at the door.
    let mut forged = attestation("84231.50", NOW + 60, &h.keys.oracle);
    forged.value = "9423150".into();
    let fx = h.engine.on_attestation(FEED, forged);
    assert!(rules(&fx).contains(&rule::ATTESTATION_INVALID));
}

#[test]
fn a_response_waits_for_its_parent_and_its_lock_time() {
    let (mut h, _) = harness_with(105, 10, true);
    let claim = claim_state(NOW, 6_000_000, DEBT);
    let start = start(h.active, claim.clone(), claim);
    h.engine.on_tx(&start, Seen::Mempool);
    // Built while the claim is unconfirmed: held.
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    assert!(broadcasts(&fx).is_empty());
    assert!(rules(&fx).contains(&rule::RESPONSE_HELD));
    assert_eq!(h.log.borrow().len(), 1);
    // Confirmed, but the lock time (height 105) hasn't passed.
    h.engine.on_tx(&start, Seen::Block { height: 100, time: NOW + 30 });
    assert!(broadcasts(&h.engine.on_tip(tip(104))).is_empty());
    // Now it can be mined, and the held transaction goes out without a rebuild.
    let fx = h.engine.on_tip(tip(105));
    assert_eq!(broadcasts(&fx).len(), 1);
    assert_eq!(h.log.borrow().len(), 1);
}

#[test]
fn a_failed_broadcast_is_retried_and_a_build_error_is_not_a_verdict() {
    let mut h = harness();
    claim(&mut h);
    *h.fail.borrow_mut() = Some(BuildError::Funds("no fee input".into()));
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    assert!(rules(&fx).contains(&rule::BUILD_FAILED));
    assert!(fx.contains(&Effect::WakeAt(NOW + 30)));
    // Not retried before its time, then retried.
    h.engine.tick(NOW + 10);
    assert_eq!(h.log.borrow().len(), 1);
    *h.fail.borrow_mut() = None;
    let fx = h.engine.tick(NOW + 31);
    let cancel = broadcasts(&fx)[0].clone();
    // The node refuses it; the same transaction goes out again after retry_secs.
    let fx = h.engine.on_broadcast(cancel.txid(), Err(BroadcastError::classify("min relay fee not met")));
    assert!(rules(&fx).contains(&rule::BROADCAST_FAILED));
    assert!(broadcasts(&h.engine.tick(NOW + 40)).is_empty());
    let fx = h.engine.tick(NOW + 62);
    assert_eq!(broadcasts(&fx), vec![&cancel]);
    assert_eq!(h.log.borrow().len(), 2, "a broadcast retry is not a rebuild");
}

#[test]
fn a_partial_repayment_moves_the_debt() {
    let mut h = harness();
    let new_debt = DEBT - 50_000_000;
    let repay = tx(
        vec![spend(h.active), spend(funding())],
        vec![
            out(p2tr(b"lender vault"), 50_000_000),
            out(active_address(new_debt), 3_000),
            out(p2tr(b"fee vault"), 0),
            out(p2tr(b"borrower nft"), 1),
            announce(2, 1, &["CURRENT_DEBT"], &Fields::from([("CURRENT_DEBT".into(), new_debt.to_string())])),
        ],
    );
    h.engine.on_tx(&repay, Seen::Block { height: 95, time: NOW - 300 });
    let w = h.engine.watch_state("loan-1").unwrap();
    assert_eq!(w.pos.outpoint, Some(OutPoint { txid: repay.txid(), vout: 1 }));
    assert_eq!(w.pos.instance_updates["CURRENT_DEBT"], new_debt.to_string());
    assert_eq!(w.pos.tracked[ACTIVE], active_address(new_debt));

    // A claim at the new debt is recognised, and the cancel is built at it.
    let claim = claim_state(NOW, 5_000_000, new_debt);
    let start = start(OutPoint { txid: repay.txid(), vout: 1 }, claim.clone(), claim);
    h.engine.on_tx(&start, Seen::Block { height: 100, time: NOW + 30 });
    assert_eq!(phase(&h), Phase::WindowOpen);
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    assert_eq!(broadcasts(&fx)[0].output[0].script_pubkey, active_address(new_debt));
    assert_eq!(h.log.borrow()[0].instance["CURRENT_DEBT"], new_debt.to_string());
}

#[test]
fn an_announcement_is_believed_only_if_it_rederives() {
    let mut h = harness();
    // The pending output commits to $60,000; the announcement claims $90,000.
    let start = start(h.active, claim_state(NOW, 6_000_000, DEBT), claim_state(NOW, 9_000_000, DEBT));
    let fx = h.engine.on_tx(&start, Seen::Mempool);
    let r = rules(&fx);
    assert!(r.contains(&rule::ANNOUNCE_MISMATCH) && r.contains(&rule::WATCH_ENDED), "{fx:?}");
    assert_eq!(phase(&h), Phase::Ended);
    assert!(h.engine.tx_filter().outpoints.is_empty());
}

#[test]
fn a_conflicting_transaction_undoes_an_unconfirmed_transition() {
    let mut h = harness();
    let claim = claim_state(NOW, 6_000_000, DEBT);
    let start = start(h.active, claim.clone(), claim);
    h.engine.on_tx(&start, Seen::Mempool);
    assert_eq!(phase(&h), Phase::WindowOpen);
    // Both the claim's UTXO and the one it spent are of interest until it confirms.
    assert!(h.engine.tx_filter().outpoints.contains(&h.active));
    // A full repayment of the active loan is mined instead.
    let repay = tx(vec![spend(h.active), spend(funding())], vec![out(p2tr(b"borrower"), 3_000)]);
    let fx = h.engine.on_tx(&repay, Seen::Block { height: 100, time: NOW + 30 });
    let r = rules(&fx);
    assert!(r.contains(&rule::CHAIN_REORG) && r.contains(&rule::WATCH_ENDED), "{fx:?}");
    let ended = fx.iter().find_map(|e| match e {
        Effect::Alert(a) if a.rule == rule::WATCH_ENDED => Some(a.severity),
        _ => None,
    });
    assert_eq!(ended, Some(Severity::Info), "it ended from the active state, not the window");
}

#[test]
fn a_reorg_unconfirms_and_replay_confirms() {
    let mut h = harness();
    let start = claim(&mut h);
    h.engine.on_reorg(99);
    let w = h.engine.watch_state("loan-1").unwrap();
    assert_eq!((w.pos.phase, w.pos.height), (Phase::WindowOpen, None));
    // Unconfirmed again, so a response would be held.
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    assert!(rules(&fx).contains(&rule::RESPONSE_HELD));
    h.engine.on_tx(&start, Seen::Block { height: 101, time: NOW + 90 });
    assert_eq!(broadcasts(&h.engine.on_tip(tip(101))).len(), 1);
}

#[test]
fn deadline_alerts_escalate_once_each() {
    let mut h = harness();
    claim(&mut h); // confirmed at 100, WINDOW_BLOCKS 10: finalisable at 110
    let severity = |fx: &[Effect]| {
        fx.iter().find_map(|e| match e {
            Effect::Alert(a) if a.rule == rule::DEADLINE => Some(a.severity),
            _ => None,
        })
    };
    assert_eq!(severity(&h.engine.on_tip(tip(107))), Some(Severity::Info));
    assert_eq!(severity(&h.engine.on_tip(tip(108))), Some(Severity::High));
    assert_eq!(severity(&h.engine.on_tip(tip(108))), None, "once per height");
    assert_eq!(severity(&h.engine.on_tip(tip(109))), Some(Severity::Critical));
}

#[test]
fn registration_checks_the_fee_address_and_the_window() {
    let (_, fx) = harness_with(0, 5, true);
    assert!(rules(&fx).contains(&rule::WINDOW_TOO_SHORT), "5 blocks at poll_secs 5 leave 115 s");

    let dir = tempfile::tempdir().unwrap();
    let mut engine = Engine::new(
        EngineConfig::default(),
        Box::new(MockDeriver),
        Box::new(MockBuilder { log: Default::default(), lock_time: 0, fail: Default::default() }),
        Box::new(NoPlugins),
    );
    let ext = engine.load_extension(load_extension(dir.path(), extension_json).unwrap());
    let k = keys();
    let req = |fee: Script, utxo: Script| WatchRequest {
        id: "loan-1".into(),
        ext: ext.clone(),
        instance: instance(&k, 10),
        utxo: Some(Utxo { outpoint: funding(), script_pubkey: utxo, height: None }),
        fee_script: Some(fee),
        label: None,
    };
    let err = engine.watch(req(p2tr(b"another"), active_address(DEBT))).unwrap_err();
    assert!(format!("{err:#}").contains("hashes to"), "{err:#}");
    let err = engine.watch(req(fee_script(), active_address(DEBT + 1))).unwrap_err();
    assert!(format!("{err:#}").contains("not at a tracked state's address"), "{err:#}");
    engine.watch(req(fee_script(), active_address(DEBT))).unwrap();
}

#[test]
fn an_unlocated_watch_is_found_by_its_address() {
    let (mut h, _) = harness_with(0, 10, false);
    assert_eq!(phase(&h), Phase::Unlocated);
    let i = h.engine.tx_filter();
    assert!(i.scripts.contains(&active_address(DEBT)) && i.scripts.contains(&fee_script()));
    assert_eq!(i.program_leaves, vec![program_leaf()]);
    let accept = tx(vec![spend(funding())], vec![out(p2tr(b"principal"), 1), out(active_address(DEBT), 3_000)]);
    assert!(i.matches(&accept));
    let fx = h.engine.on_tx(&accept, Seen::Block { height: 80, time: NOW - 600 });
    assert!(rules(&fx).contains(&rule::WATCH_LOCATED));
    let w = h.engine.watch_state("loan-1").unwrap();
    assert_eq!((w.pos.phase, w.pos.outpoint), (Phase::Tracking, Some(OutPoint { txid: accept.txid(), vout: 1 })));
    assert_eq!(h.engine.tx_filter().outpoints, vec![OutPoint { txid: accept.txid(), vout: 1 }]);
}

#[test]
fn a_claim_paying_the_fee_wakes_an_unlocated_watch() {
    // Registered without an outpoint, after the loan was claimed: only the fee finds it.
    let (mut h, _) = harness_with(0, 10, false);
    let claim = claim_state(NOW, 6_000_000, DEBT);
    let mut start = start(h.active, claim.clone(), claim);
    start.input[0] = covenant_spend(h.active);
    assert!(h.engine.tx_filter().matches(&start));
    let fx = h.engine.on_tx(&start, Seen::Block { height: 100, time: NOW + 30 });
    assert!(rules(&fx).contains(&rule::WINDOW_OPENED), "{fx:?}");
    let w = h.engine.watch_state("loan-1").unwrap();
    let pending = OutPoint { txid: start.txid(), vout: 0 };
    assert_eq!((w.pos.phase, w.pos.outpoint, w.pos.height), (Phase::WindowOpen, Some(pending), Some(100)));
    assert!(rules(&h.engine.on_tx(&start, Seen::Block { height: 100, time: NOW + 30 })).is_empty(), "seen again, nothing new");

    // Then it is answered like any claim.
    h.engine.on_tip(tip(100));
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    assert_eq!(broadcasts(&fx).len(), 1, "{fx:?}");
    assert_eq!(h.log.borrow()[0].fee_input, Some(OutPoint { txid: start.txid(), vout: 3 }));
}

#[test]
fn a_claim_paying_the_fee_finds_a_contract_the_watch_lost() {
    let mut h = harness();
    // A payment to the fee address that isn't a claim changes nothing.
    let gift = tx(vec![spend(funding())], vec![out(fee_script(), 5_000)]);
    assert!(rules(&h.engine.on_tx(&gift, Seen::Mempool)).is_empty());
    assert_eq!(phase(&h), Phase::Tracking);

    // The loan moved without the watch seeing it, and a claim spends where it went.
    let moved = OutPoint { txid: Txid::from_byte_array([0x02; 32]), vout: 0 };
    let claim = claim_state(NOW, 6_000_000, DEBT);
    let mut first = start(moved, claim.clone(), claim);
    first.input[0] = covenant_spend(moved);
    assert!(rules(&h.engine.on_tx(&first, Seen::Mempool)).contains(&rule::WINDOW_OPENED));
    assert!(!h.engine.tx_filter().outpoints.contains(&h.active), "the stale outpoint is dropped");

    // Until it confirms, a conflicting claim on the UTXO it spent replaces it.
    assert!(h.engine.tx_filter().outpoints.contains(&moved));
    let later = claim_state(NOW + 5, 6_000_000, DEBT);
    let mut second = start(moved, later.clone(), later);
    second.input[0] = covenant_spend(moved);
    let fx = h.engine.on_tx(&second, Seen::Mempool);
    let r = rules(&fx);
    assert!(r.contains(&rule::CHAIN_REORG) && r.contains(&rule::WINDOW_OPENED), "{fx:?}");
    assert_eq!(h.engine.watch_state("loan-1").unwrap().pos.outpoint, Some(OutPoint { txid: second.txid(), vout: 0 }));
}

#[test]
fn a_snapshot_restores_the_engine() {
    let mut h = harness();
    claim(&mut h);
    h.engine.on_attestation(FEED, attestation("61000.00", NOW + 60, &h.keys.oracle));
    let snap: Snapshot = serde_json::from_str(&serde_json::to_string(&h.engine.snapshot()).unwrap()).unwrap();
    assert_eq!(snap, h.engine.snapshot());

    let dir = tempfile::tempdir().unwrap();
    let log = Rc::new(RefCell::new(Vec::new()));
    let builder = MockBuilder { log: log.clone(), lock_time: 0, fail: Default::default() };
    let mut engine = Engine::restore(EngineConfig::default(), snap, Box::new(MockDeriver), Box::new(builder), Box::new(NoPlugins)).unwrap();
    engine.load_extension(load_extension(dir.path(), extension_json).unwrap());
    engine.set_certificates(FEED, CertStore::from_certs(vec![certificate(&h.keys)]));
    // The rejected verdict survived: a tick doesn't rebuild.
    engine.tick(NOW + 10);
    assert!(log.borrow().is_empty());
    let fx = engine.on_attestation(FEED, attestation("84231.50", NOW + 120, &h.keys.oracle));
    assert_eq!(broadcasts(&fx).len(), 1);
}

#[test]
fn a_response_sent_before_a_restart_is_sent_again() {
    let mut h = harness();
    claim(&mut h);
    let fx = h.engine.on_attestation(FEED, attestation("84231.50", NOW + 60, &h.keys.oracle));
    let cancel = broadcasts(&fx)[0].clone();
    // The host saved its state, then stopped before the broadcast went out.
    let snap = h.engine.snapshot();
    assert_eq!(snap.watches["loan-1"].responses[0].status, ResponseStatus::Sent);

    let builder = MockBuilder { log: Default::default(), lock_time: 0, fail: Default::default() };
    let mut engine = Engine::restore(EngineConfig::default(), snap, Box::new(MockDeriver), Box::new(builder), Box::new(NoPlugins)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    engine.load_extension(load_extension(dir.path(), extension_json).unwrap());
    let changes = engine.take_changes();
    assert_eq!(changes.watches.len(), 1, "the requeued response is a change to persist");
    assert_eq!(changes.watches[0].responses[0].status, ResponseStatus::Failed);
    let fx = engine.tick(NOW + 70);
    assert_eq!(broadcasts(&fx), [&cancel], "the same transaction goes out again");
    assert_eq!(engine.watch_state("loan-1").unwrap().responses[0].status, ResponseStatus::Sent);
}

#[test]
fn changes_merge_between_takes() {
    let mut h = harness();
    let w = h.engine.watch_state("loan-1").unwrap().clone();
    let req = |id: &str| WatchRequest {
        id: id.into(),
        ext: w.ext.clone(),
        instance: w.instance.clone(),
        utxo: None,
        fee_script: Some(fee_script()),
        label: None,
    };
    h.engine.take();
    // A tick with nothing to do changes only the clock.
    h.engine.tick(NOW + 5);
    let c = h.engine.take();
    assert!(c.is_empty() && c.now == NOW + 5, "{c:?}");
    // Several calls between takes, straight on the engine: removed then added back is an
    // update, and added then removed is a removal.
    let e = &mut h.engine.engine;
    e.unwatch("loan-1");
    e.watch(req("loan-1")).unwrap();
    e.watch(req("loan-2")).unwrap();
    e.unwatch("loan-2");
    e.unwatch("never-watched");
    let c = h.engine.take();
    assert_eq!(c.watches.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["loan-1"]);
    assert_eq!(c.removed, ["loan-2"]);
}

#[test]
fn extensions_are_checked_when_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let bad = |edit: &dyn Fn(String) -> String| {
        let err = load_extension(dir.path(), |pin| edit(extension_json(pin))).unwrap_err();
        format!("{err:#}")
    };
    assert!(bad(&|j| j.replace("\"sha256\": \"", "\"sha256\": \"00")).contains("not 32 bytes"));
    assert!(bad(&|j| j.replace(&j[j.find("\"sha256\": \"").unwrap() + 11..j.find("\"sha256\": \"").unwrap() + 13].to_string(), "ff")).contains("re-pin"));
    assert!(bad(&|j| j.replace("\"tag\": 2", "\"tag\": 1")).contains("tag 1 is used twice"));
    assert!(bad(&|j| j.replace("\"newer_than\": \"state.CLAIM_TIMESTAMP\"", "\"newer_than\": \"state.CLAIM_TIME\"")).contains("state.CLAIM_TIME is not announced"));
    assert!(bad(&|j| j.replace("simplicity-oracle-v1", "mycelia-v1")).contains("codec"));
    assert!(bad(&|j| j.replace("\"watch_version\": 1", "\"watch_version\": 2")).contains("watch_version"));
    assert!(bad(&|j| j.replace("\"plugin\": null", "\"plugn\": null")).contains("unknown field"));
    assert!(bad(&|j| j.replace("\"instance.WINDOW_BLOCKS\"", "\"instance.WINDOW_BLOCKS * 2\"")).contains("field name"));
}

#[test]
fn lending_v5s_extension_loads() {
    // lending_v5 isn't in this repository: LENDING_V5_DIR names a checkout of its directory.
    let Ok(dir) = std::env::var("LENDING_V5_DIR") else {
        eprintln!("skipped: no lending_v5 (set LENDING_V5_DIR to its directory)");
        return;
    };
    let path = Path::new(&dir).join("txmanifest.watch.json");
    let ext = WatchExtension::load(&path).unwrap();
    assert_eq!(ext.template, "lending_contract");
    assert_eq!(ext.utxo_types().collect::<Vec<_>>(), [ACTIVE, PENDING]);
    let c = ext.window(PENDING).unwrap();
    assert_eq!(c.respond.action, "CancelLiquidation");
    assert_eq!(c.announced.as_ref().unwrap().layout.body_len(), 24);
}
