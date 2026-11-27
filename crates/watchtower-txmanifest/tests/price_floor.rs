//! price_floor, the minimal example contract, end to end without a chain: its extension
//! loads, the deriver gives its addresses, and every path runs through the real covenant in
//! the wallet library's dry run. Each transaction is built from the manifest's addresses
//! and the engine's own attestation params, so if the manifest, the program and the engine
//! disagree on a single byte, a test here fails.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use elements::confidential::{Asset, Nonce, Value};
use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::{Keypair, Message, Secp256k1, SecretKey};
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, TxOutWitness};
use serde_json::json;
use tx_manifest_lib::chain::ChainFamily;
use tx_manifest_lib::context::ExecutionContext;
use tx_manifest_lib::covenant::{dry_run_covenant, finalize_covenant_input, CompileOpts};
use tx_manifest_lib::eval::eval_op_return_data;
use tx_manifest_lib::programs::ProgramSource;
use watchtower_announce::{Announcement, FieldType, Layout};
use watchtower_core::alert::rule;
use watchtower_core::engine::AddressDeriver;
use watchtower_core::{
    BuildError, BuiltResponse, Effect, Engine, EngineConfig, Fields, NoPlugins, Phase, ResponseBuilder, ResponseRequest, Seen, Tip,
    WatchExtension, WatchRequest,
};
use watchtower_oracle::attestation::{digest, feed_id};
use watchtower_oracle::witness::attestation_params;
use watchtower_oracle::{Attestation, CertStore, Certificate, Chain, RawAttestation};
use watchtower_txmanifest::{ElementsNetwork, TxManifestDeriver};

const VAULT: &str = "price_floor_vault";
const CLAIMED: &str = "price_floor_claimed";
const TESTNET_LBTC: &str = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
const NOW: u64 = 1_794_400_000;
const FLOOR: u64 = 7_000_000; // $70,000.00
const AMOUNT: u64 = 5_000;
const FEE: u64 = 1_000;
const WINDOW: u16 = 6;
const FEED: &str = "BTC/USD:2";

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/price_floor/contract")
}

fn key(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}

fn spk(seed: u8) -> Script {
    Script::from([vec![0x00, 0x14], vec![seed; 20]].concat())
}

fn hash_hex(s: &Script) -> String {
    hex::encode(sha256::Hash::hash(s.as_bytes()).to_byte_array())
}

fn lbtc() -> AssetId {
    TESTNET_LBTC.parse().unwrap()
}

fn out(script_pubkey: Script, value: u64) -> TxOut {
    TxOut {
        asset: Asset::Explicit(lbtc()),
        value: Value::Explicit(value),
        nonce: Nonce::Null,
        script_pubkey,
        witness: TxOutWitness::default(),
    }
}

struct Contract {
    beneficiary: u8,
    ext: WatchExtension,
    deriver: TxManifestDeriver,
    instance: Fields,
    program: ProgramSource,
    hints: HashMap<String, String>,
    oracle: Keypair,
    /// The root key's certificate for the oracle key.
    direct: Chain,
    /// The root key's certificate for a delegate, and the delegate's for the oracle key.
    delegated: Chain,
}

/// `issuer`'s certificate for `subject`, for a day either side of NOW.
fn certify(issuer: &Keypair, subject: &Keypair, role: u8, feed: Option<&str>) -> Certificate {
    let mut c = Certificate {
        issuer: Some(hex::encode(issuer.x_only_public_key().0.serialize())),
        subject: hex::encode(subject.x_only_public_key().0.serialize()),
        role,
        feed: feed.map(String::from),
        valid_from: (NOW - 86_400) as u32,
        valid_until: (NOW + 86_400) as u32,
        sig: String::new(),
    };
    let msg = Message::from_digest_slice(&c.digest().unwrap()).unwrap();
    c.sig = hex::encode(Secp256k1::new().sign_schnorr_no_aux_rand(&msg, issuer).as_ref());
    c
}

impl Contract {
    fn new() -> Contract {
        Contract::paying(0xbe)
    }

    /// A vault for the beneficiary at `spk(beneficiary)`, under the same watchtower.
    fn paying(beneficiary: u8) -> Contract {
        let ext = WatchExtension::load(dir().join("txmanifest.watch.json")).expect("the extension loads");
        let (oracle, root, delegate) = (key(1), key(2), key(3));
        let instance: Fields = [
            ("FLOOR_PRICE", FLOOR.to_string()),
            ("AMOUNT", AMOUNT.to_string()),
            ("BENEFICIARY_SCRIPT_HASH", hash_hex(&spk(beneficiary))),
            ("ROOT_KEY", hex::encode(root.x_only_public_key().0.serialize())),
            ("MAX_FUTURE_SECONDS", "300".into()),
            ("WINDOW_BLOCKS", WINDOW.to_string()),
            ("WATCHTOWER_SCRIPT_HASH", hash_hex(&spk(0xaa))),
            ("WATCHTOWER_FEE", FEE.to_string()),
            ("FEE_ASSET_ID", TESTNET_LBTC.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir().join("txmanifest.json")).unwrap()).unwrap();
        let hints = m["contract_templates"]["price_floor"]["fields"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, d)| (k.clone(), d["type"].as_str().unwrap().to_string()))
            .collect();
        let direct = Chain::One(certify(&root, &oracle, 1, Some(FEED)));
        let delegated = Chain::Two(certify(&root, &delegate, 2, None), certify(&delegate, &oracle, 1, Some(FEED)));
        Contract {
            beneficiary,
            ext,
            deriver: TxManifestDeriver::new(ElementsNetwork::LiquidTestnet),
            instance,
            program: ProgramSource::read_unpinned(dir().join("price_floor.simf")).unwrap(),
            hints,
            oracle,
            direct,
            delegated,
        }
    }

    /// Every certificate, as a feed's certificate files would hold them.
    fn certs(&self) -> CertStore {
        let (Chain::One(c), Chain::Two(link, d)) = (&self.direct, &self.delegated) else { unreachable!() };
        CertStore::from_certs(vec![c.clone(), link.clone(), d.clone()])
    }

    fn vault(&self) -> Script {
        self.deriver.derive(&self.ext, VAULT, &self.instance, &Fields::new()).unwrap()
    }

    fn claimed(&self, ts: u64, price: u64) -> Script {
        let state = [("CLAIM_TIMESTAMP", ts), ("CLAIM_PRICE", price)].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        self.deriver.derive(&self.ext, CLAIMED, &self.instance, &state).unwrap()
    }

    /// The witness params of an attestation of `price` (dollars) at `ts`, with the root
    /// key's certificate, as the engine fills them for a response.
    fn attestation(&self, price: &str, ts: u64) -> BTreeMap<String, String> {
        self.attestation_with(price, ts, &self.direct)
    }

    fn attestation_with(&self, price: &str, ts: u64, chain: &Chain) -> BTreeMap<String, String> {
        attestation_params("", &Attestation::verify(&self.raw(price, ts)).unwrap(), chain).unwrap()
    }

    /// A public attestation of `price` (dollars, such as "84231.50") at `ts`, as a feed
    /// serves it.
    fn raw(&self, price: &str, ts: u64) -> RawAttestation {
        let value: u64 = price.replace('.', "").parse().unwrap();
        let (info, nonce) = (sha256::Hash::hash(b"median|binance,kraken").to_byte_array(), [0u8; 32]);
        let d = digest(&feed_id(FEED).unwrap(), value, ts as u32, &info, &nonce);
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest_slice(&d).unwrap(), &self.oracle);
        RawAttestation {
            key: hex::encode(self.oracle.x_only_public_key().0.serialize()),
            feed: FEED.into(),
            value: value.to_string(),
            time: ts as u32,
            info: hex::encode(info),
            nonce: hex::encode(nonce),
            sig: hex::encode(sig.as_ref()),
        }
    }

    fn witnesses(&self, path: &str, attestation: Option<&BTreeMap<String, String>>) -> serde_json::Value {
        let mut w = serde_json::Map::new();
        w.insert("PATH".into(), json!({"type": "simplicityhl", "value": path}));
        for (name, _) in self.attestation("1.00", NOW) {
            let v = match attestation {
                Some(a) => json!({"type": "simplicityhl", "value": a[&name]}),
                None => json!("unused"),
            };
            w.insert(name, v);
        }
        serde_json::Value::Object(w)
    }

    fn params(&self) -> HashMap<String, String> {
        self.instance.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    /// Dry-run input 0 of `tx`, spending `utxo` with `slot` as its storage leaf.
    fn run(&self, tx: Transaction, utxo: TxOut, slot: Vec<u8>, path: &str, attestation: Option<&BTreeMap<String, String>>) -> anyhow::Result<()> {
        dry_run_covenant(
            &self.program,
            &self.params(),
            &self.hints,
            &[slot],
            Some(&self.witnesses(path, attestation)),
            None,
            Arc::new(tx),
            &[utxo],
            0,
            BlockHash::all_zeros(),
            ChainFamily::Elements,
            false,
            CompileOpts::default(),
        )
    }

    /// Finalize input 0 of `tx` as the wallet does before it broadcasts, which also checks
    /// that the program costs no more than its witness's size buys.
    fn finalize(&self, tx: Transaction, utxo: TxOut, slot: Vec<u8>, witnesses: serde_json::Value) -> anyhow::Result<()> {
        finalize_covenant_input(
            &self.program,
            &self.params(),
            &self.hints,
            &[slot],
            Some(&witnesses),
            None,
            Arc::new(tx),
            &[utxo],
            0,
            BlockHash::all_zeros(),
            ChainFamily::Elements,
            &mut elements::pset::Input::default(),
            CompileOpts::default(),
        )
    }

    // The three paths, each with its transaction as the manifest builds it.

    fn claim_tx(&self, ts: u64, price: u64) -> Transaction {
        self.claim_tx_announcing(ts, price, &self.instance)
    }

    /// A claim whose outputs 2 and 3 announce `terms` as the vault's, encoded with the
    /// extension's own layouts. Output 0 is at the real claimed address either way.
    fn claim_tx_announcing(&self, ts: u64, price: u64, terms: &Fields) -> Transaction {
        let layout = Layout { fields: vec![("CLAIM_TIMESTAMP".into(), FieldType::U64), ("CLAIM_PRICE".into(), FieldType::U64)] };
        let values = [("CLAIM_TIMESTAMP", ts), ("CLAIM_PRICE", price)].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let announcement = Announcement { vout: 0, tag: 1, body: layout.encode(&values).unwrap() };
        let mut output = vec![out(self.claimed(ts, price), AMOUNT), out(announcement.script(), 0)];
        for a in &self.ext.instance_announcements {
            output.push(out(Announcement { vout: 0, tag: a.tag, body: a.layout.encode(terms).unwrap() }.script(), 0));
        }
        output.extend([out(spk(0xaa), FEE), out(Script::new(), 300)]);
        Transaction {
            version: 2,
            lock_time: LockTime::from_consensus((ts - 300) as u32),
            input: vec![TxIn { previous_output: OutPoint::default(), sequence: Sequence::ENABLE_LOCKTIME_NO_RBF, ..Default::default() }],
            output,
        }
    }

    fn claim(&self, tx: Transaction, price: &str, ts: u64) -> anyhow::Result<()> {
        self.claim_with(tx, &self.attestation(price, ts))
    }

    fn claim_with(&self, tx: Transaction, attestation: &BTreeMap<String, String>) -> anyhow::Result<()> {
        self.run(tx, out(self.vault(), AMOUNT), vec![0; 32], "Left(())", Some(attestation))
    }

    fn claimed_slot(ts: u64, price: u64) -> Vec<u8> {
        [ts.to_be_bytes(), price.to_be_bytes(), 0u64.to_be_bytes(), 1u64.to_be_bytes()].concat()
    }

    fn cancel(&self, claim: (u64, u64), with: (&str, u64)) -> anyhow::Result<()> {
        self.cancel_with(claim, &self.attestation(with.0, with.1)).map(|_| ())
    }

    fn cancel_with(&self, (ts, price): (u64, u64), attestation: &BTreeMap<String, String>) -> anyhow::Result<Transaction> {
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::default(), ..Default::default() }],
            output: vec![out(self.vault(), AMOUNT), out(Script::new(), 300)],
        };
        let path = format!("Right(Left(({ts}, {price})))");
        self.run(tx.clone(), out(self.claimed(ts, price), AMOUNT), Self::claimed_slot(ts, price), &path, Some(attestation))?;
        Ok(tx)
    }

    fn payout(&self, (ts, price): (u64, u64), blocks: u16, to: Script) -> anyhow::Result<()> {
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::default(), sequence: Sequence::from_consensus(blocks.into()), ..Default::default() }],
            output: vec![out(to, AMOUNT), out(Script::new(), 300)],
        };
        let path = format!("Right(Right(({ts}, {price})))");
        self.run(tx, out(self.claimed(ts, price), AMOUNT), Self::claimed_slot(ts, price), &path, None)
    }
}

// A crash claimed at NOW: $60,000.00, below the $70,000.00 floor.
const CLAIM: (u64, u64) = (NOW, 6_000_000);

#[test]
fn one_program_behind_both_states() {
    let c = Contract::new();
    let leaf = c.deriver.program_leaf(&c.ext, VAULT, &c.instance).unwrap();
    assert_eq!(c.deriver.program_leaf(&c.ext, CLAIMED, &c.instance).unwrap(), leaf);
    assert!(c.vault().is_v1_p2tr());
    assert_ne!(c.claimed(CLAIM.0, CLAIM.1), c.vault());
    assert_ne!(c.claimed(CLAIM.0, 5_900_000), c.claimed(CLAIM.0, CLAIM.1), "every claim is its own address");
}

#[test]
fn a_claim_below_the_floor_passes() {
    let c = Contract::new();
    c.claim(c.claim_tx(CLAIM.0, CLAIM.1), "60000.00", NOW).expect("claim");
}

#[test]
fn the_covenant_refuses_a_bad_claim() {
    let c = Contract::new();
    let at_floor = c.claim_tx(NOW, FLOOR);
    assert!(c.claim(at_floor, "70000.00", NOW).is_err(), "at the floor");

    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.output[1].script_pubkey = Script::from(vec![0x6a]);
    assert!(c.claim(tx, "60000.00", NOW).is_err(), "without the announcement");

    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.output[2].script_pubkey = Script::from(vec![0x6a]);
    assert!(c.claim(tx, "60000.00", NOW).is_err(), "without the vault's keys");

    let mut terms = c.instance.clone();
    terms.insert("FLOOR_PRICE".into(), (FLOOR - 1).to_string());
    assert!(c.claim(c.claim_tx_announcing(CLAIM.0, CLAIM.1, &terms), "60000.00", NOW).is_err(), "announcing another floor");

    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.output[4].value = Value::Explicit(FEE - 1);
    assert!(c.claim(tx, "60000.00", NOW).is_err(), "a watchtower fee one sat short");

    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.output[0].script_pubkey = c.claimed(CLAIM.0, 5_000_000);
    assert!(c.claim(tx, "60000.00", NOW).is_err(), "to the address of another claim");

    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.lock_time = LockTime::from_consensus((NOW - 301) as u32);
    assert!(c.claim(tx, "60000.00", NOW).is_err(), "dated too far ahead of its lock time");
}

#[test]
fn a_newer_price_at_or_above_the_floor_cancels() {
    let c = Contract::new();
    c.cancel(CLAIM, ("84231.50", NOW + 60)).expect("cancel");
    c.cancel(CLAIM, ("70000.00", NOW + 60)).expect("cancel at the floor");
    assert!(c.cancel(CLAIM, ("69999.99", NOW + 60)).is_err(), "still below the floor: the claim stands");
    assert!(c.cancel(CLAIM, ("84231.50", NOW)).is_err(), "not newer than the claim");
}

#[test]
fn payout_waits_for_the_window() {
    let c = Contract::new();
    c.payout(CLAIM, WINDOW, spk(0xbe)).expect("payout");
    assert!(c.payout(CLAIM, WINDOW - 1, spk(0xbe)).is_err(), "a block early");
    assert!(c.payout(CLAIM, WINDOW, spk(0xcc)).is_err(), "to someone else");
}

/// Builds the cancel the engine asks for, and lets the covenant judge it by dry run: the
/// wallet library's builder without the wallet.
struct DryRunBuilder(Contract);

impl ResponseBuilder for DryRunBuilder {
    fn build(&self, req: &ResponseRequest<'_>) -> Result<BuiltResponse, BuildError> {
        assert_eq!(req.action, "Cancel");
        let claim = (req.params["CLAIM_TIMESTAMP"].parse().unwrap(), req.params["CLAIM_PRICE"].parse().unwrap());
        let attestation = req.params.iter().filter(|(k, _)| *k == "ATTESTATION" || *k == "CHAIN").map(|(k, v)| (k.clone(), v.clone())).collect();
        match self.0.cancel_with(claim, &attestation) {
            Ok(mut tx) => {
                tx.input[0].previous_output = req.claim;
                Ok(BuiltResponse { tx })
            }
            Err(e) => Err(BuildError::Rejected { input: 0, detail: format!("{e:#}") }),
        }
    }
}

/// Every path costs no more than its witness buys, with either chain: one certificate, or
/// two, the most a claim or cancel checks. The wallet checks this when it finalizes, and the
/// node refuses a program that fails it, so a dry run alone would pass a claim the network
/// rejects.
#[test]
fn every_path_fits_its_budget() {
    let c = Contract::new();
    for (name, chain) in [("one certificate", &c.direct), ("two certificates", &c.delegated)] {
        let a = c.attestation_with("60000.00", NOW, chain);
        c.finalize(c.claim_tx(CLAIM.0, CLAIM.1), out(c.vault(), AMOUNT), vec![0; 32], c.witnesses("Left(())", Some(&a)))
            .unwrap_or_else(|e| panic!("a claim with {name}: {e:#}"));

        let a = c.attestation_with("84231.50", NOW + 60, chain);
        let tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::default(), ..Default::default() }],
            output: vec![out(c.vault(), AMOUNT), out(Script::new(), 300)],
        };
        let path = format!("Right(Left(({}, {})))", CLAIM.0, CLAIM.1);
        let (utxo, slot) = (out(c.claimed(CLAIM.0, CLAIM.1), AMOUNT), Contract::claimed_slot(CLAIM.0, CLAIM.1));
        c.finalize(tx, utxo, slot, c.witnesses(&path, Some(&a))).unwrap_or_else(|e| panic!("a cancel with {name}: {e:#}"));
    }

    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint::default(), sequence: Sequence::from_consensus(WINDOW.into()), ..Default::default() }],
        output: vec![out(spk(0xbe), AMOUNT), out(Script::new(), 300)],
    };
    let path = format!("Right(Right(({}, {})))", CLAIM.0, CLAIM.1);
    let (utxo, slot) = (out(c.claimed(CLAIM.0, CLAIM.1), AMOUNT), Contract::claimed_slot(CLAIM.0, CLAIM.1));
    c.finalize(tx, utxo, slot, c.witnesses(&path, None)).expect("the payout");
}

/// A delegate between the root key and the oracle: the covenant follows the chain, and a
/// chain that skips a step, or puts a key in the wrong role, is refused.
#[test]
fn a_delegated_chain_certifies_the_oracle() {
    let c = Contract::new();
    c.claim_with(c.claim_tx(CLAIM.0, CLAIM.1), &c.attestation_with("60000.00", NOW, &c.delegated)).expect("claim via a delegate");
    c.cancel_with(CLAIM, &c.attestation_with("84231.50", NOW + 60, &c.delegated)).expect("cancel via a delegate");

    let (Chain::One(direct), Chain::Two(link, last)) = (&c.direct, &c.delegated) else { unreachable!() };
    let wrong = [
        ("the delegate's certificate alone", Chain::One(last.clone())),
        ("the oracle's certificate as the link", Chain::Two(direct.clone(), last.clone())),
        ("the delegate's certificate as the last", Chain::Two(link.clone(), link.clone())),
    ];
    for (name, chain) in wrong {
        let mut a = c.attestation_with("60000.00", NOW, &c.direct);
        a.insert("CHAIN".into(), chain.witness().unwrap());
        assert!(c.claim_with(c.claim_tx(CLAIM.0, CLAIM.1), &a).is_err(), "{name}");
    }
}

/// The manifest's Claim writes exactly the announcements the extension reads, byte for byte,
/// and pays the watchtower unblinded, as the covenant needs to read the fee.
#[test]
fn the_manifest_announces_what_the_extension_reads() {
    let c = Contract::new();
    let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir().join("txmanifest.json")).unwrap()).unwrap();
    let outputs = m["contract_templates"]["price_floor"]["actions"]["Claim"]["outputs"].as_array().unwrap();
    let mut ctx = ExecutionContext::new();
    for (k, v) in &c.instance {
        ctx.set_compile_param(k, v);
    }
    ctx.set_param("CLAIM_TIMESTAMP", CLAIM.0.to_string());
    ctx.set_param("CLAIM_PRICE", CLAIM.1.to_string());
    let tx = c.claim_tx(CLAIM.0, CLAIM.1);
    let mut checked = 0;
    for o in outputs.iter().filter(|o| o["destination"]["type"] == "op_return") {
        let index = o["required_index"].as_u64().unwrap() as usize;
        let written = eval_op_return_data(&o["data"], &ctx, &c.hints).unwrap();
        let read = Announcement::from_script(&tx.output[index].script_pubkey).unwrap();
        assert_eq!(hex::encode(written), hex::encode(read.payload()), "output {index}");
        checked += 1;
    }
    assert_eq!(checked, 3, "the claim and the vault's terms");
    let fee = outputs.iter().find(|o| o["id"] == "watchtower_fee").unwrap();
    assert_eq!(fee["required_index"], 4);
    assert_eq!(fee["confidential"], false, "the covenant reads the fee's amount, so it must be unblinded");
}

/// An engine with the real deriver, and a builder that lets the covenant judge each cancel.
fn engine(c: &Contract) -> (Engine, watchtower_core::ExtensionId) {
    let mut engine = Engine::new(
        EngineConfig::default(),
        Box::new(TxManifestDeriver::new(ElementsNetwork::LiquidTestnet)),
        Box::new(DryRunBuilder(Contract::paying(c.beneficiary))),
        Box::new(NoPlugins),
    );
    let ext = engine.load_extension(c.ext.clone());
    engine.set_certificates(FEED, c.certs());
    engine.tick(NOW + 60);
    (engine, ext)
}

fn alerted(fx: &[Effect], rule: &str) -> bool {
    fx.iter().any(|e| matches!(e, Effect::Alert(a) if a.rule == rule))
}

#[test]
fn the_watchtower_cancels_a_stale_claim() {
    let c = Contract::new();
    let (mut engine, ext) = engine(&c);
    // Registered with only its fee address: the claim's fee payment wakes it.
    engine
        .watch(WatchRequest { id: "vault-1".into(), ext, instance: c.instance.clone(), utxo: None, fee_script: Some(spk(0xaa)), label: None })
        .unwrap();
    let claim = c.claim_tx(CLAIM.0, CLAIM.1);
    let fx = engine.on_tx(&claim, Seen::Block { height: 100, time: NOW + 30 });
    let opened = fx.iter().any(|e| matches!(e, Effect::Alert(a) if a.rule == rule::WINDOW_OPENED));
    assert!(opened, "{fx:?}");
    assert_eq!(engine.watch_state("vault-1").unwrap().pos.phase, Phase::WindowOpen);
    engine.on_tip(Tip { height: 100, hash: BlockHash::all_zeros(), mediantime: NOW });

    // Still below the floor: the covenant refuses the cancel, and the claim stands.
    let fx = engine.on_attestation(FEED, c.raw("65000.00", NOW + 40));
    assert!(fx.iter().any(|e| matches!(e, Effect::Alert(a) if a.rule == rule::CLAIM_UPHELD)), "{fx:?}");

    // The price recovers: the cancel passes, and goes out, back to the locked vault.
    let fx = engine.on_attestation(FEED, c.raw("84231.50", NOW + 60));
    let sent: Vec<_> = fx.iter().filter_map(|e| if let Effect::Broadcast { tx, .. } = e { Some(tx) } else { None }).collect();
    assert_eq!(sent.len(), 1, "{fx:?}");
    assert_eq!(sent[0].input[0].previous_output, OutPoint { txid: claim.txid(), vout: 0 });
    assert_eq!(sent[0].output[0].script_pubkey, c.vault());
}

/// An open watch: told only its fee address, never the vault. The claim announces the
/// vault's terms, and the watchtower watches and cancels it as if it had been registered.
#[test]
fn an_open_watch_discovers_a_vault_from_its_claim() {
    let c = Contract::new();
    let (mut engine, ext) = engine(&c);
    engine.watch(WatchRequest { id: "open".into(), ext, instance: Fields::new(), utxo: None, fee_script: Some(spk(0xaa)), label: None }).unwrap();
    assert_eq!(engine.tx_filter().scripts, vec![spk(0xaa)], "the fee address is all it watches");

    let claim = c.claim_tx(CLAIM.0, CLAIM.1);
    let fx = engine.on_tx(&claim, Seen::Block { height: 100, time: NOW + 30 });
    assert!(alerted(&fx, rule::WATCH_DISCOVERED) && alerted(&fx, rule::WINDOW_OPENED), "{fx:?}");
    let found: Vec<_> = engine.watches().filter(|w| w.discovered_by.as_deref() == Some("open")).collect();
    assert_eq!(found.len(), 1);
    let w = found[0];
    assert_eq!(w.instance, c.instance, "the announced terms, and the fee address's hash");
    assert_eq!(w.pos.phase, Phase::WindowOpen);
    let id = w.id.clone();
    assert_eq!(engine.watch_state("open").unwrap().pos.phase, Phase::Discovering);

    // Seen again as it confirms: still the one watch.
    engine.on_tx(&claim, Seen::Block { height: 100, time: NOW + 30 });
    assert_eq!(engine.watches().count(), 2);

    engine.on_tip(Tip { height: 100, hash: BlockHash::all_zeros(), mediantime: NOW });
    let fx = engine.on_attestation(FEED, c.raw("84231.50", NOW + 60));
    let sent: Vec<_> = fx.iter().filter_map(|e| if let Effect::Broadcast { tx, .. } = e { Some(tx) } else { None }).collect();
    assert_eq!(sent.len(), 1, "{fx:?}");
    assert_eq!(sent[0].output[0].script_pubkey, c.vault());

    // Back to locked: the vault's own watch tracks it from here.
    engine.on_tx(sent[0], Seen::Mempool);
    assert_eq!(engine.watch_state(&id).unwrap().pos.phase, Phase::Tracking);

    // Unwatching the open watch takes what it discovered with it.
    engine.unwatch("open");
    assert_eq!(engine.watches().count(), 0);
}

/// Every vault that pays the open watch's address gets a watch of its own.
#[test]
fn an_open_watch_tells_vaults_apart() {
    let (a, b) = (Contract::paying(0xbe), Contract::paying(0xbf));
    let (mut engine, ext) = engine(&a);
    engine.watch(WatchRequest { id: "open".into(), ext, instance: Fields::new(), utxo: None, fee_script: Some(spk(0xaa)), label: None }).unwrap();
    for c in [&a, &b] {
        let fx = engine.on_tx(&c.claim_tx(CLAIM.0, CLAIM.1), Seen::Mempool);
        assert!(alerted(&fx, rule::WATCH_DISCOVERED), "{fx:?}");
    }
    let mut found: Vec<_> = engine.watches().filter(|w| w.discovered_by.is_some()).map(|w| w.instance["BENEFICIARY_SCRIPT_HASH"].clone()).collect();
    let mut want = vec![hash_hex(&spk(0xbe)), hash_hex(&spk(0xbf))];
    found.sort();
    want.sort();
    assert_eq!(found, want);
    assert_eq!(engine.tx_filter().scripts, vec![spk(0xaa)], "one fee address for all of them");
}

/// A claim's announced terms are believed only if they derive its claimed output. False ones
/// (which the covenant refuses anyway) start no watch.
#[test]
fn an_open_watch_ignores_false_terms() {
    let c = Contract::new();
    let (mut engine, ext) = engine(&c);
    engine.watch(WatchRequest { id: "open".into(), ext, instance: Fields::new(), utxo: None, fee_script: Some(spk(0xaa)), label: None }).unwrap();
    let mut terms = c.instance.clone();
    terms.insert("FLOOR_PRICE".into(), (FLOOR + 1).to_string());
    let fx = engine.on_tx(&c.claim_tx_announcing(CLAIM.0, CLAIM.1, &terms), Seen::Mempool);
    assert!(alerted(&fx, rule::ANNOUNCE_MISMATCH) && !alerted(&fx, rule::WATCH_DISCOVERED), "{fx:?}");
    assert_eq!(engine.watches().count(), 1, "only the open watch");

    // A payment to the address that claims nothing is no one's business.
    let mut tx = c.claim_tx(CLAIM.0, CLAIM.1);
    tx.output.drain(1..4);
    assert!(engine.on_tx(&tx, Seen::Mempool).is_empty());
}

#[test]
fn an_open_watch_needs_a_fee_address() {
    let c = Contract::new();
    let (mut engine, ext) = engine(&c);
    let err = engine.watch(WatchRequest { id: "open".into(), ext, instance: Fields::new(), utxo: None, fee_script: None, label: None }).unwrap_err();
    assert!(format!("{err:#}").contains("needs a fee address"), "{err:#}");
}
