//! Each backend against one scenario: commits load back as `Snapshot::apply` says, effects
//! wait in the outbox until delivered, and everything survives reopening.
//!
//! SQLite always runs. Postgres runs when `WATCHTOWER_TEST_POSTGRES` holds the URL of a
//! database the test may wipe, for example:
//!
//! ```text
//! docker run -d --rm --name wt-pg -e POSTGRES_PASSWORD=wt -p 5433:5432 postgres:17
//! WATCHTOWER_TEST_POSTGRES=postgres://postgres:wt@localhost:5433/postgres cargo test -p watchtower-store
//! ```

use std::collections::BTreeMap;

use elements::confidential::{Asset, Nonce, Value};
use elements::hashes::Hash;
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Transaction, TxIn, TxOut, TxOutWitness, Txid};
use serde_json::json;
use watchtower_core::engine::{StateSource, Transition, SNAPSHOT_VERSION};
use watchtower_core::{
    Alert, Changes, Effect, Fields, Phase, Position, Response, ResponseStatus, Severity, Snapshot, Tip, Watch,
};
use watchtower_oracle::RawAttestation;
use watchtower_store::{StoreUrl, Pending, Store};

fn op(b: u8, vout: u32) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([b; 32]), vout }
}

fn tx(spend: OutPoint) -> Transaction {
    let out = TxOut {
        asset: Asset::Explicit(AssetId::from_slice(&[0x14; 32]).unwrap()),
        value: Value::Explicit(3_000),
        nonce: Nonce::Null,
        script_pubkey: Script::from(vec![0x51, 0x20, 7, 7]),
        witness: TxOutWitness::default(),
    };
    Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn { previous_output: spend, ..Default::default() }],
        output: vec![out],
    }
}

fn watch(id: &str, phase: Phase, at: OutPoint) -> Watch {
    let fields = |k: &str, v: &str| Fields::from([(k.to_string(), v.to_string())]);
    let pos = Position {
        phase,
        utxo_type: Some("lending_collateral_liquidating".into()),
        outpoint: Some(at),
        height: Some(100),
        state: fields("CLAIM_PRICE", "6000000"),
        state_source: StateSource::Announcement,
        instance_updates: fields("CURRENT_DEBT", "151500000"),
        fee_outpoint: Some(op(9, 3)),
        tracked: BTreeMap::from([("lending_collateral_active".into(), Script::from(vec![0x51, 0x20, 1]))]),
    };
    let cancel = tx(at);
    Watch {
        id: id.into(),
        ext: "sha256:00ff".into(),
        label: Some(format!("loan {id}")),
        instance: fields("WINDOW_BLOCKS", "10"),
        fee_script: Some(Script::from(vec![0x00, 0x14, 9])),
        program_leaves: vec![[3; 32]],
        history: vec![Transition { txid: at.txid, height: None, from: Position { phase: Phase::Tracking, ..pos.clone() } }],
        pos,
        windows_seen: vec![1_792_660_030],
        responses: vec![Response {
            txid: cancel.txid(),
            tx: cancel,
            claim: at,
            attestation: "BTCUSD|1792660060".into(),
            status: ResponseStatus::Sent,
            retry_at: 0,
        }],
        build_retry_at: None,
        discovered_by: None,
    }
}

fn attestation(n: u64) -> RawAttestation {
    // The store keeps what it's given; it never verifies.
    RawAttestation {
        key: "de7664e3e108181916407ac3f53c69100b200428860aaa713a57ff2a40186262".into(),
        feed: "BTC/USD:2".into(),
        value: "8423150".into(),
        time: n as u32,
        info: "00".repeat(32),
        nonce: "00".repeat(32),
        sig: "00".repeat(64),
    }
}

fn alert(rule: &str) -> Alert {
    Alert { severity: Severity::High, rule: rule.into(), watch: Some("loan-1".into()), message: "m".into(), details: json!({"n": 1}) }
}

fn effects(p: &[Pending]) -> Vec<&Effect> {
    p.iter().map(|p| &p.effect).collect()
}

/// The scenario, from an empty store.
fn exercise(store: &mut dyn Store) {
    assert_eq!(store.load().unwrap(), None, "an empty store has no state");
    let mut expect = Snapshot { version: SNAPSHOT_VERSION, ..Default::default() };

    // A claim: two watches, an attestation, a verdict, an alert key; three effects to deliver.
    let c1 = Changes {
        tip: Some(Tip { height: 100, hash: BlockHash::all_zeros(), mediantime: 1_792_660_000 }),
        now: 1_792_660_070,
        watches: vec![watch("loan-1", Phase::WindowOpen, op(1, 0)), watch("loan-2", Phase::Tracking, op(2, 0))],
        removed: vec![],
        attestations: BTreeMap::from([("BTC/USD:2".into(), vec![attestation(2), attestation(1)])]),
        rejected: vec![(op(1, 0).to_string(), "BTCUSD|1".into())],
        alerted: vec!["deadline|loan-1|x".into()],
    };
    let broadcast = Effect::Broadcast { watch: "loan-1".into(), tx: tx(op(1, 0)) };
    let fetch = Effect::FetchHistory { feed: "BTC/USD:2".into(), from: 1, to: 2 };
    store.commit(&c1, &[broadcast.clone(), Effect::WakeAt(5), Effect::Alert(alert("response-built")), fetch.clone()]).unwrap();
    expect.apply(&c1);
    assert_eq!(store.load().unwrap().as_ref(), Some(&expect));
    let pending = store.pending().unwrap();
    assert_eq!(effects(&pending), [&broadcast, &Effect::Alert(alert("response-built")), &fetch], "all but WakeAt, in order");

    // Deliver the first.
    store.delivered(pending[0].seq).unwrap();
    assert_eq!(store.pending().unwrap(), pending[1..]);

    // The next call: one watch moves on, the other is unwatched; a duplicate verdict and
    // alert key are no-ops; the feed's list is replaced.
    let mut moved = watch("loan-1", Phase::Tracking, op(5, 0));
    moved.responses[0].status = ResponseStatus::Confirmed;
    moved.label = None;
    let c2 = Changes {
        tip: None,
        now: 1_792_660_200,
        watches: vec![moved],
        removed: vec!["loan-2".into()],
        attestations: BTreeMap::from([("BTC/USD:2".into(), vec![attestation(3)])]),
        rejected: vec![(op(1, 0).to_string(), "BTCUSD|1".into()), (op(1, 0).to_string(), "BTCUSD|2".into())],
        alerted: vec!["deadline|loan-1|x".into(), "deadline|loan-1|y".into()],
    };
    store.commit(&c2, &[]).unwrap();
    expect.apply(&c2);
    assert_eq!(store.load().unwrap().as_ref(), Some(&expect));
    assert_eq!(store.pending().unwrap().len(), 2);
}

#[test]
fn sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let at = StoreUrl::parse("sqlite://state.db", dir.path()).unwrap();
    exercise(&mut *at.open().unwrap());

    // Reopened, migrations are a no-op and nothing is lost.
    let mut store = at.open().unwrap();
    let snap = store.load().unwrap().unwrap();
    assert_eq!(snap.watches.keys().collect::<Vec<_>>(), ["loan-1"]);
    assert_eq!(store.pending().unwrap().len(), 2);
}

#[test]
fn sqlite_refuses_a_newer_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(StoreUrl::Sqlite(path.clone()).open().unwrap());
    let conn = rusqlite_conn(&path);
    conn.execute("INSERT INTO schema_version (version) VALUES (99)", []).unwrap();
    drop(conn);
    let err = StoreUrl::Sqlite(path).open().err().unwrap();
    assert!(format!("{err:#}").contains("newer than this watchtower"), "{err:#}");
}

/// A store written under the old names: schema 1, its table `statements`, and a watch's
/// JSON with `statement`, `challenged`, `challenges_seen` and the phase `Challenged`.
#[test]
fn sqlite_migrates_a_schema_1_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let conn = rusqlite_conn(&path);
    conn.execute_batch(include_str!("../migrations/sqlite/0001_init.sql")).unwrap();
    conn.execute_batch("CREATE TABLE schema_version (version INTEGER NOT NULL); INSERT INTO schema_version VALUES (1);").unwrap();
    conn.execute("INSERT INTO meta (id, snapshot_version, tip, now) VALUES (1, ?1, NULL, 5)", [SNAPSHOT_VERSION]).unwrap();
    let mut doc = serde_json::to_value(watch("loan-1", Phase::WindowOpen, op(1, 0))).unwrap();
    let response = doc["responses"][0].as_object_mut().unwrap();
    let id = response.remove("attestation").unwrap();
    response.insert("statement".into(), id);
    let claim = response.remove("claim").unwrap();
    response.insert("challenged".into(), claim);
    doc["pos"]["phase"] = json!("Challenged");
    let seen = doc.as_object_mut().unwrap().remove("windows_seen").unwrap();
    doc["challenges_seen"] = seen;
    conn.execute(
        "INSERT INTO watches (id, ext, phase, doc) VALUES ('loan-1', 'sha256:00ff', 'Challenged', ?1)",
        [doc.to_string()],
    )
    .unwrap();
    conn.execute("INSERT INTO statements (feed, doc) VALUES ('BTC/USD:2', ?1)", [serde_json::to_string(&vec![attestation(1)]).unwrap()])
        .unwrap();
    drop(conn);

    let snap = StoreUrl::Sqlite(path).open().unwrap().load().unwrap().unwrap();
    assert_eq!(snap.attestations["BTC/USD:2"], [attestation(1)]);
    let w = &snap.watches["loan-1"];
    assert_eq!(w.responses[0].attestation, "BTCUSD|1792660060");
    assert_eq!((w.pos.phase, w.responses[0].claim, w.windows_seen.len()), (Phase::WindowOpen, op(1, 0), 1), "old names read");
}

fn rusqlite_conn(path: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

#[test]
fn postgres() {
    let Ok(url) = std::env::var("WATCHTOWER_TEST_POSTGRES") else {
        eprintln!("skipped: set WATCHTOWER_TEST_POSTGRES to a database the test may wipe");
        return;
    };
    let mut client = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    client
        .batch_execute("DROP TABLE IF EXISTS schema_version, meta, watches, statements, attestations, rejected, alerted, outbox")
        .unwrap();
    let at = StoreUrl::parse(&url, std::path::Path::new(".")).unwrap();
    exercise(&mut *at.open().unwrap());

    let mut store = at.open().unwrap();
    assert_eq!(store.load().unwrap().unwrap().watches.len(), 1);
    assert_eq!(store.pending().unwrap().len(), 2);
}
