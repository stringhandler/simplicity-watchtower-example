//! The engine: tracks registered contract instances through the transactions the
//! host reports, and answers claims when the covenant agrees.
//!
//! It does no IO and reads no clock. The host feeds it events and carries out the effects
//! it returns, then persists [`Engine::snapshot`]. Address derivation and building are the
//! host's too, through [`AddressDeriver`] and [`ResponseBuilder`], so this crate doesn't depend on
//! the wallet library.
//!
//! Every transition happens when its transaction is first seen, in the mempool or a block,
//! and records the position it left. A confirmation only sets heights. A transaction that
//! conflicts with an unconfirmed transition rolls it back; a reorg marks everything above
//! the fork unconfirmed, and the host's replay confirms it again.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, ensure, Context, Result};
use elements::hashes::{sha256, Hash};
use elements::{BlockHash, OutPoint, Script, Transaction, Txid};
use serde::{Deserialize, Serialize};
use serde_json::json;
use watchtower_announce::{simplicity_program_leaf, Announcement, MAGIC};
use watchtower_oracle::attestation::parse_key;
use watchtower_oracle::witness::attestation_params;
use watchtower_oracle::{Attestation, CertStore, Chain, RawAttestation};

use crate::alert::{rule, Alert, Severity};
use crate::extension::{Window, Entry, ExtensionId, WatchExtension};
use crate::values::{resolve_all, Fields};

pub type WatchId = String;

/// Seconds per Liquid block, for the deadline budget.
pub const BLOCK_SECS: i64 = 60;
const LOCKTIME_WAIT_SECS: i64 = 60;
const CONFIRM_SECS: i64 = 60;
const LOCKTIME_THRESHOLD: u32 = 500_000_000;
const DAY: u64 = 86_400;

// ---------------------------------------------------------------------------
// What the host gives and gets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Seen {
    Mempool,
    Block { height: u32, time: u64 },
}

impl Seen {
    pub fn height(self) -> Option<u32> {
        match self {
            Seen::Mempool => None,
            Seen::Block { height, .. } => Some(height),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tip {
    pub height: u32,
    pub hash: BlockHash,
    pub mediantime: u64,
}

/// What the host must report to [`Engine::on_tx`]: every transaction matching any field.
/// The engine can't scan the chain itself, so this is how it says what it cares about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxFilter {
    /// Watched UTXOs: report any transaction spending one.
    pub outpoints: Vec<OutPoint>,
    /// Fee addresses, and the tracked addresses of watches not yet located: report any
    /// transaction paying one. A claim pays its watch's fee address, so this alone finds
    /// every claim, even for a watch that doesn't know the contract's UTXO.
    pub scripts: Vec<Script>,
    /// Watched programs: report any transaction with a Simplicity input running one.
    pub program_leaves: Vec<[u8; 32]>,
    /// Report any transaction carrying an announcement.
    pub magic: [u8; 3],
}

impl TxFilter {
    /// Whether `tx` is one the host must report. An indexer can call this on every
    /// transaction, or use the fields with its own indexes.
    pub fn matches(&self, tx: &Transaction) -> bool {
        tx.input.iter().any(|i| {
            self.outpoints.contains(&i.previous_output)
                || simplicity_program_leaf(i).is_some_and(|l| self.program_leaves.contains(&l))
        }) || tx.output.iter().any(|o| self.scripts.contains(&o.script_pubkey))
            || !Announcement::find(tx).is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    Broadcast { watch: WatchId, tx: Transaction },
    Alert(Alert),
    /// Call `tick` no later than this time.
    WakeAt(u64),
    /// Feed attestations in this range through `on_attestation`. A plugin asks for these
    /// when the engine's cache doesn't cover a range it needs.
    FetchHistory { feed: String, from: u64, to: u64 },
}

/// Why a broadcast failed, classified from the node's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastError {
    NonFinal(String),
    MinRelayFee(String),
    Conflict(String),
    Other(String),
}

impl BroadcastError {
    pub fn classify(msg: &str) -> BroadcastError {
        let m = msg.to_ascii_lowercase();
        let s = msg.to_string();
        if m.contains("non-final") || m.contains("non-bip68-final") {
            BroadcastError::NonFinal(s)
        } else if m.contains("min relay fee") || m.contains("mempool min fee") || m.contains("insufficient fee") {
            BroadcastError::MinRelayFee(s)
        } else if m.contains("conflict") || m.contains("missingorspent") || m.contains("missing-inputs") || m.contains("missing inputs") {
            BroadcastError::Conflict(s)
        } else {
            BroadcastError::Other(s)
        }
    }
}

// ---------------------------------------------------------------------------
// What the host supplies: derivation, building and policy
// ---------------------------------------------------------------------------

/// Addresses and programs of a contract's types. The reference implementation is
/// `watchtower-txmanifest`, on the wallet library's own site resolution.
pub trait AddressDeriver {
    /// The scriptPubKey of `utxo_type` for this instance, with `state` bound to its params
    /// and every other param from its default. Comparing the result with an output's
    /// script is how an announcement is verified.
    fn derive(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields, state: &Fields) -> Result<Script>;
    /// The program leaf a spend of `utxo_type` reveals, which routes a transaction to its
    /// contract without knowing the outpoint it spends.
    fn program_leaf(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields) -> Result<[u8; 32]>;
}

pub struct ResponseRequest<'a> {
    pub ext: &'a WatchExtension,
    pub action: &'a str,
    /// With `respond.instance_updates` applied.
    pub instance: &'a Fields,
    /// `respond.params` plus the oracle group.
    pub params: &'a Fields,
    pub claim: OutPoint,
    /// The fee output the claim paid this watchtower, when there is one. The builder
    /// should spend it to fund the response.
    pub fee_input: Option<OutPoint>,
    pub fee_rate: &'a str,
}

#[derive(Debug, Clone)]
pub struct BuiltResponse {
    pub tx: Transaction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// The covenant program failed: its verdict that the attestation doesn't justify a
    /// response.
    Rejected { input: u32, detail: String },
    Budget(String),
    Funds(String),
    Other(String),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::Rejected { input, detail } => write!(f, "the covenant rejected input {input}: {detail}"),
            BuildError::Budget(d) => write!(f, "over budget: {d}"),
            BuildError::Funds(d) => write!(f, "insufficient funds: {d}"),
            BuildError::Other(d) => f.write_str(d),
        }
    }
}

pub trait ResponseBuilder {
    fn build(&self, req: &ResponseRequest<'_>) -> Result<BuiltResponse, BuildError>;
}

pub struct PolicyContext<'a> {
    pub ext: &'a WatchExtension,
    pub window: &'a Window,
    pub instance: &'a Fields,
    pub state: &'a Fields,
    pub attestation: &'a Attestation,
    pub now: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Respond,
    Abstain,
    Honest(String),
}

/// Plugins: optional policy that advises before a response is built. The covenant has the
/// last word: a plugin's `Respond` never broadcasts what the covenant rejects, and its
/// `Honest` stops a response the covenant accepts only when the extension sets
/// `plugin_may_veto`.
pub trait PolicyHost {
    fn decide(&self, _ctx: &PolicyContext<'_>) -> Result<PolicyVerdict> {
        Ok(PolicyVerdict::Abstain)
    }
}

/// Tier 0 and 1: the covenant decides alone.
pub struct NoPlugins;
impl PolicyHost for NoPlugins {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub fee_rate: String,
    pub poll_secs: u64,
    pub clock_skew_tolerance_secs: u64,
    #[serde(alias = "max_challenges_per_day")]
    pub max_windows_per_day: usize,
    pub allow_unconfirmed_parent: bool,
    /// Wait before retrying a failed build or broadcast.
    pub retry_secs: u64,
    /// Attestations kept per feed.
    #[serde(alias = "statements_per_feed")]
    pub attestations_per_feed: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            fee_rate: "0.2".into(),
            poll_secs: 5,
            clock_skew_tolerance_secs: 60,
            max_windows_per_day: 3,
            allow_unconfirmed_parent: false,
            retry_secs: 30,
            attestations_per_feed: 64,
        }
    }
}

/// Registering a contract instance, or an open watch.
#[derive(Debug, Clone)]
pub struct WatchRequest {
    pub id: WatchId,
    pub ext: ExtensionId,
    /// The instance file's fields. Empty registers an open watch: it watches no contract
    /// itself, but discovers every contract that pays its fee address, from that contract's
    /// first claim, whose instance announcements carry its terms. Each gets a watch of its
    /// own. An open watch needs `fee_script`, and an extension with instance announcements.
    pub instance: Fields,
    /// The live UTXO, if known. It must be at a tracked state's address. Without it, the
    /// watch is located when a transaction pays one.
    pub utxo: Option<Utxo>,
    /// This watch's fee address: where a claim pays the watchtower. Its SHA-256 must equal
    /// the instance's `WATCHTOWER_SCRIPT_HASH`.
    pub fee_script: Option<Script>,
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub script_pubkey: Script,
    pub height: Option<u32>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    #[serde(alias = "Locating")]
    Unlocated,
    #[serde(alias = "Following")]
    Tracking,
    #[serde(alias = "Challenged")]
    WindowOpen,
    Ended,
    /// An open watch: registered without an instance, it follows no contract itself. A
    /// claim that pays its fee address and announces its contract's terms starts a watch
    /// for that contract.
    Discovering,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StateSource {
    Instance,
    Announcement,
    Plugin,
}

/// Where a watch is: what a transition replaces, and a conflict or reorg restores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Position {
    pub phase: Phase,
    pub utxo_type: Option<String>,
    pub outpoint: Option<OutPoint>,
    /// The height the UTXO confirmed at.
    pub height: Option<u32>,
    pub state: Fields,
    pub state_source: StateSource,
    /// Instance fields updated by announcements, such as `CURRENT_DEBT`.
    #[serde(alias = "overrides")]
    pub instance_updates: Fields,
    /// The claim's fee output, when it paid this watch.
    pub fee_outpoint: Option<OutPoint>,
    /// The tracked states' addresses under `instance_updates`.
    #[serde(alias = "followed")]
    pub tracked: BTreeMap<String, Script>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub txid: Txid,
    /// Where it confirmed; `None` while in the mempool.
    pub height: Option<u32>,
    /// The position it left.
    pub from: Position,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseStatus {
    /// Built, waiting for its lock time or its parent's confirmation.
    Held,
    /// Handed to the host to broadcast.
    Sent,
    Mempool,
    Confirmed,
    /// The broadcast failed; retried at `retry_at`.
    Failed,
    /// Superseded, or the claim resolved without it.
    Dropped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub txid: Txid,
    pub tx: Transaction,
    #[serde(alias = "challenged")]
    pub claim: OutPoint,
    /// The attestation it was built with.
    #[serde(alias = "statement")]
    pub attestation: String,
    pub status: ResponseStatus,
    pub retry_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watch {
    pub id: WatchId,
    pub ext: ExtensionId,
    pub label: Option<String>,
    pub instance: Fields,
    pub fee_script: Option<Script>,
    #[serde(alias = "leaves")]
    pub program_leaves: Vec<[u8; 32]>,
    pub pos: Position,
    pub history: Vec<Transition>,
    /// Times windows opened, for `window-repeated`.
    #[serde(alias = "challenges_seen")]
    pub windows_seen: Vec<u64>,
    pub responses: Vec<Response>,
    /// After a build error that is not a verdict, the time to try again.
    pub build_retry_at: Option<u64>,
    /// The open watch that discovered this contract, for a watch it started. Such a watch
    /// shares the open watch's fee address, so the open watch, not the fee payment, routes
    /// new claims to it, and it goes when the open watch does.
    #[serde(default)]
    pub discovered_by: Option<WatchId>,
}

impl Watch {
    /// The instance with announced instance_updates applied.
    pub fn current_instance(&self) -> Fields {
        let mut f = self.instance.clone();
        f.extend(self.pos.instance_updates.clone());
        f
    }

    /// A response that is out, or will be retried: don't build another.
    fn live_response(&self, op: OutPoint) -> bool {
        self.responses.iter().any(|r| {
            r.claim == op && matches!(r.status, ResponseStatus::Sent | ResponseStatus::Mempool | ResponseStatus::Failed)
        })
    }
}

/// Everything the engine knows: what `restore` needs to carry on after a restart.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub tip: Option<Tip>,
    pub now: u64,
    pub watches: BTreeMap<WatchId, Watch>,
    /// Attestations the covenant rejected, by the claim outpoint they were to answer.
    pub rejected: BTreeMap<String, BTreeSet<String>>,
    /// Newest first.
    #[serde(alias = "statements")]
    pub attestations: BTreeMap<String, Vec<RawAttestation>>,
    /// Keys of alerts already raised once.
    pub alerted: BTreeSet<String>,
}

pub const SNAPSHOT_VERSION: u32 = 2;

/// What the calls since the last [`Engine::take_changes`] changed, for a host that persists
/// incrementally. Applying it to the state at the last take gives `snapshot()`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Changes {
    /// The tip and the clock, always current.
    pub tip: Option<Tip>,
    pub now: u64,
    /// Watches added or changed, in full.
    pub watches: Vec<Watch>,
    /// Watches removed by `unwatch`.
    pub removed: Vec<WatchId>,
    /// Each feed whose attestations changed, with its whole list (newest first).
    #[serde(alias = "statements")]
    pub attestations: BTreeMap<String, Vec<RawAttestation>>,
    /// Verdicts added: the claim outpoint and the attestation the covenant rejected.
    pub rejected: Vec<(String, String)>,
    /// Keys of once-only alerts added.
    pub alerted: Vec<String>,
}

impl Changes {
    /// Nothing changed but, perhaps, the clock and the tip.
    pub fn is_empty(&self) -> bool {
        self.watches.is_empty()
            && self.removed.is_empty()
            && self.attestations.is_empty()
            && self.rejected.is_empty()
            && self.alerted.is_empty()
    }
}

impl Snapshot {
    pub fn apply(&mut self, c: &Changes) {
        self.tip = c.tip.clone();
        self.now = c.now;
        for id in &c.removed {
            self.watches.remove(id);
        }
        for w in &c.watches {
            self.watches.insert(w.id.clone(), w.clone());
        }
        for (feed, list) in &c.attestations {
            self.attestations.insert(feed.clone(), list.clone());
        }
        for (op, sid) in &c.rejected {
            self.rejected.entry(op.clone()).or_default().insert(sid.clone());
        }
        self.alerted.extend(c.alerted.iter().cloned());
    }
}

/// What has changed since the last `take_changes`.
#[derive(Debug, Default)]
struct Dirty {
    watches: BTreeSet<WatchId>,
    removed: BTreeSet<WatchId>,
    feeds: BTreeSet<String>,
    rejected: Vec<(String, String)>,
    alerted: Vec<String>,
}

impl Dirty {
    fn touch(&mut self, id: &str) {
        self.removed.remove(id);
        self.watches.insert(id.to_string());
    }

    fn remove(&mut self, id: &str) {
        self.watches.remove(id);
        self.removed.insert(id.to_string());
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

pub struct Engine {
    cfg: EngineConfig,
    deriver: Box<dyn AddressDeriver>,
    builder: Box<dyn ResponseBuilder>,
    policy: Box<dyn PolicyHost>,
    exts: BTreeMap<ExtensionId, WatchExtension>,
    certs: BTreeMap<String, CertStore>,
    /// `s.attestations`, verified.
    verified: BTreeMap<String, Vec<Attestation>>,
    s: Snapshot,
    dirty: Dirty,
}

/// Effects being collected, with alerts that are raised only once per key.
#[derive(Default)]
struct Effects {
    effects: Vec<Effect>,
    once: Vec<(String, Alert)>,
}

impl Effects {
    fn alert(&mut self, severity: Severity, rule: &str, watch: Option<&str>, message: String, details: serde_json::Value) {
        self.effects.push(Effect::Alert(alert(severity, rule, watch, message, details)));
    }

    /// Raise once for `(rule, watch, key)`.
    fn alert_once(
        &mut self,
        severity: Severity,
        rule: &str,
        watch: Option<&str>,
        key: &str,
        message: String,
        details: serde_json::Value,
    ) {
        let k = format!("{rule}|{}|{key}", watch.unwrap_or(""));
        self.once.push((k, alert(severity, rule, watch, message, details)));
    }
}

fn alert(severity: Severity, rule: &str, watch: Option<&str>, message: String, details: serde_json::Value) -> Alert {
    Alert { severity, rule: rule.into(), watch: watch.map(Into::into), message, details }
}

/// Where a transaction that spends a watch's UTXO takes the contract: into a window state
/// (a verified announcement with a window's tag), on to a tracked state (a verified
/// announcement with a track tag, or an output at a tracked state's address with params
/// the watchtower already knows), or out of every state the extension knows.
enum Next {
    WindowOpen { utxo_type: String, vout: u32, state: Fields },
    Tracking { utxo_type: String, vout: u32, state: Fields, instance_updates: Fields, source: StateSource },
    Ended,
}

impl Engine {
    pub fn new(
        cfg: EngineConfig,
        deriver: Box<dyn AddressDeriver>,
        builder: Box<dyn ResponseBuilder>,
        policy: Box<dyn PolicyHost>,
    ) -> Engine {
        let s = Snapshot { version: SNAPSHOT_VERSION, ..Default::default() };
        Engine {
            cfg,
            deriver,
            builder,
            policy,
            exts: BTreeMap::new(),
            certs: BTreeMap::new(),
            verified: BTreeMap::new(),
            s,
            dirty: Dirty::default(),
        }
    }

    /// Resume from a snapshot. Load the watches' extensions again before feeding events.
    ///
    /// A response handed out for broadcast may not have gone out before the host stopped,
    /// so each one still `Sent` is sent again on the next `tick`. Sending a transaction
    /// twice is harmless.
    pub fn restore(
        cfg: EngineConfig,
        mut snapshot: Snapshot,
        deriver: Box<dyn AddressDeriver>,
        builder: Box<dyn ResponseBuilder>,
        policy: Box<dyn PolicyHost>,
    ) -> Result<Engine> {
        ensure!(snapshot.version == SNAPSHOT_VERSION, "snapshot version {} is not {SNAPSHOT_VERSION}", snapshot.version);
        let mut dirty = Dirty::default();
        for w in snapshot.watches.values_mut() {
            for r in w.responses.iter_mut().filter(|r| r.status == ResponseStatus::Sent) {
                r.status = ResponseStatus::Failed;
                r.retry_at = 0;
                dirty.touch(&w.id);
            }
        }
        let verified = snapshot
            .attestations
            .iter()
            .map(|(feed, raws)| (feed.clone(), raws.iter().filter_map(|r| Attestation::verify(r).ok()).collect()))
            .collect();
        Ok(Engine {
            cfg,
            deriver,
            builder,
            policy,
            exts: BTreeMap::new(),
            certs: BTreeMap::new(),
            verified,
            s: snapshot,
            dirty,
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.s.clone()
    }

    /// What changed since the last call (or since `new` or `restore`). Persist it, with
    /// the effects to deliver, in one transaction, after every call, then deliver the
    /// effects. Committing first means a crash can repeat a delivery but never lose one.
    pub fn take_changes(&mut self) -> Changes {
        let d = std::mem::take(&mut self.dirty);
        Changes {
            tip: self.s.tip.clone(),
            now: self.s.now,
            watches: d.watches.iter().filter_map(|id| self.s.watches.get(id).cloned()).collect(),
            removed: d.removed.into_iter().collect(),
            attestations: d.feeds.into_iter().map(|f| (f.clone(), self.s.attestations.get(&f).cloned().unwrap_or_default())).collect(),
            rejected: d.rejected,
            alerted: d.alerted,
        }
    }

    pub fn load_extension(&mut self, ext: WatchExtension) -> ExtensionId {
        let id = ext.id.clone();
        self.exts.insert(id.clone(), ext);
        id
    }

    /// The certificates attestations for `feed` are checked against.
    pub fn set_certificates(&mut self, feed: &str, certs: CertStore) {
        self.certs.insert(feed.to_string(), certs);
    }

    pub fn watch_state(&self, id: &str) -> Option<&Watch> {
        self.s.watches.get(id)
    }

    pub fn watches(&self) -> impl Iterator<Item = &Watch> {
        self.s.watches.values()
    }

    fn ext(&self, id: &str) -> Result<&WatchExtension> {
        self.exts.get(id).ok_or_else(|| anyhow!("extension {id} is not loaded"))
    }

    pub fn watch(&mut self, req: WatchRequest) -> Result<Vec<Effect>> {
        let mut fx = Effects::default();
        self.register(req, None, &mut fx)?;
        Ok(self.finish(fx))
    }

    fn register(&mut self, req: WatchRequest, discovered_by: Option<WatchId>, fx: &mut Effects) -> Result<()> {
        ensure!(!self.s.watches.contains_key(&req.id), "watch {} exists", req.id);
        let ext = self.ext(&req.ext)?;
        if req.instance.is_empty() {
            let fee = req.fee_script.as_ref().context(
                "a watch without an instance is open, and needs a fee address: a claim's payment to it is how it finds a contract",
            )?;
            ensure!(
                !ext.instance_announcements.is_empty(),
                "a watch without an instance is open, and learns each contract's terms from its claim, but {} has no instance announcements",
                ext.path.display()
            );
            // The one instance field the watchtower knows untold: its own fee script's hash.
            let mut instance = Fields::new();
            if let Some(field) = ext.fee_script_hash().and_then(|v| v.instance_field()) {
                instance.insert(field.to_string(), hex::encode(sha256::Hash::hash(fee.as_bytes()).to_byte_array()));
            }
            let w = Watch {
                id: req.id.clone(),
                ext: req.ext,
                label: req.label,
                instance,
                fee_script: req.fee_script,
                program_leaves: Vec::new(),
                pos: Position {
                    phase: Phase::Discovering,
                    utxo_type: None,
                    outpoint: None,
                    height: None,
                    state: Fields::new(),
                    state_source: StateSource::Instance,
                    instance_updates: Fields::new(),
                    fee_outpoint: None,
                    tracked: BTreeMap::new(),
                },
                history: Vec::new(),
                windows_seen: Vec::new(),
                responses: Vec::new(),
                build_retry_at: None,
                discovered_by: None,
            };
            self.dirty.touch(&req.id);
            self.s.watches.insert(req.id, w);
            return Ok(());
        }
        if let (Some(fee), Some(hash)) = (&req.fee_script, ext.fee_script_hash()) {
            let want = hash.resolve(&req.instance, &Fields::new())?;
            let got = hex::encode(sha256::Hash::hash(fee.as_bytes()).to_byte_array());
            ensure!(
                want.trim_start_matches("0x").eq_ignore_ascii_case(&got),
                "the fee script hashes to {got}, but the instance commits to {want}"
            );
        }
        let mut program_leaves = Vec::new();
        for t in ext.utxo_types() {
            let leaf = self.deriver.program_leaf(ext, t, &req.instance).with_context(|| format!("program leaf of {t}"))?;
            if !program_leaves.contains(&leaf) {
                program_leaves.push(leaf);
            }
        }
        let tracked = self.derive_tracked(ext, &req.instance)?;
        for c in &ext.windows {
            if let Ok(blocks) = c.deadline_blocks.resolve_u64(&req.instance, &Fields::new()) {
                let budget = window_budget_secs(blocks, self.cfg.poll_secs);
                if budget < 2 * BLOCK_SECS {
                    fx.alert(
                        Severity::High,
                        rule::WINDOW_TOO_SHORT,
                        Some(&req.id),
                        format!("{} blocks with poll_secs {} leave {budget}s of slack, under two blocks", blocks, self.cfg.poll_secs),
                        json!({"deadline_blocks": blocks, "poll_secs": self.cfg.poll_secs, "budget_secs": budget}),
                    );
                }
            }
        }
        let mut pos = Position {
            phase: Phase::Unlocated,
            utxo_type: None,
            outpoint: None,
            height: None,
            state: Fields::new(),
            state_source: StateSource::Instance,
            instance_updates: Fields::new(),
            fee_outpoint: None,
            tracked,
        };
        if let Some(u) = &req.utxo {
            let t = pos
                .tracked
                .iter()
                .find(|(_, s)| **s == u.script_pubkey)
                .map(|(t, _)| t.clone())
                .ok_or_else(|| {
                    anyhow!(
                        "{} is not at a tracked state's address for this instance; if the contract is \
                         claim, register without the UTXO and report the claim's transaction",
                        u.outpoint
                    )
                })?;
            pos.phase = Phase::Tracking;
            pos.state = tracked_state(ext, &t, &req.instance);
            pos.utxo_type = Some(t);
            pos.outpoint = Some(u.outpoint);
            pos.height = u.height;
        }
        let w = Watch {
            id: req.id.clone(),
            ext: req.ext,
            label: req.label,
            instance: req.instance,
            fee_script: req.fee_script,
            program_leaves,
            pos,
            history: Vec::new(),
            windows_seen: Vec::new(),
            responses: Vec::new(),
            build_retry_at: None,
            discovered_by,
        };
        self.dirty.touch(&req.id);
        self.s.watches.insert(req.id, w);
        Ok(())
    }

    /// Stop watching. An open watch's discovered watches go with it.
    pub fn unwatch(&mut self, id: &str) {
        let children: Vec<WatchId> =
            self.s.watches.values().filter(|w| w.discovered_by.as_deref() == Some(id)).map(|w| w.id.clone()).collect();
        for c in children {
            self.unwatch(&c);
        }
        if self.s.watches.remove(id).is_some() {
            self.dirty.remove(id);
        }
    }

    pub fn tx_filter(&self) -> TxFilter {
        let mut i = TxFilter { magic: MAGIC, ..Default::default() };
        for w in self.s.watches.values().filter(|w| w.pos.phase != Phase::Ended) {
            // The current UTXO, and those of unconfirmed transitions, which a conflicting
            // transaction could still spend.
            let ops = w.pos.outpoint.into_iter().chain(w.history.iter().filter(|t| t.height.is_none()).filter_map(|t| t.from.outpoint));
            for op in ops {
                if !i.outpoints.contains(&op) {
                    i.outpoints.push(op);
                }
            }
            let scripts = w.fee_script.iter().chain(if w.pos.phase == Phase::Unlocated { w.pos.tracked.values().collect() } else { vec![] });
            for s in scripts {
                // An open watch and the watches it discovered share a fee address.
                if !i.scripts.contains(s) {
                    i.scripts.push(s.clone());
                }
            }
            for l in &w.program_leaves {
                if !i.program_leaves.contains(l) {
                    i.program_leaves.push(*l);
                }
            }
        }
        i
    }

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------

    pub fn on_tx(&mut self, tx: &Transaction, seen: Seen) -> Vec<Effect> {
        let mut fx = Effects::default();
        let txid = tx.txid();
        // Open watches last: a claim of a contract one of them already discovered is that
        // contract's watch's to handle first.
        let mut ids: Vec<WatchId> = self.s.watches.keys().cloned().collect();
        ids.sort_by_key(|id| self.s.watches[id].pos.phase == Phase::Discovering);
        for id in ids {
            if !self.s.watches.contains_key(&id) {
                continue;
            }
            if let Err(e) = self.watch_tx(&id, tx, txid, seen, &mut fx) {
                fx.alert(Severity::High, rule::CLAIM_UNKNOWN, Some(&id), format!("could not handle {txid}: {e:#}"), json!({"txid": txid.to_string()}));
            }
        }
        self.finish(fx)
    }

    pub fn on_tip(&mut self, tip: Tip) -> Vec<Effect> {
        let mut fx = Effects::default();
        self.s.tip = Some(tip.clone());
        let ids: Vec<WatchId> = self.open_window_ids(None);
        for id in &ids {
            self.deadline_alert(id, &tip, &mut fx);
        }
        for id in ids {
            self.evaluate(&id, &mut fx);
        }
        self.finish(fx)
    }

    /// Blocks above `fork_height` are gone. Everything they confirmed is unconfirmed until
    /// the host's replay confirms it again.
    pub fn on_reorg(&mut self, fork_height: u32) -> Vec<Effect> {
        let mut fx = Effects::default();
        fx.alert(Severity::Medium, rule::CHAIN_REORG, None, format!("reorg back to height {fork_height}"), json!({"fork_height": fork_height}));
        let above = |h: &mut Option<u32>| {
            let gone = h.is_some_and(|h| h > fork_height);
            if gone {
                *h = None;
            }
            gone
        };
        for w in self.s.watches.values_mut() {
            let mut changed = above(&mut w.pos.height);
            for t in &mut w.history {
                changed |= above(&mut t.height);
                changed |= above(&mut t.from.height);
            }
            for r in &mut w.responses {
                if r.status == ResponseStatus::Confirmed {
                    r.status = ResponseStatus::Mempool;
                    changed = true;
                }
            }
            if changed {
                self.dirty.touch(&w.id);
            }
        }
        if self.s.tip.as_ref().is_some_and(|t| t.height > fork_height) {
            self.s.tip = None;
        }
        self.finish(fx)
    }

    pub fn on_attestation(&mut self, feed: &str, raw: RawAttestation) -> Vec<Effect> {
        let mut fx = Effects::default();
        let st = match Attestation::verify(&raw) {
            Ok(st) => st,
            Err(e) => {
                let text = serde_json::to_string(&raw).unwrap_or_default();
                let key = hex::encode(sha256::Hash::hash(text.as_bytes()).to_byte_array());
                fx.alert_once(Severity::Medium, rule::ATTESTATION_INVALID, None, &key, format!("{feed} attestation refused: {e:#}"), json!({"feed": feed, "attestation": raw}));
                return self.finish(fx);
            }
        };
        if st.feed != feed {
            let key = st.id();
            fx.alert_once(
                Severity::Medium,
                rule::ATTESTATION_INVALID,
                None,
                &key,
                format!("an attestation for feed {} was reported as {feed}", st.feed),
                json!({"feed": feed, "attestation_feed": st.feed}),
            );
            return self.finish(fx);
        }
        let cache = self.verified.entry(feed.to_string()).or_default();
        if cache.iter().any(|s| s.id() == st.id()) {
            return Vec::new();
        }
        self.dirty.feeds.insert(feed.to_string());
        let raws = self.s.attestations.entry(feed.to_string()).or_default();
        cache.push(st);
        raws.push(raw);
        // Newest first, both in step.
        let mut both: Vec<(Attestation, RawAttestation)> = cache.drain(..).zip(raws.drain(..)).collect();
        both.sort_by_key(|a| std::cmp::Reverse(a.0.time));
        both.truncate(self.cfg.attestations_per_feed);
        for (s, r) in both {
            cache.push(s);
            raws.push(r);
        }
        for id in self.open_window_ids(Some(feed)) {
            self.evaluate(&id, &mut fx);
        }
        self.finish(fx)
    }

    pub fn on_broadcast(&mut self, txid: Txid, result: std::result::Result<(), BroadcastError>) -> Vec<Effect> {
        let mut fx = Effects::default();
        let now = self.s.now;
        let retry = now + self.cfg.retry_secs;
        for w in self.s.watches.values_mut() {
            let Some(r) = w.responses.iter_mut().find(|r| r.txid == txid) else { continue };
            self.dirty.touch(&w.id);
            let details = json!({"txid": txid.to_string(), "claim": r.claim.to_string()});
            match &result {
                Ok(()) => {
                    if r.status == ResponseStatus::Sent {
                        r.status = ResponseStatus::Mempool;
                    }
                    fx.alert(Severity::Medium, rule::RESPONSE_BROADCAST, Some(&w.id), format!("response {txid} is in the mempool"), details);
                }
                Err(BroadcastError::NonFinal(_)) => r.status = ResponseStatus::Held,
                Err(BroadcastError::Conflict(m)) => {
                    // The claim's UTXO or our fee input is spent; the spending
                    // transaction will say by what.
                    r.status = ResponseStatus::Failed;
                    r.retry_at = retry;
                    fx.alert(Severity::Medium, rule::BROADCAST_FAILED, Some(&w.id), format!("response {txid} conflicts: {m}"), details);
                    fx.effects.push(Effect::WakeAt(retry));
                }
                Err(BroadcastError::MinRelayFee(m) | BroadcastError::Other(m)) => {
                    r.status = ResponseStatus::Failed;
                    r.retry_at = retry;
                    fx.alert(Severity::High, rule::BROADCAST_FAILED, Some(&w.id), format!("response {txid} was refused: {m}"), details);
                    fx.effects.push(Effect::WakeAt(retry));
                }
            }
        }
        self.finish(fx)
    }

    /// Retry what failed, and re-evaluate open windows. `now` is the engine's only clock.
    pub fn tick(&mut self, now: u64) -> Vec<Effect> {
        let mut fx = Effects::default();
        self.s.now = now;
        let mut next: Option<u64> = None;
        for w in self.s.watches.values_mut() {
            for r in w.responses.iter_mut().filter(|r| r.status == ResponseStatus::Failed) {
                if r.retry_at <= now {
                    self.dirty.touch(&w.id);
                    r.status = ResponseStatus::Sent;
                    fx.effects.push(Effect::Broadcast { watch: w.id.clone(), tx: r.tx.clone() });
                } else {
                    next = Some(next.map_or(r.retry_at, |n| n.min(r.retry_at)));
                }
            }
        }
        for id in self.open_window_ids(None) {
            self.evaluate(&id, &mut fx);
        }
        for w in self.s.watches.values() {
            if let Some(t) = w.build_retry_at {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        fx.effects.extend(next.map(Effect::WakeAt));
        self.finish(fx)
    }

    // -----------------------------------------------------------------------
    // Tracking
    // -----------------------------------------------------------------------

    fn watch_tx(&mut self, id: &str, tx: &Transaction, txid: Txid, seen: Seen, fx: &mut Effects) -> Result<()> {
        let w = &self.s.watches[id];
        match w.pos.phase {
            Phase::Ended => return Ok(()),
            Phase::Discovering => return self.discover(id, tx, txid, seen, fx),
            _ => {}
        }
        // The transaction that made the current position: seen again, or confirming.
        if w.pos.outpoint.is_some_and(|o| o.txid == txid) {
            if let (Some(height), None) = (seen.height(), w.pos.height) {
                self.dirty.touch(id);
                let w = self.s.watches.get_mut(id).expect("watch");
                w.pos.height = Some(height);
                for t in w.history.iter_mut().filter(|t| t.txid == txid) {
                    t.height = Some(height);
                }
                for r in w.responses.iter_mut().filter(|r| r.txid == txid) {
                    r.status = ResponseStatus::Confirmed;
                    fx.alert(Severity::Info, rule::RESPONSE_CONFIRMED, Some(id), format!("response {txid} confirmed at {height}"), json!({"txid": txid.to_string(), "height": height}));
                }
            }
            return Ok(());
        }
        // An earlier transition's transaction, seen again: at most it confirms.
        if let Some(k) = w.history.iter().position(|t| t.txid == txid) {
            if let (Some(height), None) = (seen.height(), w.history[k].height) {
                self.dirty.touch(id);
                self.s.watches.get_mut(id).expect("watch").history[k].height = Some(height);
            }
            return Ok(());
        }
        // A conflict with an unconfirmed transition: undo it, then classify this one.
        let spends = |op: OutPoint| tx.input.iter().any(|i| i.previous_output == op);
        if let Some(k) = w.history.iter().rposition(|t| t.height.is_none() && t.txid != txid && t.from.outpoint.is_some_and(spends)) {
            self.dirty.touch(id);
            let w = self.s.watches.get_mut(id).expect("watch");
            let undone: Vec<Txid> = w.history[k..].iter().map(|t| t.txid).collect();
            w.pos = w.history[k].from.clone();
            w.history.truncate(k);
            fx.alert(Severity::Medium, rule::CHAIN_REORG, Some(id), format!("{txid} replaces {undone:?}"), json!({"txid": txid.to_string()}));
        }
        let w = &self.s.watches[id];
        if w.pos.outpoint.is_some_and(spends) {
            let from = w.pos.clone();
            let next = self.classify(id, tx, txid, fx)?;
            return self.transition(id, from, next, tx, txid, seen, fx);
        }
        // A claim that pays this watch's fee address wakes it, even when the claim spends no
        // UTXO the watch knows: it was registered without one, or lost the contract through a
        // transition that didn't announce. Only a verified window announcement opens it. A
        // discovered watch shares its fee address with every contract its open watch found,
        // so for it the open watch decides which contract a payment is for.
        let pays_fee = w.fee_script.as_ref().is_some_and(|s| tx.output.iter().any(|o| o.script_pubkey == *s));
        if pays_fee && w.discovered_by.is_none() && self.wake_by_fee(id, tx, txid, seen, fx)? {
            return Ok(());
        }
        let w = &self.s.watches[id];
        if w.pos.phase == Phase::Unlocated {
            let found = tx.output.iter().enumerate().find_map(|(vout, o)| {
                w.pos.tracked.iter().find(|(_, s)| **s == o.script_pubkey).map(|(t, _)| (vout as u32, t.clone()))
            });
            if let Some((vout, t)) = found {
                let state = tracked_state(self.ext(&w.ext)?, &t, &w.current_instance());
                self.dirty.touch(id);
                let w = self.s.watches.get_mut(id).expect("watch");
                w.pos.phase = Phase::Tracking;
                w.pos.utxo_type = Some(t.clone());
                w.pos.outpoint = Some(OutPoint { txid, vout });
                w.pos.height = seen.height();
                w.pos.state = state;
                fx.alert(Severity::Info, rule::WATCH_LOCATED, Some(id), format!("located at {txid}:{vout} ({t})"), json!({"outpoint": format!("{txid}:{vout}"), "utxo_type": t}));
            }
        }
        Ok(())
    }

    /// Open `id`'s window on a claim that pays its fee address, if the claim's announcement
    /// verifies. True if it did.
    fn wake_by_fee(&mut self, id: &str, tx: &Transaction, txid: Txid, seen: Seen, fx: &mut Effects) -> Result<bool> {
        let next = self.classify(id, tx, txid, fx)?;
        if !matches!(next, Next::WindowOpen { .. }) {
            return Ok(false);
        }
        let w = &self.s.watches[id];
        // The input running the contract's program spent its last UTXO. Recorded as the
        // position this left, a conflicting spend of it rolls the window back.
        let spent = tx
            .input
            .iter()
            .find(|i| simplicity_program_leaf(i).is_some_and(|l| w.program_leaves.contains(&l)))
            .map(|i| i.previous_output);
        let mut from = w.pos.clone();
        if from.outpoint != spent {
            from.outpoint = spent;
            from.height = None;
        }
        self.transition(id, from, next, tx, txid, seen, fx)?;
        Ok(true)
    }

    /// An open watch's part in a transaction. A claim that pays its fee address and
    /// announces its contract's terms starts a watch for that contract, named after the
    /// contract's program leaf, once the announced terms derive the claimed output's
    /// address. The terms are otherwise untrusted: a claim that announces false ones derives
    /// another address and is ignored. A contract discovered before keeps its watch.
    fn discover(&mut self, open_id: &str, tx: &Transaction, txid: Txid, seen: Seen, fx: &mut Effects) -> Result<()> {
        let open = &self.s.watches[open_id];
        let Some(fee) = open.fee_script.clone() else { return Ok(()) };
        if !tx.output.iter().any(|o| o.script_pubkey == fee) {
            return Ok(());
        }
        // A transaction a discovered watch already has: seen again, or confirming.
        let theirs = self.s.watches.values().filter(|w| w.discovered_by.as_deref() == Some(open_id)).any(|w| {
            w.pos.outpoint.is_some_and(|o| o.txid == txid) || w.history.iter().any(|t| t.txid == txid)
        });
        if theirs {
            return Ok(());
        }
        let ext_id = open.ext.clone();
        let ext = self.ext(&ext_id)?;
        let template = ext.template.clone();
        // Each window announcement, with the instance its claim announces. The open watch's
        // own field, the fee script's hash, overrides an announced one.
        let mut candidates = Vec::new();
        for (at, ann) in Announcement::find(tx) {
            let Some(Entry::Window(c)) = ext.by_tag(ann.tag) else { continue };
            let mut instance = ext.announced_instance(tx, ann.vout);
            instance.extend(open.instance.clone());
            let leaf = self.deriver.program_leaf(ext, &c.utxo_type, &instance);
            candidates.push((at, ann, instance, leaf));
        }
        let unwatchable = |at: usize, why: String, fx: &mut Effects| {
            fx.alert_once(
                Severity::High,
                rule::ANNOUNCE_MISMATCH,
                Some(open_id),
                &format!("{txid}:{at}"),
                format!("{txid}:{at} pays this open watch's fee address, but names no contract it can watch: {why}"),
                json!({"txid": txid.to_string(), "output": at}),
            );
        };
        for (at, ann, instance, leaf) in candidates {
            let leaf = match leaf {
                Ok(leaf) => leaf,
                Err(e) => {
                    unwatchable(at, format!("{e:#}"), fx);
                    continue;
                }
            };
            let id = format!("{open_id}/{}", hex::encode(&leaf[..6]));
            match self.s.watches.get(&id).map(|w| w.pos.phase) {
                // A new contract with the terms of one that ended.
                Some(Phase::Ended) => self.unwatch(&id),
                // A contract this watch discovered before, and lost track of.
                Some(_) => {
                    self.wake_by_fee(&id, tx, txid, seen, fx)?;
                    continue;
                }
                None => {}
            }
            let req = WatchRequest {
                id: id.clone(),
                ext: ext_id.clone(),
                instance,
                utxo: None,
                fee_script: Some(fee.clone()),
                label: Some(format!("discovered from {txid}")),
            };
            let mut found = Effects::default();
            let woke = self.register(req, Some(open_id.to_string()), &mut found).and_then(|()| self.wake_by_fee(&id, tx, txid, seen, &mut found));
            match woke {
                Ok(true) => {
                    let w = &self.s.watches[&id];
                    fx.alert(
                        Severity::Info,
                        rule::WATCH_DISCOVERED,
                        Some(&id),
                        format!("{open_id} discovered a {template} contract from its claim {txid}"),
                        json!({"open_watch": open_id, "txid": txid.to_string(), "instance": w.instance}),
                    );
                    fx.effects.extend(found.effects);
                    fx.once.extend(found.once);
                }
                // Terms that don't derive the claimed output: another template, or false ones.
                Ok(false) => {
                    self.unwatch(&id);
                    unwatchable(at, format!("its announced terms don't derive output {}'s address", ann.vout), fx);
                }
                Err(e) => {
                    self.unwatch(&id);
                    unwatchable(at, format!("{e:#}"), fx);
                }
            }
        }
        Ok(())
    }

    fn classify(&self, id: &str, tx: &Transaction, txid: Txid, fx: &mut Effects) -> Result<Next> {
        let w = &self.s.watches[id];
        let ext = self.ext(&w.ext)?;
        let instance = w.current_instance();
        // a, b: a verified announcement.
        for (at, ann) in Announcement::find(tx) {
            let Some(entry) = ext.by_tag(ann.tag) else { continue };
            let (utxo_type, announced) = match entry {
                Entry::Track(f) => (&f.utxo_type, f.announced.as_ref()),
                Entry::Window(c) => (&c.utxo_type, c.announced.as_ref()),
            };
            let layout = &announced.expect("by_tag finds announcing entries").layout;
            let mismatch = |why: String, fx: &mut Effects| {
                fx.alert_once(Severity::High, rule::ANNOUNCE_MISMATCH, Some(id), &format!("{txid}:{at}"), format!("announcement in {txid}:{at} ignored: {why}"), json!({"txid": txid.to_string(), "output": at, "tag": ann.tag}));
            };
            let Some(state) = layout.decode(&ann.body) else {
                mismatch(format!("{} bytes do not fit tag {}'s layout", ann.body.len(), ann.tag), fx);
                continue;
            };
            let Some(out) = tx.output.get(ann.vout as usize) else {
                mismatch(format!("it names output {}, which doesn't exist", ann.vout), fx);
                continue;
            };
            let (instance_updates, derived_with) = match entry {
                Entry::Track(f) => {
                    let mut o = w.pos.instance_updates.clone();
                    o.extend(resolve_all(&f.instance_updates, &instance, &state)?);
                    let mut i = w.instance.clone();
                    i.extend(o.clone());
                    (o, i)
                }
                Entry::Window(_) => (w.pos.instance_updates.clone(), instance.clone()),
            };
            let expect = self.deriver.derive(ext, utxo_type, &derived_with, &state)?;
            if expect != out.script_pubkey {
                mismatch(format!("output {} is not at the {utxo_type} address its values derive", ann.vout), fx);
                continue;
            }
            return Ok(match entry {
                Entry::Window(_) => Next::WindowOpen { utxo_type: utxo_type.clone(), vout: ann.vout.into(), state },
                Entry::Track(_) => Next::Tracking {
                    utxo_type: utxo_type.clone(),
                    vout: ann.vout.into(),
                    state,
                    instance_updates,
                    source: StateSource::Announcement,
                },
            });
        }
        // c: an output at a tracked address, with the state known.
        for (vout, o) in tx.output.iter().enumerate() {
            if let Some((t, _)) = w.pos.tracked.iter().find(|(_, s)| **s == o.script_pubkey) {
                return Ok(Next::Tracking {
                    utxo_type: t.clone(),
                    vout: vout as u32,
                    state: tracked_state(ext, t, &instance),
                    instance_updates: w.pos.instance_updates.clone(),
                    source: StateSource::Instance,
                });
            }
        }
        // d (a plugin's recover_state) comes with the plugin host.
        Ok(Next::Ended)
    }

    /// Move the watch to `next`, recording `from` as the position `tx` left: the watch's
    /// own, or for a claim found by its fee payment, the UTXO it spent.
    #[allow(clippy::too_many_arguments)]
    fn transition(&mut self, id: &str, from: Position, next: Next, tx: &Transaction, txid: Txid, seen: Seen, fx: &mut Effects) -> Result<()> {
        let w = self.s.watches[id].clone();
        let ext = self.ext(&w.ext)?;
        let old_op = from.outpoint;
        let mut pos = from.clone();
        let mut evaluate = false;
        match next {
            Next::WindowOpen { utxo_type, vout, state } => {
                let c = ext.window(&utxo_type).expect("a window tag names a window");
                let fee_outpoint = w.fee_script.as_ref().and_then(|s| {
                    tx.output.iter().position(|o| o.script_pubkey == *s).map(|v| OutPoint { txid, vout: v as u32 })
                });
                if c.fee_output.is_some() && w.fee_script.is_some() && fee_outpoint.is_none() {
                    fx.alert(Severity::High, rule::FEE_OUTPUT_MISSING, Some(id), format!("claim {txid} doesn't pay this watch's fee address"), json!({"txid": txid.to_string()}));
                }
                fx.alert(
                    Severity::High,
                    rule::WINDOW_OPENED,
                    Some(id),
                    format!("{utxo_type} at {txid}:{vout}, announcing {state:?}"),
                    json!({"outpoint": format!("{txid}:{vout}"), "utxo_type": utxo_type, "state": state, "seen": seen}),
                );
                pos = Position {
                    phase: Phase::WindowOpen,
                    utxo_type: Some(utxo_type),
                    outpoint: Some(OutPoint { txid, vout }),
                    height: seen.height(),
                    state,
                    state_source: StateSource::Announcement,
                    instance_updates: from.instance_updates.clone(),
                    fee_outpoint,
                    tracked: from.tracked.clone(),
                };
                evaluate = true;
            }
            Next::Tracking { utxo_type, vout, state, instance_updates, source } => {
                let tracked =
                    if instance_updates == from.instance_updates { from.tracked.clone() } else { self.derive_tracked(ext, &with(&w.instance, &instance_updates))? };
                let ours = w.responses.iter().any(|r| r.txid == txid);
                let message = match (from.phase, ours) {
                    (Phase::WindowOpen, true) => format!("our response {txid} returned the contract to {utxo_type}"),
                    (Phase::WindowOpen, false) => format!("{txid}, not ours, returned the contract to {utxo_type}"),
                    _ => format!("{utxo_type} moved to {txid}:{vout}"),
                };
                fx.alert(Severity::Info, rule::STATE_TRACKED, Some(id), message, json!({"outpoint": format!("{txid}:{vout}"), "utxo_type": utxo_type, "state": state}));
                pos = Position {
                    phase: Phase::Tracking,
                    utxo_type: Some(utxo_type),
                    outpoint: Some(OutPoint { txid, vout }),
                    height: seen.height(),
                    state,
                    state_source: source,
                    instance_updates,
                    fee_outpoint: None,
                    tracked,
                };
            }
            Next::Ended => {
                let severity = if from.phase == Phase::WindowOpen { Severity::Critical } else { Severity::Info };
                fx.alert(
                    severity,
                    rule::WATCH_ENDED,
                    Some(id),
                    format!("{txid} moved the contract into no type this watch tracks"),
                    json!({"txid": txid.to_string(), "spent": old_op.map(|o| o.to_string()), "from": from.utxo_type}),
                );
                pos.phase = Phase::Ended;
                pos.outpoint = None;
            }
        }
        let now = match seen {
            Seen::Block { time, .. } => time,
            Seen::Mempool => self.s.now,
        };
        self.dirty.touch(id);
        let w = self.s.watches.get_mut(id).expect("watch");
        w.history.push(Transition { txid, height: seen.height(), from });
        // Responses to the claim that just resolved are no longer needed.
        for r in w.responses.iter_mut().filter(|r| Some(r.claim) == old_op && r.txid != txid) {
            if matches!(r.status, ResponseStatus::Held | ResponseStatus::Failed) {
                r.status = ResponseStatus::Dropped;
            }
        }
        for r in w.responses.iter_mut().filter(|r| r.txid == txid) {
            r.status = if seen.height().is_some() { ResponseStatus::Confirmed } else { ResponseStatus::Mempool };
        }
        w.build_retry_at = None;
        w.pos = pos;
        if evaluate {
            w.windows_seen.push(now);
            let recent = w.windows_seen.iter().filter(|t| **t + DAY > now).count();
            if recent > self.cfg.max_windows_per_day {
                fx.alert(Severity::Medium, rule::WINDOW_REPEATED, Some(id), format!("{recent} windows opened in a day"), json!({"count": recent}));
            }
            self.evaluate(id, fx);
        }
        Ok(())
    }

    fn derive_tracked(&self, ext: &WatchExtension, instance: &Fields) -> Result<BTreeMap<String, Script>> {
        ext.track
            .iter()
            .map(|f| {
                let state = tracked_state(ext, &f.utxo_type, instance);
                let s = self.deriver.derive(ext, &f.utxo_type, instance, &state).with_context(|| format!("address of {}", f.utxo_type))?;
                Ok((f.utxo_type.clone(), s))
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Deciding and responding
    // -----------------------------------------------------------------------

    fn open_window_ids(&self, feed: Option<&str>) -> Vec<WatchId> {
        self.s
            .watches
            .values()
            .filter(|w| w.pos.phase == Phase::WindowOpen)
            .filter(|w| {
                feed.is_none_or(|feed| {
                    let c = self.exts.get(&w.ext).and_then(|e| e.window(w.pos.utxo_type.as_deref()?));
                    c.is_some_and(|c| c.oracle.feed == feed)
                })
            })
            .map(|w| w.id.clone())
            .collect()
    }

    fn deadline_alert(&self, id: &str, tip: &Tip, fx: &mut Effects) {
        let w = &self.s.watches[id];
        let (Some(h), Some(op)) = (w.pos.height, w.pos.outpoint) else { return };
        let Ok(ext) = self.ext(&w.ext) else { return };
        let Some(c) = w.pos.utxo_type.as_deref().and_then(|t| ext.window(t)) else { return };
        let Ok(blocks) = c.deadline_blocks.resolve_u64(&w.current_instance(), &w.pos.state) else { return };
        let rem = h as i64 + blocks as i64 - tip.height as i64;
        let live = w.live_response(op);
        fx.alert_once(
            deadline_severity(rem),
            rule::DEADLINE,
            Some(id),
            &format!("{op}|{rem}"),
            format!(
                "{rem} block(s) until the claimant can finalise (claim confirmed at {h}){}",
                if live { "; our response is out" } else { "" }
            ),
            json!({"blocks_remaining": rem, "claim_height": h, "finalise_height": h as i64 + blocks as i64, "tip": tip.height, "response_out": live}),
        );
    }

    fn evaluate(&mut self, id: &str, fx: &mut Effects) {
        if let Err(e) = self.try_evaluate(id, fx) {
            fx.alert(Severity::High, rule::BUILD_FAILED, Some(id), format!("{e:#}"), json!({}));
        }
    }

    fn try_evaluate(&mut self, id: &str, fx: &mut Effects) -> Result<()> {
        let now = self.s.now;
        let w = self.s.watches[id].clone();
        let (Some(op), Some(utxo_type)) = (w.pos.outpoint, w.pos.utxo_type.as_deref()) else { return Ok(()) };
        if w.pos.phase != Phase::WindowOpen || w.live_response(op) {
            return Ok(());
        }
        if w.build_retry_at.is_some_and(|t| t > now) {
            return Ok(());
        }
        let ext = self.ext(&w.ext)?;
        let c = ext.window(utxo_type).ok_or_else(|| anyhow!("{utxo_type} is not a window state"))?;
        let instance = w.current_instance();
        let state = &w.pos.state;

        // 1. The newest usable attestation: verified, public, certified under the watch's root
        // key, newer than the claim, not too far in the future, and not already rejected for
        // this claim.
        let Some((st, chain)) = self.pick_attestation(id, &w, c, &instance, op, fx)? else { return Ok(()) };
        let sid = st.id();

        // A held response for this attestation goes out once it can.
        if let Some(i) = w.responses.iter().position(|r| r.claim == op && r.attestation == sid && r.status == ResponseStatus::Held) {
            if self.can_broadcast(&w.responses[i].tx, &w) {
                self.dirty.touch(id);
                let w = self.s.watches.get_mut(id).expect("watch");
                w.responses[i].status = ResponseStatus::Sent;
                fx.effects.push(Effect::Broadcast { watch: id.to_string(), tx: w.responses[i].tx.clone() });
            }
            return Ok(());
        }

        // 2. The policy.
        let verdict = match &c.plugin {
            None => PolicyVerdict::Abstain,
            Some(_) => {
                let ctx = PolicyContext { ext, window: c, instance: &instance, state, attestation: &st, now };
                self.policy.decide(&ctx).unwrap_or_else(|e| {
                    fx.alert(Severity::High, "plugin-error", Some(id), format!("decide: {e:#}"), json!({}));
                    PolicyVerdict::Abstain
                })
            }
        };

        // 3. Build and dry-run.
        let mut params = resolve_all(&c.respond.params, &instance, state)?;
        params.extend(attestation_params(&c.oracle.prefix, &st, &chain)?);
        let mut build_instance = instance.clone();
        build_instance.extend(resolve_all(&c.respond.instance_updates, &instance, state)?);
        let req = ResponseRequest {
            ext,
            action: &c.respond.action,
            instance: &build_instance,
            params: &params,
            claim: op,
            fee_input: w.pos.fee_outpoint,
            fee_rate: &self.cfg.fee_rate,
        };
        let built = self.builder.build(&req);
        let may_veto = c.plugin_may_veto;
        let action = c.respond.action.clone();
        let details = json!({"attestation": sid, "value": st.value, "time": st.time, "chain": chain.describe(), "claim": op.to_string()});

        // 4, 5. Read the covenant's verdict, and reconcile the plugin's with it: the
        // covenant wins unless the extension lets the plugin veto.
        self.dirty.touch(id);
        let w = self.s.watches.get_mut(id).expect("watch");
        match built {
            Err(BuildError::Rejected { input, detail }) => {
                if self.s.rejected.entry(op.to_string()).or_default().insert(sid.clone()) {
                    self.dirty.rejected.push((op.to_string(), sid.clone()));
                }
                for r in w.responses.iter_mut().filter(|r| r.claim == op && r.status == ResponseStatus::Held) {
                    r.status = ResponseStatus::Dropped;
                }
                fx.alert_once(
                    Severity::High,
                    rule::CLAIM_UPHELD,
                    Some(id),
                    &format!("{op}|{sid}"),
                    format!(
                        "the covenant rejected {action} with the newest usable attestation ({} at {}), so the claim stands",
                        st.value, st.time
                    ),
                    json!({"input": input, "detail": detail, "attestation": details}),
                );
                if verdict == PolicyVerdict::Respond {
                    fx.alert(Severity::Medium, "policy-disagreement", Some(id), "the plugin would respond; the covenant rejects it".into(), details);
                }
            }
            Err(e) => {
                w.build_retry_at = Some(now + self.cfg.retry_secs);
                fx.alert_once(Severity::High, rule::BUILD_FAILED, Some(id), &format!("{op}|{sid}|{e}"), format!("{action} could not be built: {e}"), details);
                fx.effects.push(Effect::WakeAt(now + self.cfg.retry_secs));
            }
            Ok(built) => {
                if let PolicyVerdict::Honest(reason) = &verdict {
                    fx.alert(
                        Severity::High,
                        "policy-disagreement",
                        Some(id),
                        format!("the plugin says the claim is honest ({reason}); the covenant accepts {action}"),
                        details.clone(),
                    );
                    if may_veto {
                        return Ok(());
                    }
                }
                w.build_retry_at = None;
                for r in w.responses.iter_mut().filter(|r| r.claim == op && r.status == ResponseStatus::Held) {
                    r.status = ResponseStatus::Dropped;
                }
                let txid = built.tx.txid();
                let w = self.s.watches[id].clone();
                let ready = self.can_broadcast(&built.tx, &w);
                self.dirty.touch(id);
                let w = self.s.watches.get_mut(id).expect("watch");
                w.responses.push(Response {
                    txid,
                    tx: built.tx.clone(),
                    claim: op,
                    attestation: sid,
                    status: if ready { ResponseStatus::Sent } else { ResponseStatus::Held },
                    retry_at: 0,
                });
                let (rule, what) = if ready { (rule::RESPONSE_BUILT, "built") } else { (rule::RESPONSE_HELD, "built and held until it can be mined") };
                fx.alert(Severity::Medium, rule, Some(id), format!("{action} {txid} {what}"), details);
                if ready {
                    fx.effects.push(Effect::Broadcast { watch: id.to_string(), tx: built.tx });
                }
            }
        }
        Ok(())
    }

    fn pick_attestation(
        &self,
        id: &str,
        w: &Watch,
        c: &Window,
        instance: &Fields,
        op: OutPoint,
        fx: &mut Effects,
    ) -> Result<Option<(Attestation, Chain)>> {
        let state = &w.pos.state;
        let root = parse_key(&c.oracle.root_key.resolve(instance, state)?).context("oracle.root_key")?;
        let newer_than = c.oracle.newer_than.as_ref().map(|v| v.resolve_u64(instance, state)).transpose()?;
        let max_future = c.oracle.max_future_seconds.resolve_u64(instance, state)?;
        let horizon = self.s.now + max_future + self.cfg.clock_skew_tolerance_secs;
        let rejected = self.s.rejected.get(&op.to_string());
        let mut uncertified = None;
        for st in self.verified.get(&c.oracle.feed).into_iter().flatten() {
            let time = u64::from(st.time);
            if time > horizon {
                continue;
            }
            if newer_than.is_some_and(|n| time <= n) {
                break;
            }
            // One tied to another use by its nonce isn't for this contract.
            if !st.is_public() {
                continue;
            }
            if rejected.is_some_and(|r| r.contains(&st.id())) {
                // The newest usable attestation was rejected: the claim stands until a newer
                // one arrives. An older one is never used instead: the newest attestation is
                // the best evidence of the price, and an older one must not contradict it.
                return Ok(None);
            }
            match self.certs.get(&c.oracle.feed).and_then(|cs| cs.chain(&root, &st.key, &c.oracle.feed, st.time)) {
                Some(chain) => return Ok(Some((st.clone(), chain))),
                None => {
                    uncertified.get_or_insert(st);
                }
            }
        }
        if let Some(u) = uncertified {
            let key = hex::encode(u.key.serialize());
            fx.alert_once(
                Severity::High,
                rule::CERT_MISSING,
                Some(id),
                &format!("{key}|{}", u.time),
                format!("the newest {} attestation (at {}) has no certificate chain under the watch's root key for {key}", c.oracle.feed, u.time),
                json!({"feed": c.oracle.feed, "oracle_key": key, "attestation_time": u.time}),
            );
        }
        Ok(None)
    }

    /// Whether a built response can be mined now: its lock time has passed, and its parent
    /// has confirmed unless the config allows otherwise.
    fn can_broadcast(&self, tx: &Transaction, w: &Watch) -> bool {
        (w.pos.height.is_some() || self.cfg.allow_unconfirmed_parent) && is_final(tx, self.s.tip.as_ref())
    }

    fn finish(&mut self, mut fx: Effects) -> Vec<Effect> {
        for (key, a) in fx.once {
            if self.s.alerted.insert(key.clone()) {
                self.dirty.alerted.push(key);
                fx.effects.push(Effect::Alert(a));
            }
        }
        fx.effects
    }
}

/// A tracked state's state params, from the instance: each announced param takes the
/// instance field that the type's `instance_updates` map writes it to, or the field of
/// its own name. Params left out take their manifest defaults.
fn tracked_state(ext: &WatchExtension, utxo_type: &str, instance: &Fields) -> Fields {
    let Some(f) = ext.track.iter().find(|f| f.utxo_type == utxo_type) else { return Fields::new() };
    let Some(a) = &f.announced else { return Fields::new() };
    a.layout
        .fields
        .iter()
        .filter_map(|(name, _)| {
            let field = f
                .instance_updates
                .iter()
                .find(|(_, v)| v.state_param() == Some(name.as_str()))
                .map(|(k, _)| k.as_str())
                .unwrap_or(name);
            instance.get(field).map(|v| (name.clone(), v.clone()))
        })
        .collect()
}

fn with(instance: &Fields, instance_updates: &Fields) -> Fields {
    let mut f = instance.clone();
    f.extend(instance_updates.clone());
    f
}


/// The seconds to spare in a window of `blocks` blocks: `(blocks − 1) × 60 − lock-time
/// wait − confirmation − poll interval`. The response must be mined before the claimant
/// can finalise, `blocks − 1` block intervals after the claim confirms. From that it loses
/// up to a poll interval before noticing the claim, a block waiting for the chain's median
/// time to pass the response's lock time, and a block to confirm.
pub fn window_budget_secs(blocks: u64, poll_secs: u64) -> i64 {
    (blocks as i64 - 1) * BLOCK_SECS - LOCKTIME_WAIT_SECS - CONFIRM_SECS - poll_secs as i64
}

/// The running deadline alert's severity: info with three or more blocks left, high with
/// two, critical with one or none.
pub fn deadline_severity(blocks_remaining: i64) -> Severity {
    match blocks_remaining {
        r if r >= 3 => Severity::Info,
        2 => Severity::High,
        _ => Severity::Critical,
    }
}

/// Whether `tx` can be mined in the block after `tip` (BIP 65 and 113).
pub fn is_final(tx: &Transaction, tip: Option<&Tip>) -> bool {
    let lock = tx.lock_time.to_consensus_u32();
    if lock == 0 || tx.input.iter().all(|i| i.sequence.to_consensus_u32() == u32::MAX) {
        return true;
    }
    match tip {
        None => false,
        Some(t) if lock < LOCKTIME_THRESHOLD => lock <= t.height,
        Some(t) => (lock as u64) < t.mediantime,
    }
}
