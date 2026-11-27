//! The daemon's host: everything around the engine that does IO. Each round it polls a
//! [`Chain`] and the oracle feeds and passes what it finds to the engine: the tip, the
//! transactions the engine's [`TxFilter`](watchtower_core::TxFilter) asks for, and new
//! attestations. After every engine call it commits the call's changes and effects to the
//! store, then delivers the effects, so a crash between the two repeats a delivery but
//! never loses one.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};
use elements::{BlockHash, Txid};
use watchtower_core::{Effect, Engine, ExtensionId, Fields, Utxo, WatchRequest};
use watchtower_oracle::OracleSource;
use watchtower_store::Store;

use crate::alerts::{now_rfc3339, Alerts};
use crate::chain::{Chain, TxInfo};
use crate::config::{parse_outpoint, Config, Instance};

/// One oracle feed: where its attestations come from, and when to ask next.
pub struct Feed {
    pub feed: String,
    pub source: Box<dyn OracleSource>,
    pub poll_secs: u64,
    next: u64,
    last_error: Option<String>,
}

impl Feed {
    pub fn new(feed: String, source: Box<dyn OracleSource>, poll_secs: u64) -> Feed {
        Feed { feed, source, poll_secs, next: 0, last_error: None }
    }
}

pub struct Host<C: Chain> {
    pub engine: Engine,
    pub store: Box<dyn Store>,
    pub chain: C,
    pub alerts: Alerts,
    pub feeds: Vec<Feed>,
    /// Each transaction reported to the engine, with the height it was reported at.
    reported: HashMap<Txid, Option<u32>>,
    /// Recent tips, for noticing a reorg.
    recent: BTreeMap<u32, BlockHash>,
    /// The earliest `WakeAt` not yet passed.
    pub wake: Option<u64>,
}

/// Recent tips kept for finding a fork.
const RECENT: usize = 64;

pub fn log(msg: impl std::fmt::Display) {
    eprintln!("{} {msg}", now_rfc3339());
}

impl<C: Chain> Host<C> {
    /// `engine` is new, or restored from what `store` loaded.
    pub fn new(engine: Engine, store: Box<dyn Store>, chain: C, alerts: Alerts, feeds: Vec<Feed>) -> Host<C> {
        let mut recent = BTreeMap::new();
        if let Some(tip) = engine.snapshot().tip {
            recent.insert(tip.height, tip.hash);
        }
        Host { engine, store, chain, alerts, feeds, reported: HashMap::new(), recent, wake: None }
    }

    /// On start: persist what `restore` changed, deliver what the last run committed but
    /// didn't deliver, tick, and register the configured watches.
    pub fn start(&mut self, cfg: &Config, exts: &HashMap<String, ExtensionId>, now: u64) -> Result<()> {
        self.commit(&[])?;
        self.deliver()?;
        let fx = self.engine.tick(now);
        self.handle(fx)?;
        self.register(cfg, exts)
    }

    /// The config file, not the store, says what to watch: register each watch the store
    /// doesn't have, again if its extension changed, and unwatch the ones the config no
    /// longer lists.
    pub fn register(&mut self, cfg: &Config, exts: &HashMap<String, ExtensionId>) -> Result<()> {
        let listed: BTreeSet<&str> = cfg.watches.iter().map(|w| w.id.as_str()).collect();
        // A watch an open watch discovered stays as long as its open watch is listed.
        let gone: Vec<String> = self
            .engine
            .watches()
            .filter(|w| !listed.contains(w.discovered_by.as_deref().unwrap_or(&w.id)))
            .map(|w| w.id.clone())
            .collect();
        for id in gone {
            log(format!("unwatching {id}: the config no longer lists it"));
            self.engine.unwatch(&id);
            self.commit(&[])?;
        }
        for w in &cfg.watches {
            let ext = exts.get(&w.id).with_context(|| format!("watch {}: extension not loaded", w.id))?.clone();
            match self.engine.watch_state(&w.id) {
                Some(have) if have.ext == ext => continue,
                Some(_) => {
                    log(format!("watch {}: its extension changed, so registering it again", w.id));
                    self.engine.unwatch(&w.id);
                }
                None => log(format!("registering watch {}", w.id)),
            }
            let instance = match &w.instance {
                Some(path) => Instance::load(&cfg.resolve(path))?.fields,
                None => Fields::new(),
            };
            let utxo = match &w.outpoint {
                None => None,
                Some(text) => {
                    let outpoint = parse_outpoint(text)?;
                    let info = self.chain.tx(&outpoint.txid)?.with_context(|| format!("watch {}: {} not found", w.id, outpoint.txid))?;
                    let out = info.tx.output.get(outpoint.vout as usize).with_context(|| format!("watch {}: no output {text}", w.id))?;
                    Some(Utxo { outpoint, script_pubkey: out.script_pubkey.clone(), height: info.seen.height() })
                }
            };
            let fee_script = w.fee_address.as_deref().map(|a| cfg.fee_script(a)).transpose()?;
            let req = WatchRequest { id: w.id.clone(), ext, instance, utxo, fee_script, label: None };
            let fx = self.engine.watch(req).with_context(|| format!("watch {}", w.id))?;
            self.handle(fx)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Persisting and delivering
    // -----------------------------------------------------------------------

    /// Persist an engine call, then deliver what it asked for.
    pub fn handle(&mut self, fx: Vec<Effect>) -> Result<()> {
        self.commit(&fx)?;
        self.deliver()
    }

    /// The engine's changes and `fx`, in one transaction.
    pub fn commit(&mut self, fx: &[Effect]) -> Result<()> {
        for e in fx {
            if let Effect::WakeAt(t) = e {
                self.wake = Some(self.wake.map_or(*t, |w| w.min(*t)));
            }
        }
        let changes = self.engine.take_changes();
        self.store.commit(&changes, fx).context("cannot commit to the store")
    }

    /// Deliver the outbox in order, until it's empty. A broadcast's result goes back to the
    /// engine, whose effects join the outbox.
    pub fn deliver(&mut self) -> Result<()> {
        loop {
            let pending = self.store.pending()?;
            if pending.is_empty() {
                return Ok(());
            }
            for p in pending {
                match p.effect {
                    Effect::Broadcast { watch, tx } => {
                        let txid = tx.txid();
                        let result = self.chain.broadcast(&tx);
                        match &result {
                            Ok(()) => log(format!("{watch}: broadcast {txid}")),
                            Err(e) => log(format!("{watch}: broadcast {txid} failed: {e:?}")),
                        }
                        self.store.delivered(p.seq)?;
                        let fx = self.engine.on_broadcast(txid, result);
                        self.commit(&fx)?;
                    }
                    Effect::Alert(a) => {
                        self.alerts.emit(&a);
                        self.store.delivered(p.seq)?;
                    }
                    Effect::FetchHistory { feed, from, to } => {
                        self.store.delivered(p.seq)?;
                        self.fetch_history(&feed, from, to)?;
                    }
                    Effect::WakeAt(_) => self.store.delivered(p.seq)?,
                }
            }
        }
    }

    fn fetch_history(&mut self, feed: &str, from: u64, to: u64) -> Result<()> {
        let Some(f) = self.feeds.iter().find(|f| f.feed == feed && f.source.has_history()) else {
            log(format!("{feed}: the engine asked for attestations from {from} to {to}, but the feed has no history"));
            return Ok(());
        };
        let raws = match f.source.history(from, to) {
            Ok(raws) => raws,
            Err(e) => {
                log(format!("{feed}: history: {e:#}"));
                return Ok(());
            }
        };
        for raw in raws {
            let fx = self.engine.on_attestation(feed, raw);
            self.handle(fx)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Polling
    // -----------------------------------------------------------------------

    /// One round: the tip, the transactions the engine is interested in, the oracles, and
    /// a tick. Chain and oracle errors are logged and retried next round; a store error
    /// stops the host.
    pub fn poll(&mut self, now: u64) -> Result<()> {
        if let Err(e) = self.poll_tip() {
            if e.is::<StoreError>() {
                return Err(e);
            }
            log(format!("tip: {e:#}"));
        }
        self.poll_interest()?;
        self.poll_feeds(now)?;
        if self.wake.is_some_and(|w| w <= now) {
            self.wake = None;
        }
        let fx = self.engine.tick(now);
        self.handle(fx)
    }

    fn poll_tip(&mut self) -> Result<()> {
        let tip = self.chain.tip()?;
        if self.recent.get(&tip.height) == Some(&tip.hash) {
            return Ok(());
        }
        // A block we saw is gone: find the highest one still on the chain.
        let stale = match self.recent.iter().next_back() {
            Some((&h, hash)) => h > tip.height || self.chain.block_hash(h)? != *hash,
            None => false,
        };
        if stale {
            let mut fork = None;
            for (&h, hash) in self.recent.iter().rev() {
                if h <= tip.height && self.chain.block_hash(h)? == *hash {
                    fork = Some(h);
                    break;
                }
            }
            let fork = fork.unwrap_or_else(|| self.recent.keys().next().map_or(tip.height, |h| h.saturating_sub(1)));
            log(format!("reorg: back to {fork}"));
            self.recent.retain(|&h, _| h <= fork);
            // Report everything again, from the chain as it is now.
            self.reported.clear();
            let fx = self.engine.on_reorg(fork);
            self.handle(fx).map_err(StoreError)?;
        }
        self.recent.insert(tip.height, tip.hash);
        while self.recent.len() > RECENT {
            self.recent.pop_first();
        }
        let fx = self.engine.on_tip(tip);
        self.handle(fx).map_err(StoreError)?;
        Ok(())
    }

    /// Spends of the watched outpoints, the transactions that made them confirming, and
    /// transactions touching the fee addresses and the addresses of unlocated watches.
    fn poll_interest(&mut self) -> Result<()> {
        let interest = self.engine.tx_filter();
        for op in &interest.outpoints {
            if !matches!(self.reported.get(&op.txid), Some(Some(_))) {
                match self.chain.tx(&op.txid) {
                    Ok(Some(info)) if info.seen.height().is_some() => self.report(info)?,
                    Ok(_) => {}
                    Err(e) => log(format!("{}: {e:#}", op.txid)),
                }
            }
            match self.chain.spender(op) {
                Ok(Some((txid, height))) => self.report_if_new(txid, height)?,
                Ok(None) => {}
                Err(e) => log(format!("spender of {}:{}: {e:#}", op.txid, op.vout)),
            }
        }
        for script in &interest.scripts {
            match self.chain.script_txs(script) {
                Ok(txs) => {
                    for (txid, height) in txs {
                        self.report_if_new(txid, height)?;
                    }
                }
                Err(e) => log(format!("transactions of {}: {e:#}", hex::encode(script.as_bytes()))),
            }
        }
        Ok(())
    }

    /// Report a transaction unless it was reported already, at the same height.
    fn report_if_new(&mut self, txid: Txid, height: Option<u32>) -> Result<()> {
        match self.reported.get(&txid) {
            Some(h) if *h == height || (h.is_some() && height.is_none()) => Ok(()),
            _ => match self.chain.tx(&txid) {
                Ok(Some(info)) => self.report(info),
                Ok(None) => Ok(()),
                Err(e) => {
                    log(format!("{txid}: {e:#}"));
                    Ok(())
                }
            },
        }
    }

    fn report(&mut self, info: TxInfo) -> Result<()> {
        let txid = info.tx.txid();
        self.reported.insert(txid, info.seen.height());
        let fx = self.engine.on_tx(&info.tx, info.seen);
        self.handle(fx)
    }

    fn poll_feeds(&mut self, now: u64) -> Result<()> {
        for i in 0..self.feeds.len() {
            let f = &mut self.feeds[i];
            if now < f.next {
                continue;
            }
            f.next = now + f.poll_secs;
            let raws = match f.source.latest() {
                Ok(raws) => {
                    f.last_error = None;
                    raws
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if f.last_error.as_ref() != Some(&msg) {
                        log(format!("oracle {}: {msg}", f.feed));
                    }
                    f.last_error = Some(msg);
                    continue;
                }
            };
            let feed = f.feed.clone();
            for raw in raws {
                let fx = self.engine.on_attestation(&feed, raw);
                self.handle(fx)?;
            }
        }
        Ok(())
    }
}

/// A store failure inside a step that otherwise only logs chain errors.
#[derive(Debug)]
struct StoreError(anyhow::Error);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for StoreError {}
