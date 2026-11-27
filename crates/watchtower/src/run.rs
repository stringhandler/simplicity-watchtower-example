//! `watchtower run`: the host on Esplora, the wallet library's deriver and builder, and
//! the configured store.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use watchtower_core::{Engine, NoPlugins, WatchExtension};
use watchtower_txmanifest::{ElementsNetwork, TxManifestBuilder, TxManifestDeriver};

use crate::alerts::Alerts;
use crate::chain::{prevout, Esplora};
use crate::config::Config;
use crate::host::{log, Feed, Host};

pub fn run(cfg: &Config) -> Result<()> {
    let wallet = cfg.wallet.as_ref().context("run needs a [wallet] section: the fee wallet that funds responses")?;
    let network = match cfg.network.as_str() {
        "liquid" => ElementsNetwork::Liquid,
        "liquidtestnet" => ElementsNetwork::LiquidTestnet,
        other => bail!("network {other:?} is not liquid or liquidtestnet"),
    };
    let esplora = cfg.esplora_url();
    let url = cfg.store_url()?;
    let mut store = url.open()?;
    log(format!("store {url}, chain {esplora}"));

    let deriver = TxManifestDeriver::new(network);
    let prevouts = Esplora::new(&esplora);
    let builder = TxManifestBuilder {
        wallet: cfg.resolve(&wallet.path),
        wallet_config: wallet.config.as_ref().map(|p| cfg.resolve(p)),
        data_dir: cfg.resolve(&wallet.data_dir),
        prevout: Box::new(move |op| prevout(&prevouts, op)),
    };
    let mut engine = match store.load()? {
        Some(snapshot) => {
            log(format!("restoring {} watch(es) at height {:?}", snapshot.watches.len(), snapshot.tip.as_ref().map(|t| t.height)));
            Engine::restore(cfg.engine_config(), snapshot, Box::new(deriver), Box::new(builder), Box::new(NoPlugins))?
        }
        None => Engine::new(cfg.engine_config(), Box::new(deriver), Box::new(builder), Box::new(NoPlugins)),
    };

    let mut exts = HashMap::new();
    for w in &cfg.watches {
        let ext = WatchExtension::load(cfg.resolve(&w.extension)).with_context(|| format!("watch {}", w.id))?;
        exts.insert(w.id.clone(), engine.load_extension(ext));
    }
    let mut feeds = Vec::new();
    for o in &cfg.oracles {
        let certs = o.certificates(&cfg.base_dir);
        for (p, e) in certs.load_errors() {
            log(format!("oracle {}: certificate {}: {e}", o.feed, p.display()));
        }
        engine.set_certificates(&o.feed, certs);
        let source = o.source(&cfg.base_dir).with_context(|| format!("oracle {}", o.feed))?;
        feeds.push(Feed::new(o.feed.clone(), source, o.poll_secs));
    }

    let alerts = Alerts::new(Some(cfg.resolve(&cfg.alert_file)), &cfg.webhook_url);
    let mut host = Host::new(engine, store, Esplora::new(&esplora), alerts, feeds);
    host.start(cfg, &exts, now())?;
    log(format!("watching {} contract(s); polling every {}s", cfg.watches.len(), cfg.poll_secs));
    loop {
        let now = now();
        host.poll(now)?;
        let next = host.wake.map_or(now + cfg.poll_secs, |w| w.min(now + cfg.poll_secs));
        std::thread::sleep(Duration::from_secs(next.saturating_sub(now).max(1)));
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
