//! `watchtower check`: everything that can be checked before watching. For each watch: its
//! extension loads and its manifest matches the pin; the manifest's template has the
//! extension's types and actions; the instance is of that template and has the values the
//! extension reads; each window leaves enough slack to respond in; and the fee address is
//! the one the instance commits to. For each oracle: its latest attestations verify, and a
//! certificate chain under each watch's root key covers them. It reads the chain not at all; it
//! fetches each provider's latest attestations.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use elements::hashes::{sha256, Hash};
use watchtower_core::engine::{window_budget_secs, BLOCK_SECS};
use watchtower_core::extension::Window;
use watchtower_core::{Fields, WatchExtension};
use elements::secp256k1_zkp::XOnlyPublicKey;
use watchtower_oracle::attestation::parse_key;
use watchtower_oracle::Attestation;

use crate::config::{Config, Instance};

/// Collects the report's lines and counts the failures.
#[derive(Default)]
pub struct Report {
    pub lines: Vec<String>,
    pub failures: usize,
}

impl Report {
    fn ok(&mut self, what: impl Display) {
        self.lines.push(format!("  ok    {what}"));
    }
    fn warn(&mut self, what: impl Display) {
        self.lines.push(format!("  warn  {what}"));
    }
    fn fail(&mut self, what: impl Display) {
        self.failures += 1;
        self.lines.push(format!("  FAIL  {what}"));
    }
    fn head(&mut self, what: impl Display) {
        self.lines.push(what.to_string());
    }
}

/// A watch that loaded: what the oracle checks need from it.
struct Loaded {
    id: String,
    /// Each window's feed and root key.
    feeds: Vec<(String, XOnlyPublicKey)>,
}

pub fn check(cfg: &Config, now: u64) -> Report {
    let mut r = Report::default();
    if let Ok(store) = cfg.store_url() {
        r.head(format!("store {store} (opened by `run`)"));
    }
    let mut loaded = Vec::new();
    for w in &cfg.watches {
        r.head(format!("watch {}", w.id));
        if let Some(l) = check_watch(cfg, w, &mut r) {
            loaded.push(l);
        }
    }
    for o in &cfg.oracles {
        r.head(format!("oracle {} ({:?})", o.feed, o.kind));
        let certs = o.certificates(&cfg.base_dir);
        for (p, e) in certs.load_errors() {
            r.fail(format!("certificate {}: {e}", p.display()));
        }
        let raws = match o.source(&cfg.base_dir).and_then(|s| s.latest()) {
            Ok(raws) if raws.is_empty() => {
                r.fail("no attestations");
                continue;
            }
            Ok(raws) => raws,
            Err(e) => {
                r.fail(format!("fetch: {e:#}"));
                continue;
            }
        };
        let watchers: Vec<(&str, &XOnlyPublicKey)> = loaded
            .iter()
            .flat_map(|l| l.feeds.iter().filter(|(f, _)| *f == o.feed).map(|(_, k)| (l.id.as_str(), k)))
            .collect();
        let mut certified: BTreeMap<&str, bool> = watchers.iter().map(|(id, _)| (*id, false)).collect();
        for raw in raws.iter().take(5) {
            let st = match Attestation::verify(raw) {
                Ok(st) => st,
                Err(e) => {
                    r.fail(format!("attestation refused: {e:#}"));
                    continue;
                }
            };
            if st.feed != o.feed {
                r.fail(format!("an attestation for feed {} from the {} provider", st.feed, o.feed));
                continue;
            }
            let time = u64::from(st.time);
            let age = match now.checked_sub(time) {
                Some(behind) => format!("{behind}s ago"),
                None => format!("{}s ahead of this clock", time - now),
            };
            let public = if st.is_public() { "public" } else { "tied to one use by its nonce" };
            let mut line = format!("{} {} at {} ({age}, {public}): signed by {}", st.feed, st.value, st.time, hex::encode(st.key.serialize()));
            for (id, root) in &watchers {
                let chain = certs.chain(root, &st.key, &st.feed, st.time).filter(|_| st.is_public());
                match &chain {
                    Some(c) => line += &format!("; certified for {id} by {}", c.describe()),
                    None => line += &format!("; NOT certified for {id}"),
                }
                *certified.get_mut(id).expect("listed") |= chain.is_some();
            }
            r.ok(line);
        }
        for (id, root) in &watchers {
            match certs.newest_expiry(root, &o.feed).map(u64::from) {
                Some(t) if t <= now => r.fail(format!("{id}: every certificate chain under its root key expired by {t}")),
                Some(t) => r.ok(format!("{id}: certificates valid until {t} ({} days)", (t - now) / 86_400)),
                None => r.fail(format!("{id}: no certificate chain verifies under root key {}", hex::encode(root.serialize()))),
            }
        }
        for (id, ok) in certified {
            if !ok {
                r.fail(format!("{id}: none of the latest attestations is public and certified under its root key, so it can't respond"));
            }
        }
    }
    r
}

fn check_watch(cfg: &Config, w: &crate::config::WatchConfig, r: &mut Report) -> Option<Loaded> {
    let ext = match WatchExtension::load(cfg.resolve(&w.extension)) {
        Ok(ext) => ext,
        Err(e) => {
            r.fail(format!("extension: {e:#}"));
            return None;
        }
    };
    r.ok(format!(
        "extension {}: manifest pinned at {}",
        ext.path.display(),
        hex::encode(ext.manifest_sha256)
    ));
    match manifest_names(&ext) {
        Ok(()) => r.ok(format!("template {} has the extension's types and actions", ext.template)),
        Err(e) => r.fail(format!("manifest: {e:#}")),
    }
    let Some(instance_path) = &w.instance else {
        check_open(cfg, w, &ext, r);
        return None;
    };
    let instance = match Instance::load(&cfg.resolve(instance_path)) {
        Ok(i) if i.template != ext.template => {
            r.fail(format!("instance is of template {}, the extension of {}", i.template, ext.template));
            return None;
        }
        Ok(i) => i,
        Err(e) => {
            r.fail(format!("instance: {e:#}"));
            return None;
        }
    };
    if let Some(op) = &w.outpoint {
        if elements::OutPoint::from_str(op).is_err() {
            r.fail(format!("outpoint {op:?} is not txid:vout"));
        }
    }
    let mut feeds = Vec::new();
    for c in &ext.windows {
        if let Some(cold) = check_window(cfg, w, c, &instance.fields, r) {
            feeds.push((c.oracle.feed.clone(), cold));
        }
    }
    Some(Loaded { id: w.id.clone(), feeds })
}

fn check_window(
    cfg: &Config,
    w: &crate::config::WatchConfig,
    c: &Window,
    instance: &Fields,
    r: &mut Report,
) -> Option<XOnlyPublicKey> {
    let none = Fields::new();
    let what = format!("window {}", c.utxo_type);
    match c.deadline_blocks.resolve_u64(instance, &none) {
        Ok(blocks) => {
            let budget = window_budget_secs(blocks, cfg.poll_secs);
            if budget < 2 * BLOCK_SECS {
                r.warn(format!("{what}: {blocks} blocks at poll_secs {} leave {budget}s of slack, under two blocks", cfg.poll_secs));
            } else {
                r.ok(format!("{what}: {blocks} blocks to respond, {budget}s of slack"));
            }
        }
        Err(e) => r.fail(format!("{what}: deadline_blocks: {e:#}")),
    }
    if let Err(e) = c.oracle.max_future_seconds.resolve_u64(instance, &none) {
        r.fail(format!("{what}: max_future_seconds: {e:#}"));
    }
    if !cfg.oracles.iter().any(|o| o.feed == c.oracle.feed) {
        r.fail(format!("{what}: no [[oracles]] entry serves feed {}", c.oracle.feed));
    }
    match &c.fee_output {
        Some(f) => match (f.script_hash.resolve(instance, &none), &w.fee_address) {
            (Err(e), _) => r.fail(format!("{what}: fee_output: {e:#}")),
            (Ok(_), None) => r.warn(format!("{what}: no fee_address, so the watch can only find claims by scanning the chain")),
            (Ok(want), Some(addr)) => match fee_script_hash(cfg, addr) {
                Ok(got) if want.trim_start_matches("0x").eq_ignore_ascii_case(&got) => {
                    r.ok(format!("{what}: fee_address {addr} is the one the instance commits to"))
                }
                Ok(got) => r.fail(format!("{what}: fee_address hashes to {got}, but the instance commits to {want}")),
                Err(e) => r.fail(format!("{what}: fee_address: {e:#}")),
            },
        },
        None => r.warn(format!("{what}: no fee output, so this contract can't be watched by syncing a wallet")),
    }
    match c.oracle.root_key.resolve(instance, &none).map_err(|e| anyhow!("{e:#}")).and_then(|k| parse_key(&k)) {
        Ok(key) => {
            r.ok(format!("{what}: only {} attestations certified under root key {} count", c.oracle.feed, hex::encode(key.serialize())));
            Some(key)
        }
        Err(e) => {
            r.fail(format!("{what}: root_key: {e:#}"));
            None
        }
    }
}

/// An open watch: no instance, so it must be able to learn every instance field it needs
/// from a claim's instance announcements, and it needs a fee address to be paid at. Its
/// contracts' root keys are their own, so the oracle checks have none to check against.
fn check_open(cfg: &Config, w: &crate::config::WatchConfig, ext: &WatchExtension, r: &mut Report) {
    match &w.fee_address {
        Some(addr) => match cfg.fee_script(addr) {
            Ok(_) => r.ok(format!("open: every {} contract that pays {addr} is watched, from its first claim", ext.template)),
            Err(e) => r.fail(format!("fee_address: {e:#}")),
        },
        None => r.fail("open (no instance), but no fee_address: a claim's payment to it is how an open watch finds a contract"),
    }
    let fee_field = ext.fee_script_hash().and_then(|v| v.instance_field());
    let announced: BTreeSet<&str> = ext
        .instance_announcements
        .iter()
        .flat_map(|a| a.layout.fields.iter().map(|(n, _)| n.as_str()))
        .chain(fee_field)
        .collect();
    match instance_fields_needed(ext) {
        Ok(needed) => {
            let missing: Vec<&String> = needed.iter().filter(|f| !announced.contains(f.as_str())).collect();
            if missing.is_empty() {
                r.ok(format!("a claim announces every instance field the watch needs ({})", needed.len()));
            } else {
                r.fail(format!(
                    "open, but no instance announcement carries {}, which the contract's addresses or its response need",
                    missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                ));
            }
        }
        Err(e) => r.fail(format!("manifest: {e:#}")),
    }
    for c in &ext.windows {
        if !cfg.oracles.iter().any(|o| o.feed == c.oracle.feed) {
            r.fail(format!("window {}: no [[oracles]] entry serves feed {}", c.utxo_type, c.oracle.feed));
        }
    }
}

/// The instance fields a watch needs: the ones its types' programs compile in, the ones
/// the response action reads, and the ones the extension's windows read.
fn instance_fields_needed(ext: &WatchExtension) -> Result<BTreeSet<String>> {
    let text = std::fs::read_to_string(&ext.manifest)?;
    let m: serde_json::Value = serde_json::from_str(&text).context("the manifest is not JSON")?;
    let mut needed = BTreeSet::new();
    for t in ext.utxo_types() {
        let ty = &m["utxo_types"][t];
        let declared = ty["params"].as_object();
        for field in ty["script"]["compile_params"].as_object().into_iter().flatten().filter_map(|(_, v)| v.as_str()) {
            // A closed-scope type's param is a state param, or defaults to an instance field.
            match declared.and_then(|d| d.get(field)) {
                Some(p) => needed.extend(p["default"].as_str().and_then(|d| d.strip_prefix("instance.")).map(String::from)),
                None => {
                    needed.insert(field.to_string());
                }
            }
        }
    }
    for c in &ext.windows {
        let action = &m["contract_templates"][&ext.template]["actions"][&c.respond.action];
        instance_refs(action, &mut needed);
        let values = c.respond.params.values().chain(c.respond.instance_updates.values());
        let values = values.chain([&c.oracle.root_key, &c.oracle.max_future_seconds, &c.deadline_blocks]);
        needed.extend(values.filter_map(|v| v.instance_field()).map(String::from));
    }
    Ok(needed)
}

/// Every `instance.X` a manifest fragment mentions.
fn instance_refs(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::String(s) => {
            for word in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
                if let Some(field) = word.strip_prefix("instance.").filter(|f| !f.is_empty()) {
                    out.insert(field.to_string());
                }
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|x| instance_refs(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| instance_refs(x, out)),
        _ => {}
    }
}

/// Spec 6.4 step 1: the template exists, with the extension's types and actions.
fn manifest_names(ext: &WatchExtension) -> Result<()> {
    let text = std::fs::read_to_string(&ext.manifest)?;
    let m: serde_json::Value = serde_json::from_str(&text).context("the manifest is not JSON")?;
    let template = m["contract_templates"]
        .get(&ext.template)
        .with_context(|| format!("no contract template {}", ext.template))?;
    for t in ext.utxo_types() {
        m["utxo_types"].get(t).with_context(|| format!("no utxo_type {t}"))?;
    }
    for c in &ext.windows {
        template["actions"]
            .get(&c.respond.action)
            .with_context(|| format!("template {} has no action {}", ext.template, c.respond.action))?;
    }
    Ok(())
}

fn fee_script_hash(cfg: &Config, addr: &str) -> Result<String> {
    Ok(hex::encode(sha256::Hash::hash(cfg.fee_script(addr)?.as_bytes()).to_byte_array()))
}

