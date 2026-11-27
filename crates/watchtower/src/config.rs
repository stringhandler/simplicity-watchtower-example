//! The daemon's configuration file. `check` reads the network, the
//! store, the oracle providers and the watches; `run` also needs the fee wallet, and reads
//! the chain, alert and limit settings, which have defaults.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use elements::{Address, AddressParams, Script};
use serde::Deserialize;
use watchtower_core::EngineConfig;
use watchtower_oracle::provider::ProviderConfig;
use watchtower_store::StoreUrl;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `liquid` or `liquidtestnet`.
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_poll")]
    pub poll_secs: u64,
    /// Where the engine's state lives: `sqlite://<path>`, relative to this file unless
    /// absolute, or `postgres://…`.
    #[serde(default = "default_store")]
    pub store: String,
    /// Alerts, one JSON line each, appended.
    #[serde(default = "default_alert_file")]
    pub alert_file: PathBuf,
    /// Each alert is also POSTed here as JSON, when set.
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub chain: ChainConfig,
    /// The fee wallet, which funds responses. `run` needs it.
    #[serde(default)]
    pub wallet: Option<WalletConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub oracles: Vec<ProviderConfig>,
    #[serde(default)]
    pub watches: Vec<WatchConfig>,
    /// The config file's directory, which relative paths resolve against.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

/// Where `run` finds transactions and broadcasts its own. Esplora only, so far.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainConfig {
    /// Default: Blockstream's Esplora for the network.
    #[serde(default)]
    pub esplora_url: Option<String>,
}

/// The fee wallet: a tx-manifest-wallet wallet file. It signs responses and pays their
/// fees, preferring the fee output a claim paid the watchtower.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletConfig {
    pub path: PathBuf,
    /// The tx-manifest-wallet config to bind it with. Default: the `config.json` beside the
    /// wallet, then the wallet library's default.
    #[serde(default)]
    pub config: Option<PathBuf>,
    /// The wallet's sync cache, and each response build's log.
    #[serde(default = "default_wallet_data")]
    pub data_dir: PathBuf,
    /// Responses' fee rate in sat/vB. A lending cancel is 2 to 3 kvB.
    #[serde(default = "default_fee_rate")]
    pub fee_rate: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// More windows than this in a day raise `window-repeated`.
    #[serde(default = "default_max_windows")]
    pub max_windows_per_day: usize,
    #[serde(default = "default_clock_skew")]
    pub clock_skew_tolerance_secs: u64,
    /// Respond before the claim confirms.
    #[serde(default)]
    pub allow_unconfirmed_parent: bool,
    /// Wait before retrying a failed build or broadcast.
    #[serde(default = "default_retry")]
    pub retry_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        toml::from_str("").expect("every limit has a default")
    }
}

/// One registered contract instance, or an open watch.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    pub id: String,
    /// The watch extension, `<manifest>.watch.json`.
    pub extension: PathBuf,
    /// The instance file the wallet wrote when the contract was created. Without one the
    /// watch is open: it watches every contract that pays `fee_address`, learning each
    /// one's terms from its first claim, which announces them. That needs an extension
    /// with instance announcements, and a `fee_address`.
    #[serde(default)]
    pub instance: Option<PathBuf>,
    /// The live UTXO, `txid:vout`, if known.
    #[serde(default)]
    pub outpoint: Option<String>,
    /// The address this contract pays the watchtower's fee to whenever a claim opens a
    /// window. Its script's SHA-256 must equal the instance's `WATCHTOWER_SCRIPT_HASH`. A
    /// claim that pays it opens the window, so with it `outpoint` can be left out. Give each
    /// registered watch its own: the address is how a claim finds its watch. An open watch's
    /// address is the one its contracts all pay, so publish it.
    #[serde(default)]
    pub fee_address: Option<String>,
}

fn default_network() -> String {
    "liquidtestnet".into()
}

fn default_poll() -> u64 {
    5
}

fn default_store() -> String {
    "sqlite://state.db".into()
}

fn default_alert_file() -> PathBuf {
    "alerts.jsonl".into()
}

fn default_wallet_data() -> PathBuf {
    "wallet-data".into()
}

fn default_fee_rate() -> String {
    "0.2".into()
}

fn default_max_windows() -> usize {
    3
}

fn default_clock_skew() -> u64 {
    60
}

fn default_retry() -> u64 {
    30
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("cannot parse config {}", path.display()))?;
        cfg.base_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        cfg.address_params()?;
        cfg.store_url()?;
        Ok(cfg)
    }

    pub fn store_url(&self) -> Result<StoreUrl> {
        StoreUrl::parse(&self.store, &self.base_dir)
    }

    pub fn resolve(&self, p: &Path) -> PathBuf {
        self.base_dir.join(p)
    }

    pub fn address_params(&self) -> Result<&'static AddressParams> {
        match self.network.as_str() {
            "liquid" => Ok(&AddressParams::LIQUID),
            "liquidtestnet" => Ok(&AddressParams::LIQUID_TESTNET),
            other => bail!("network {other:?} is not liquid or liquidtestnet"),
        }
    }

    pub fn esplora_url(&self) -> String {
        match &self.chain.esplora_url {
            Some(url) => url.clone(),
            None if self.network == "liquid" => "https://blockstream.info/liquid/api".into(),
            None => "https://blockstream.info/liquidtestnet/api".into(),
        }
    }

    pub fn engine_config(&self) -> EngineConfig {
        EngineConfig {
            fee_rate: self.wallet.as_ref().map_or_else(default_fee_rate, |w| w.fee_rate.clone()),
            poll_secs: self.poll_secs,
            clock_skew_tolerance_secs: self.limits.clock_skew_tolerance_secs,
            max_windows_per_day: self.limits.max_windows_per_day,
            allow_unconfirmed_parent: self.limits.allow_unconfirmed_parent,
            retry_secs: self.limits.retry_secs,
            ..EngineConfig::default()
        }
    }

    /// A fee address's script, which must be on this network.
    pub fn fee_script(&self, addr: &str) -> Result<Script> {
        let a = Address::from_str(addr).map_err(|e| anyhow!("{addr:?}: {e}"))?;
        if a.params != self.address_params()? {
            bail!("{addr} is not a {} address", self.network);
        }
        Ok(a.script_pubkey())
    }
}

/// The SHA-256 of `addr`'s scriptPubKey, in hex: what a contract's `*_SCRIPT_HASH` param
/// holds, such as `WATCHTOWER_SCRIPT_HASH`. Confidential and unconfidential forms of an
/// address have the same script, so the same hash.
pub fn script_hash(addr: &str) -> Result<String> {
    use elements::hashes::{sha256, Hash};
    let a = Address::from_str(addr).map_err(|e| anyhow!("{addr:?}: {e}"))?;
    Ok(hex::encode(sha256::Hash::hash(a.script_pubkey().as_bytes()).to_byte_array()))
}

/// `txid:vout`.
pub fn parse_outpoint(s: &str) -> Result<elements::OutPoint> {
    let (txid, vout) = s.rsplit_once(':').ok_or_else(|| anyhow!("outpoint {s:?} is not txid:vout"))?;
    Ok(elements::OutPoint { txid: txid.parse().with_context(|| format!("outpoint {s:?}"))?, vout: vout.parse()? })
}

/// An instance file's fields and template (the wallet's `InstanceFile`, read without it).
pub struct Instance {
    pub template: String,
    pub fields: std::collections::BTreeMap<String, String>,
}

impl Instance {
    pub fn load(path: &Path) -> Result<Instance> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read instance {}", path.display()))?;
        let v: serde_json::Value = serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
        let inst = v.get("instance").with_context(|| format!("{} has no `instance` section", path.display()))?;
        let template = inst["template"].as_str().with_context(|| format!("{}: no instance.template", path.display()))?;
        let fields = inst["fields"].as_object().with_context(|| format!("{}: no instance.fields", path.display()))?;
        let fields = fields
            .iter()
            .map(|(k, v)| {
                let v = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k.clone(), v)
            })
            .collect();
        Ok(Instance { template: template.into(), fields })
    }
}
