//! The engine's [`AddressDeriver`] and [`ResponseBuilder`], implemented on the txmanifest
//! wallet library. Addresses come from the library's own site resolution
//! ([`UtxoDeriver`]), and a response is built and dry-run by its headless `run`, so the
//! covenant, not this crate, decides whether a response is justified.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use anyhow::{anyhow, Context, Result};
use elements::encode::deserialize;
use elements::{OutPoint, Script, Transaction, TxOut};
use tx_manifest_lib::context::ResolvedInput;
use tx_manifest_lib::instance::{InstanceData, InstanceFile};
use tx_manifest_lib::lifecycle::{run_headless, DryRunFailed, DryRunOutcome, HeadlessUtxo, UtxoDeriver};
use tx_manifest_lib::target::Target;
use watchtower_announce::FieldType;
use watchtower_core::engine::{BuildError, BuiltResponse, AddressDeriver, ResponseBuilder, ResponseRequest};
use watchtower_core::{ExtensionId, Fields, WatchExtension};

pub use lwk_wollet::ElementsNetwork;

fn map(f: &Fields) -> HashMap<String, String> {
    f.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

// ---------------------------------------------------------------------------
// Deriving
// ---------------------------------------------------------------------------

/// Addresses and program leaves, through the wallet library. Each extension's manifest is
/// loaded, and its programs checked against their pins, once.
pub struct TxManifestDeriver {
    network: ElementsNetwork,
    loaded: RefCell<HashMap<ExtensionId, Rc<UtxoDeriver>>>,
}

impl TxManifestDeriver {
    pub fn new(network: ElementsNetwork) -> TxManifestDeriver {
        TxManifestDeriver { network, loaded: RefCell::default() }
    }

    fn for_ext(&self, ext: &WatchExtension) -> Result<Rc<UtxoDeriver>> {
        if let Some(d) = self.loaded.borrow().get(&ext.id) {
            return Ok(d.clone());
        }
        let d = Rc::new(quiet(|| UtxoDeriver::load(&ext.manifest, &ext.template, self.network)).0?);
        self.loaded.borrow_mut().insert(ext.id.clone(), d.clone());
        Ok(d)
    }
}

impl AddressDeriver for TxManifestDeriver {
    fn derive(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields, state: &Fields) -> Result<Script> {
        let d = self.for_ext(ext)?;
        Ok(quiet(|| d.derive(utxo_type, &map(instance), &map(state))).0?.script_pubkey.into())
    }

    /// The program doesn't depend on the state params, but a closed-scope type needs every
    /// param without a default bound, so each announced one gets a placeholder of its type.
    fn program_leaf(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields) -> Result<[u8; 32]> {
        let announced = ext
            .track
            .iter()
            .filter(|f| f.utxo_type == utxo_type)
            .map(|f| &f.announced)
            .chain(ext.windows.iter().filter(|c| c.utxo_type == utxo_type).map(|c| &c.announced))
            .flatten()
            .next();
        let state = announced
            .map(|a| a.layout.fields.iter().map(|(name, ty)| (name.clone(), placeholder(*ty))).collect())
            .unwrap_or_default();
        let d = self.for_ext(ext)?;
        Ok(quiet(|| d.derive(utxo_type, &map(instance), &state)).0?.program_leaf)
    }
}

fn placeholder(ty: FieldType) -> String {
    match ty {
        FieldType::Bytes32 => "00".repeat(32),
        _ => "0".into(),
    }
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

/// Builds a response with the wallet library's headless `run`, from the watchtower's fee
/// wallet, and reads the covenant's verdict from its execution dry run.
pub struct TxManifestBuilder {
    /// The fee wallet: a tx-manifest-wallet wallet file.
    pub wallet: PathBuf,
    /// The wallet library's config to bind it with; `None` for the one beside the wallet,
    /// or the library's default.
    pub wallet_config: Option<PathBuf>,
    /// The wallet's sync cache, and the logs and scratch files of each build.
    pub data_dir: PathBuf,
    /// The output an outpoint names, from the chain: what the claim's UTXO and the fee
    /// input hold. Both are explicit outputs.
    pub prevout: Box<dyn Fn(OutPoint) -> Result<TxOut>>,
}

impl TxManifestBuilder {
    fn target(&self) -> Result<Target> {
        use tx_manifest_lib::config;
        let path = match &self.wallet_config {
            Some(p) => p.clone(),
            None => config::config_beside(&self.wallet).unwrap_or_else(config::default_path),
        };
        let loaded = config::load_from(&path)?;
        let wallet = tx_manifest_lib::wallet::load_wallet(&self.wallet)?;
        Target::bind(loaded, Some((&self.wallet, &wallet)), None)
    }

    fn sync(&self, target: &Target) -> Result<()> {
        let wallet = tx_manifest_lib::wallet::load_wallet(&self.wallet)?;
        std::fs::create_dir_all(&self.data_dir)?;
        let cfg = &target.config;
        let (res, _) = quiet(|| tx_manifest_lib::wallet::sync(&wallet, cfg.backend_kind(), cfg.backend_url(), &self.data_dir));
        res.map(|_| ())
    }

    /// One build. With `pin_fee`, the action's wallet L-BTC input spends the fee output the
    /// claim paid this watchtower, so the claimant funds the response; without, the wallet
    /// chooses.
    fn attempt(&self, req: &ResponseRequest<'_>, target: &Target, pin_fee: bool) -> Result<BuiltResponse, BuildError> {
        let other = |e: anyhow::Error| BuildError::Other(format!("{e:#}"));
        let window = req
            .ext
            .windows
            .iter()
            .find(|c| c.respond.action == req.action)
            .ok_or_else(|| BuildError::Other(format!("no window responds with {}", req.action)))?;
        let (amount_sat, asset) = explicit(&(self.prevout)(req.claim).map_err(other)?).map_err(other)?;
        let utxos = vec![HeadlessUtxo {
            utxo_type: window.utxo_type.clone(),
            txid: req.claim.txid.to_string(),
            vout: req.claim.vout,
            amount_sat,
            asset,
        }];

        // The instance as the engine has it (announced values applied), as a file.
        let mut file = InstanceFile {
            instance: Some(InstanceData { template: req.ext.template.clone(), fields: req.instance.clone() }),
            provided_inputs: HashMap::new(),
        };
        if let (true, Some(op)) = (pin_fee, req.fee_input) {
            if let Some(id) = wallet_lbtc_input(&req.ext.manifest, &req.ext.template, req.action).map_err(other)? {
                let (amount_sat, asset) = explicit(&(self.prevout)(op).map_err(other)?).map_err(other)?;
                let input = ResolvedInput {
                    id: id.clone(),
                    txid: op.txid.to_string(),
                    vout: op.vout,
                    amount_sat,
                    asset,
                    issuance_entropy: None,
                };
                file.provided_inputs.insert(id, input);
            }
        }
        let runs = self.data_dir.join("runs");
        std::fs::create_dir_all(&runs).map_err(|e| other(e.into()))?;
        let stamp = format!("{}-{}", req.claim.txid, std::process::id()) + &nanos();
        let instance_path = runs.join(format!("{stamp}.instance.json"));
        file.write(&instance_path).map_err(other)?;

        let mut params = map(req.params);
        params.insert("fee_rate".into(), req.fee_rate.to_string());
        let (res, log) = quiet(|| {
            run_headless(
                &req.ext.manifest,
                req.action,
                target,
                Some(&instance_path),
                &self.wallet,
                &self.data_dir,
                &utxos,
                &params,
            )
        });
        let log_path = runs.join(format!("{stamp}.log"));
        let _ = std::fs::write(&log_path, &log);
        match res {
            Ok(r) => {
                let bytes = hex::decode(r.tx_hex.trim()).map_err(|e| other(e.into()))?;
                let tx: Transaction = deserialize(&bytes).map_err(|e| other(anyhow!("built transaction: {e}")))?;
                Ok(BuiltResponse { tx })
            }
            Err(e) => Err(classify(&e, &log_path)),
        }
    }
}

impl ResponseBuilder for TxManifestBuilder {
    fn build(&self, req: &ResponseRequest<'_>) -> Result<BuiltResponse, BuildError> {
        let target = self.target().map_err(|e| BuildError::Other(format!("fee wallet: {e:#}")))?;
        self.sync(&target).map_err(|e| BuildError::Other(format!("fee wallet sync: {e:#}")))?;
        match self.attempt(req, &target, true) {
            // The covenant's verdict stands. Anything else may be the pinned fee input, so
            // try once more with the wallet's own choice.
            Err(e) if req.fee_input.is_some() && !matches!(e, BuildError::Rejected { .. }) => self.attempt(req, &target, false),
            r => r,
        }
    }
}

/// The covenant's refusal is a verdict; anything else is not.
fn classify(e: &anyhow::Error, log: &Path) -> BuildError {
    if let Some(failed) = e.downcast_ref::<DryRunFailed>() {
        if let Some(d) = failed.rejected() {
            let detail = match &d.outcome {
                DryRunOutcome::Rejected(m) => m.clone(),
                other => format!("{other:?}"),
            };
            return BuildError::Rejected { input: d.input, detail: format!("{} ({}): {detail}", d.input_id, d.utxo_type) };
        }
    }
    let msg = format!("{e:#} (log: {})", log.display());
    let lower = msg.to_ascii_lowercase();
    if lower.contains("budget") {
        BuildError::Budget(msg)
    } else if lower.contains("insufficient") || lower.contains("not enough") {
        BuildError::Funds(msg)
    } else {
        BuildError::Other(msg)
    }
}

/// An explicit output's amount and asset id (hex).
fn explicit(out: &TxOut) -> Result<(u64, String)> {
    let amount = out.value.explicit().ok_or_else(|| anyhow!("the output's amount is confidential"))?;
    let asset = out.asset.explicit().ok_or_else(|| anyhow!("the output's asset is confidential"))?;
    Ok((amount, asset.to_string()))
}

/// The id of the action's input that the wallet funds with L-BTC: where the fee input goes.
fn wallet_lbtc_input(manifest: &Path, template: &str, action: &str) -> Result<Option<String>> {
    let text = std::fs::read_to_string(manifest).with_context(|| format!("cannot read {}", manifest.display()))?;
    let m: serde_json::Value = serde_json::from_str(&text).with_context(|| format!("{} is not JSON", manifest.display()))?;
    let inputs = &m["contract_templates"][template]["actions"][action]["inputs"];
    Ok(inputs.as_array().into_iter().flatten().find_map(|i| {
        (i["utxo_source"] == "wallet" && i["asset"] == "lbtc").then(|| i["id"].as_str().map(String::from)).flatten()
    }))
}

fn nanos() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    format!("-{}{:09}", t.as_secs(), t.subsec_nanos())
}

/// Run `f` with stdout and stderr captured: the wallet library narrates each run on stdout
/// and each address it computes on stderr, which would bury the daemon's own output.
fn quiet<T>(f: impl FnOnce() -> T) -> (T, String) {
    let (out, err) = (gag::BufferRedirect::stdout().ok(), gag::BufferRedirect::stderr().ok());
    let result = f();
    let mut log = String::new();
    for mut buf in [out, err].into_iter().flatten() {
        let _ = buf.read_to_string(&mut log);
    }
    (result, log)
}
