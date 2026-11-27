//! Watch extension files: which states to track and which open a window, how to read their
//! announcements, and how to respond.
//!
//! The file's shape is defined by the JSON Schema `schemas/watch-extension-v1.schema.json`,
//! which is the source of truth: change the schema first, then the `Raw*` structs below to
//! match. `tests/schema.rs` fails when the two disagree.
//!
//! Loading checks what can be checked without the wallet library: the version, the
//! manifest's pin, tags, layouts and value references. `watchtower check` adds the checks
//! against the manifest and the instance.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use elements::hashes::{sha256, Hash};
use elements::Transaction;
use serde::Deserialize;
use watchtower_announce::{Announcement, FieldType, Layout};
use watchtower_oracle::witness::SIMPLICITY_ORACLE_V1;

use crate::values::{Fields, Value};

/// An extension's identity: the SHA-256 of its file. A watch records the extension it was
/// registered under, so a changed extension is noticed rather than silently applied.
pub type ExtensionId = String;

#[derive(Debug, Clone)]
pub struct WatchExtension {
    pub id: ExtensionId,
    /// The extension file.
    pub path: PathBuf,
    /// The manifest, resolved against the extension's directory.
    pub manifest: PathBuf,
    pub manifest_sha256: [u8; 32],
    pub template: String,
    pub track: Vec<Track>,
    pub windows: Vec<Window>,
    /// Announcements of instance fields: a contract's fixed terms, such as its floor price
    /// and its root key. Each layout's names are instance fields. With them, a transaction
    /// says which contract it belongs to, so a watchtower that was never given the instance
    /// file can learn it from the chain: that is how an open watch (one registered without
    /// an instance) finds every contract that pays its fee address.
    pub instance_announcements: Vec<Announced>,
}

/// An announcement tag and the layout of its params.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    pub tag: u8,
    pub layout: Layout,
}

#[derive(Debug, Clone)]
pub struct Track {
    pub utxo_type: String,
    /// Present when transitions into the type announce its params. A type should announce
    /// when its params change, such as `CURRENT_DEBT` after a partial repayment; one whose
    /// params the watchtower already knows needn't.
    pub announced: Option<Announced>,
    /// Instance fields this type's announcement updates, such as `CURRENT_DEBT`.
    pub instance_updates: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub struct Window {
    pub utxo_type: String,
    /// Absent only for a contract that doesn't announce, whose plugin recovers the state.
    pub announced: Option<Announced>,
    pub respond: Respond,
    pub oracle: OracleSpec,
    pub deadline_blocks: Value,
    pub fee_output: Option<FeeOutput>,
    pub plugin: Option<PathBuf>,
    pub plugin_may_veto: bool,
}

#[derive(Debug, Clone)]
pub struct Respond {
    pub action: String,
    pub params: BTreeMap<String, Value>,
    pub instance_updates: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub struct OracleSpec {
    pub codec: String,
    pub feed: String,
    pub prefix: String,
    pub root_key: Value,
    pub newer_than: Option<Value>,
    pub max_future_seconds: Value,
}

#[derive(Debug, Clone)]
pub struct FeeOutput {
    pub script_hash: Value,
}

impl WatchExtension {
    pub fn load(path: impl AsRef<Path>) -> Result<WatchExtension> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let raw: RawExtension =
            serde_json::from_slice(&bytes).with_context(|| format!("{} is not a watch extension", path.display()))?;
        let id = format!("sha256:{}", hex::encode(sha256::Hash::hash(&bytes).to_byte_array()));
        let ext = WatchExtension::from_raw(raw, path, id).with_context(|| format!("{}", path.display()))?;
        Ok(ext)
    }

    fn from_raw(raw: RawExtension, path: &Path, id: ExtensionId) -> Result<WatchExtension> {
        ensure!(raw.watch_version == 1, "watch_version {} is not 1", raw.watch_version);
        let dir = path.parent().unwrap_or(Path::new("."));
        let manifest = dir.join(&raw.manifest.path);
        let pinned = parse_hash(&raw.manifest.sha256).context("manifest.sha256")?;
        let actual = sha256::Hash::hash(
            &std::fs::read(&manifest).with_context(|| format!("cannot read manifest {}", manifest.display()))?,
        )
        .to_byte_array();
        ensure!(
            actual == pinned,
            "manifest {} has SHA-256 {}, but the extension pins {}; re-pin it after checking the change",
            manifest.display(),
            hex::encode(actual),
            hex::encode(pinned)
        );

        let mut tags = BTreeSet::new();
        let mut claim_tag = |a: &Option<Announced>| -> Result<()> {
            if let Some(a) = a {
                ensure!(tags.insert(a.tag), "tag {} is used twice", a.tag);
            }
            Ok(())
        };

        let mut track = Vec::new();
        for f in raw.track {
            let announced = announced(f.tag, &f.announce).with_context(|| format!("track {}", f.utxo_type))?;
            claim_tag(&announced)?;
            check_refs(f.instance_updates.values(), announced.as_ref()).with_context(|| format!("track {}", f.utxo_type))?;
            ensure!(
                announced.is_some() || f.instance_updates.is_empty(),
                "track {}: `instance_updates` maps announced values, so it needs `tag` and `announce`",
                f.utxo_type
            );
            track.push(Track { utxo_type: f.utxo_type, announced, instance_updates: f.instance_updates });
        }

        let mut windows = Vec::new();
        for c in raw.windows {
            let what = format!("window {}", c.utxo_type);
            let announced = announced(c.tag, &c.announce).context(what.clone())?;
            claim_tag(&announced)?;
            ensure!(
                announced.is_some() || c.plugin.is_some(),
                "{what}: without an announcement, a plugin must recover the claim's state params"
            );
            ensure!(
                c.oracle.codec == SIMPLICITY_ORACLE_V1,
                "{what}: oracle.codec {:?} is not {SIMPLICITY_ORACLE_V1}",
                c.oracle.codec
            );
            // With an announcement, `state.X` must name one of its params; a plugin's
            // recover_state may supply any.
            let layout = if c.plugin.is_some() { None } else { announced.as_ref() };
            let mut refs: Vec<&Value> = c.respond.params.values().chain(c.respond.instance_updates.values()).collect();
            refs.extend([&c.oracle.root_key, &c.oracle.max_future_seconds, &c.deadline_blocks]);
            refs.extend(c.oracle.newer_than.iter());
            refs.extend(c.fee_output.as_ref().map(|f| &f.script_hash));
            check_refs(refs, layout).context(what.clone())?;
            windows.push(Window {
                utxo_type: c.utxo_type,
                announced,
                respond: Respond { action: c.respond.action, params: c.respond.params, instance_updates: c.respond.instance_updates },
                oracle: OracleSpec {
                    codec: c.oracle.codec,
                    feed: c.oracle.feed,
                    prefix: c.oracle.prefix,
                    root_key: c.oracle.root_key,
                    newer_than: c.oracle.newer_than,
                    max_future_seconds: c.oracle.max_future_seconds,
                },
                deadline_blocks: c.deadline_blocks,
                fee_output: c.fee_output.map(|f| FeeOutput { script_hash: f.script_hash }),
                plugin: c.plugin.map(|p| dir.join(p)),
                plugin_may_veto: c.plugin_may_veto,
            });
        }
        ensure!(!windows.is_empty(), "no windows: nothing to respond to");
        let types: BTreeSet<&str> = track.iter().map(|f| f.utxo_type.as_str()).collect();
        for c in &windows {
            ensure!(!types.contains(c.utxo_type.as_str()), "{} is both tracked and a window", c.utxo_type);
        }

        let mut instance_announcements = Vec::new();
        let mut fields = BTreeSet::new();
        for a in raw.instance_announcements {
            let what = format!("instance announcement {}", a.tag);
            ensure!(!a.announce.is_empty(), "{what} announces nothing");
            let announced = announced(Some(a.tag), &a.announce).context(what.clone())?;
            claim_tag(&announced)?;
            let announced = announced.expect("a tag is given");
            for (name, _) in &announced.layout.fields {
                ensure!(fields.insert(name.clone()), "{what}: instance field {name} is announced twice");
            }
            instance_announcements.push(announced);
        }

        Ok(WatchExtension {
            id,
            path: path.to_path_buf(),
            manifest,
            manifest_sha256: actual,
            template: raw.template,
            track,
            windows,
            instance_announcements,
        })
    }

    /// The instance fields `tx` announces for the contract whose output is `vout`. An
    /// announcement that doesn't fit its tag's layout is skipped. Nothing here is trusted:
    /// the fields are only as good as the address they derive.
    pub fn announced_instance(&self, tx: &Transaction, vout: u8) -> Fields {
        let mut out = Fields::new();
        for (_, ann) in Announcement::find(tx) {
            if ann.vout != vout {
                continue;
            }
            let Some(a) = self.instance_announcements.iter().find(|a| a.tag == ann.tag) else { continue };
            if let Some(fields) = a.layout.decode(&ann.body) {
                out.extend(fields);
            }
        }
        out
    }

    /// The entry an announcement tag belongs to.
    pub fn by_tag(&self, tag: u8) -> Option<Entry<'_>> {
        let has = |a: &Option<Announced>| a.as_ref().is_some_and(|a| a.tag == tag);
        self.track
            .iter()
            .find(|f| has(&f.announced))
            .map(Entry::Track)
            .or_else(|| self.windows.iter().find(|c| has(&c.announced)).map(Entry::Window))
    }

    pub fn window(&self, utxo_type: &str) -> Option<&Window> {
        self.windows.iter().find(|c| c.utxo_type == utxo_type)
    }

    /// Every type the extension knows: tracked, then window states.
    pub fn utxo_types(&self) -> impl Iterator<Item = &str> {
        self.track.iter().map(|f| f.utxo_type.as_str()).chain(self.windows.iter().map(|c| c.utxo_type.as_str()))
    }

    /// The fee script hash reference, if any window has a fee output.
    pub fn fee_script_hash(&self) -> Option<&Value> {
        self.windows.iter().find_map(|c| c.fee_output.as_ref().map(|f| &f.script_hash))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Entry<'a> {
    Track(&'a Track),
    Window(&'a Window),
}

fn parse_hash(text: &str) -> Result<[u8; 32]> {
    let b = hex::decode(text.strip_prefix("sha256:").unwrap_or(text)).map_err(|e| anyhow!("{text:?}: {e}"))?;
    b.try_into().map_err(|_| anyhow!("{text:?} is not 32 bytes"))
}

fn announced(tag: Option<u8>, fields: &[RawField]) -> Result<Option<Announced>> {
    match (tag, fields.is_empty()) {
        (None, true) => Ok(None),
        (None, false) => bail!("`announce` without a `tag`"),
        (Some(tag), _) => {
            ensure!(tag != 0, "tag 0 is reserved");
            let mut names = BTreeSet::new();
            let mut layout = Layout { fields: Vec::new() };
            for f in fields {
                ensure!(names.insert(f.name.as_str()), "announce lists {} twice", f.name);
                layout.fields.push((f.name.clone(), FieldType::parse(&f.ty)?));
            }
            layout.validate()?;
            Ok(Some(Announced { tag, layout }))
        }
    }
}

/// Every `state.X` must be a param of the layout, when there is one.
fn check_refs<'a>(values: impl IntoIterator<Item = &'a Value>, layout: Option<&Announced>) -> Result<()> {
    let Some(a) = layout else { return Ok(()) };
    for v in values {
        if let Some(name) = v.state_param() {
            ensure!(
                a.layout.fields.iter().any(|(n, _)| n == name),
                "state.{name} is not announced (tag {} announces {})",
                a.tag,
                a.layout.fields.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")
            );
        }
    }
    Ok(())
}

// The file's JSON, before validation. These mirror the schema's shape; optional fields are
// `Option` (omitted or null) or `#[serde(default)]` (omitted only), as the schema says.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExtension {
    watch_version: u32,
    #[serde(rename = "$comment", default)]
    _comment: Option<String>,
    manifest: RawManifest,
    template: String,
    #[serde(default)]
    track: Vec<RawTrack>,
    windows: Vec<RawWindow>,
    #[serde(default)]
    instance_announcements: Vec<RawInstanceAnnouncement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInstanceAnnouncement {
    tag: u8,
    announce: Vec<RawField>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawField {
    name: String,
    #[serde(rename = "type")]
    ty: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrack {
    utxo_type: String,
    tag: Option<u8>,
    #[serde(default)]
    announce: Vec<RawField>,
    #[serde(default)]
    instance_updates: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindow {
    tag: Option<u8>,
    utxo_type: String,
    #[serde(default)]
    announce: Vec<RawField>,
    respond: RawRespond,
    oracle: RawOracle,
    deadline_blocks: Value,
    fee_output: Option<RawFeeOutput>,
    plugin: Option<PathBuf>,
    #[serde(default)]
    plugin_may_veto: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRespond {
    action: String,
    #[serde(default)]
    params: BTreeMap<String, Value>,
    #[serde(default)]
    instance_updates: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOracle {
    codec: String,
    feed: String,
    #[serde(default)]
    prefix: String,
    root_key: Value,
    newer_than: Option<Value>,
    max_future_seconds: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFeeOutput {
    script_hash: Value,
}
