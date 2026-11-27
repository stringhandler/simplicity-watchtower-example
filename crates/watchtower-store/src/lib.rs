//! Durable state for the watchtower daemon: the engine's state, and an outbox of effects
//! (broadcasts and alerts) not yet delivered.
//!
//! After every engine call the host commits the call's [`Changes`] and its effects in one
//! transaction, then delivers [`Store::pending`] effects, marking each one
//! [`Store::delivered`]. On start it restores the engine from [`Store::load`], ticks, and
//! delivers whatever is still pending. So a crash between committing and delivering loses
//! nothing: an effect is delivered at least once.
//!
//! Two backends, chosen by URL: `sqlite://<path>`, one file and no server, and
//! `postgres://…`, one Postgres server.

mod postgres_store;
mod sqlite_store;

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use elements::encode::{deserialize, serialize};
use serde::{Deserialize, Serialize};
use watchtower_core::{Alert, Changes, Effect, Snapshot, Watch, WatchId};

pub use postgres_store::PostgresStore;
pub use sqlite_store::SqliteStore;

pub trait Store {
    /// The state last committed, or `None` if nothing has been.
    fn load(&mut self) -> Result<Option<Snapshot>>;

    /// Persist one engine call, atomically: its changes, and its effects to deliver. Every
    /// effect is kept but `WakeAt`, which the host's first `tick` after a restart recomputes.
    fn commit(&mut self, changes: &Changes, effects: &[Effect]) -> Result<()>;

    /// Effects committed but not yet delivered, oldest first.
    fn pending(&mut self) -> Result<Vec<Pending>>;

    /// Forget a delivered effect.
    fn delivered(&mut self, seq: i64) -> Result<()>;
}

/// An effect waiting to be delivered.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub seq: i64,
    pub effect: Effect,
}

/// Where the state lives: the daemon's `store` setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreUrl {
    Sqlite(PathBuf),
    Postgres(String),
}

impl StoreUrl {
    /// `sqlite://<path>`, the path relative to `base` unless absolute (`sqlite:///var/…`),
    /// or `postgres://…` (also `postgresql://…`) in libpq's URL form.
    pub fn parse(url: &str, base: &Path) -> Result<StoreUrl> {
        if let Some(path) = url.strip_prefix("sqlite://") {
            ensure!(!path.is_empty(), "store {url:?} names no file");
            return Ok(StoreUrl::Sqlite(base.join(path)));
        }
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            return Ok(StoreUrl::Postgres(url.to_string()));
        }
        bail!("store {url:?} is neither sqlite://<path> nor postgres://…")
    }

    /// Open the store, creating its tables or migrating them as needed.
    pub fn open(&self) -> Result<Box<dyn Store>> {
        Ok(match self {
            StoreUrl::Sqlite(path) => Box::new(SqliteStore::open(path)?),
            StoreUrl::Postgres(url) => Box::new(PostgresStore::connect(url).with_context(|| format!("store {self}"))?),
        })
    }
}

/// With any password hidden.
impl fmt::Display for StoreUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreUrl::Sqlite(path) => write!(f, "sqlite://{}", path.display()),
            StoreUrl::Postgres(url) => f.write_str(&redact(url)),
        }
    }
}

fn redact(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else { return url.to_string() };
    let Some((auth, host)) = rest.rsplit_once('@') else { return url.to_string() };
    match auth.split_once(':') {
        Some((user, _)) => format!("{scheme}://{user}:***@{host}"),
        None => url.to_string(),
    }
}

// What both backends share: the columns copied out of a watch, and the outbox's encoding.

/// The queryable copies of a watch's fields.
struct Columns {
    phase: String,
    utxo_type: Option<String>,
    outpoint: Option<String>,
}

impl Columns {
    fn of(w: &Watch) -> Columns {
        Columns {
            phase: format!("{:?}", w.pos.phase),
            utxo_type: w.pos.utxo_type.clone(),
            // `txid:vout`, without the `[elements]` prefix of `OutPoint`'s Display.
            outpoint: w.pos.outpoint.map(|o| format!("{}:{}", o.txid, o.vout)),
        }
    }
}

/// An effect as the outbox keeps it. Transactions are in consensus hex.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Stored {
    Broadcast { watch: WatchId, tx: String },
    Alert { alert: Alert },
    FetchHistory { feed: String, from: u64, to: u64 },
}

fn encode(effect: &Effect) -> Result<Option<serde_json::Value>> {
    let stored = match effect {
        Effect::Broadcast { watch, tx } => Stored::Broadcast { watch: watch.clone(), tx: hex::encode(serialize(tx)) },
        Effect::Alert(alert) => Stored::Alert { alert: alert.clone() },
        Effect::FetchHistory { feed, from, to } => Stored::FetchHistory { feed: feed.clone(), from: *from, to: *to },
        Effect::WakeAt(_) => return Ok(None),
    };
    Ok(Some(serde_json::to_value(stored)?))
}

fn decode(value: serde_json::Value) -> Result<Effect> {
    Ok(match serde_json::from_value(value).context("not an effect")? {
        Stored::Broadcast { watch, tx } => {
            let tx = deserialize(&hex::decode(&tx).context("transaction hex")?).context("transaction")?;
            Effect::Broadcast { watch, tx }
        }
        Stored::Alert { alert } => Effect::Alert(alert),
        Stored::FetchHistory { feed, from, to } => Effect::FetchHistory { feed, from, to },
    })
}

/// Fail on a schema newer than this build's migrations, rather than misread it.
fn check_schema(have: i64, known: usize) -> Result<usize> {
    ensure!(have >= 0 && have as usize <= known, "the store's schema is version {have}, newer than this watchtower's {known}");
    Ok(have as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations() {
        let base = Path::new("/etc/watchtower");
        assert_eq!(StoreUrl::parse("sqlite://state.db", base).unwrap(), StoreUrl::Sqlite("/etc/watchtower/state.db".into()));
        assert_eq!(StoreUrl::parse("sqlite:///var/lib/wt.db", base).unwrap(), StoreUrl::Sqlite("/var/lib/wt.db".into()));
        let pg = StoreUrl::parse("postgres://wt:s3cret@db.local:5432/wt", base).unwrap();
        assert_eq!(pg.to_string(), "postgres://wt:***@db.local:5432/wt");
        assert!(StoreUrl::parse("postgresql://localhost/wt", base).is_ok());
        for bad in ["sqlite://", "state.db", "mysql://localhost/wt"] {
            assert!(StoreUrl::parse(bad, base).is_err(), "{bad}");
        }
    }
}
