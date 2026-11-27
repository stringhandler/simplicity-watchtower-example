//! The SQLite backend: one file, in WAL mode, synced on every commit.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use watchtower_core::engine::SNAPSHOT_VERSION;
use watchtower_core::{Changes, Effect, Snapshot, Watch};

use crate::{check_schema, decode, encode, Columns, Pending, Store};

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/sqlite/0001_init.sql"),
    include_str!("../migrations/sqlite/0002_attestations.sql"),
];

pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<SqliteStore> {
        let conn = Connection::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get::<_, String>(0))?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let mut store = SqliteStore { conn };
        store.migrate().with_context(|| format!("cannot migrate {}", path.display()))?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<()> {
        self.conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")?;
        let have: i64 = self.conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| r.get(0))?;
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(check_schema(have, MIGRATIONS.len())?) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql).with_context(|| format!("migration {}", i + 1))?;
            tx.execute("INSERT INTO schema_version (version) VALUES (?1)", [i as i64 + 1])?;
            tx.commit()?;
        }
        Ok(())
    }
}

impl Store for SqliteStore {
    fn load(&mut self) -> Result<Option<Snapshot>> {
        let meta = self
            .conn
            .query_row("SELECT snapshot_version, tip, now FROM meta WHERE id = 1", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?))
            })
            .optional()?;
        let Some((version, tip, now)) = meta else { return Ok(None) };
        let mut snap = Snapshot {
            version: version as u32,
            tip: tip.map(|t| serde_json::from_str(&t)).transpose().context("tip")?,
            now: now as u64,
            ..Default::default()
        };

        let mut q = self.conn.prepare("SELECT id, doc FROM watches")?;
        for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, doc) = row?;
            let w: Watch = serde_json::from_str(&doc).with_context(|| format!("watch {id}"))?;
            snap.watches.insert(id, w);
        }
        let mut q = self.conn.prepare("SELECT feed, doc FROM attestations")?;
        for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (feed, doc) = row?;
            let list = serde_json::from_str(&doc).with_context(|| format!("attestations of {feed}"))?;
            snap.attestations.insert(feed, list);
        }
        let mut q = self.conn.prepare("SELECT outpoint, attestation FROM rejected")?;
        for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (op, sid) = row?;
            snap.rejected.entry(op).or_default().insert(sid);
        }
        let mut q = self.conn.prepare("SELECT key FROM alerted")?;
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            snap.alerted.insert(row?);
        }
        Ok(Some(snap))
    }

    fn commit(&mut self, changes: &Changes, effects: &[Effect]) -> Result<()> {
        let tx = self.conn.transaction()?;
        let tip = changes.tip.as_ref().map(serde_json::to_string).transpose()?;
        tx.execute(
            "INSERT INTO meta (id, snapshot_version, tip, now) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET snapshot_version = excluded.snapshot_version, tip = excluded.tip, now = excluded.now",
            params![SNAPSHOT_VERSION, tip, changes.now as i64],
        )?;
        for id in &changes.removed {
            tx.execute("DELETE FROM watches WHERE id = ?1", [id])?;
        }
        for w in &changes.watches {
            let c = Columns::of(w);
            tx.execute(
                "INSERT INTO watches (id, ext, phase, utxo_type, outpoint, label, doc) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (id) DO UPDATE SET ext = excluded.ext, phase = excluded.phase, utxo_type = excluded.utxo_type,
                   outpoint = excluded.outpoint, label = excluded.label, doc = excluded.doc",
                params![w.id, w.ext, c.phase, c.utxo_type, c.outpoint, w.label, serde_json::to_string(w)?],
            )?;
        }
        for (feed, list) in &changes.attestations {
            tx.execute(
                "INSERT INTO attestations (feed, doc) VALUES (?1, ?2) ON CONFLICT (feed) DO UPDATE SET doc = excluded.doc",
                params![feed, serde_json::to_string(list)?],
            )?;
        }
        for (op, sid) in &changes.rejected {
            tx.execute("INSERT INTO rejected (outpoint, attestation) VALUES (?1, ?2) ON CONFLICT DO NOTHING", params![op, sid])?;
        }
        for key in &changes.alerted {
            tx.execute("INSERT INTO alerted (key) VALUES (?1) ON CONFLICT DO NOTHING", [key])?;
        }
        for e in effects {
            if let Some(v) = encode(e)? {
                tx.execute("INSERT INTO outbox (effect) VALUES (?1)", [v.to_string()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn pending(&mut self) -> Result<Vec<Pending>> {
        let mut q = self.conn.prepare("SELECT seq, effect FROM outbox ORDER BY seq")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|row| {
            let (seq, text) = row?;
            let effect = decode(serde_json::from_str(&text)?).with_context(|| format!("outbox entry {seq}"))?;
            Ok(Pending { seq, effect })
        })
        .collect()
    }

    fn delivered(&mut self, seq: i64) -> Result<()> {
        self.conn.execute("DELETE FROM outbox WHERE seq = ?1", [seq])?;
        Ok(())
    }
}
