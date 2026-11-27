//! The Postgres backend: one server, reached without TLS (run it beside the watchtower).

use anyhow::{Context, Result};
use postgres::{Client, NoTls};
use serde_json::Value;
use watchtower_core::engine::SNAPSHOT_VERSION;
use watchtower_core::{Changes, Effect, Snapshot, Watch};

use crate::{check_schema, decode, encode, Columns, Pending, Store};

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/postgres/0001_init.sql"),
    include_str!("../migrations/postgres/0002_attestations.sql"),
];

pub struct PostgresStore {
    client: Client,
}

impl PostgresStore {
    pub fn connect(url: &str) -> Result<PostgresStore> {
        let client = Client::connect(url, NoTls).context("cannot connect")?;
        let mut store = PostgresStore { client };
        store.migrate().context("cannot migrate")?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<()> {
        self.client.batch_execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")?;
        let have: i32 = self.client.query_one("SELECT COALESCE(MAX(version), 0) FROM schema_version", &[])?.get(0);
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(check_schema(have.into(), MIGRATIONS.len())?) {
            let mut tx = self.client.transaction()?;
            tx.batch_execute(sql).with_context(|| format!("migration {}", i + 1))?;
            tx.execute("INSERT INTO schema_version (version) VALUES ($1)", &[&(i as i32 + 1)])?;
            tx.commit()?;
        }
        Ok(())
    }
}

impl Store for PostgresStore {
    fn load(&mut self) -> Result<Option<Snapshot>> {
        let Some(meta) = self.client.query_opt("SELECT snapshot_version, tip, now FROM meta WHERE id = 1", &[])? else {
            return Ok(None);
        };
        let version: i32 = meta.get(0);
        let tip: Option<Value> = meta.get(1);
        let now: i64 = meta.get(2);
        let mut snap = Snapshot {
            version: version as u32,
            tip: tip.map(serde_json::from_value).transpose().context("tip")?,
            now: now as u64,
            ..Default::default()
        };
        for row in self.client.query("SELECT id, doc FROM watches", &[])? {
            let id: String = row.get(0);
            let w: Watch = serde_json::from_value(row.get(1)).with_context(|| format!("watch {id}"))?;
            snap.watches.insert(id, w);
        }
        for row in self.client.query("SELECT feed, doc FROM attestations", &[])? {
            let feed: String = row.get(0);
            let list = serde_json::from_value(row.get(1)).with_context(|| format!("attestations of {feed}"))?;
            snap.attestations.insert(feed, list);
        }
        for row in self.client.query("SELECT outpoint, attestation FROM rejected", &[])? {
            snap.rejected.entry(row.get(0)).or_default().insert(row.get(1));
        }
        for row in self.client.query("SELECT key FROM alerted", &[])? {
            snap.alerted.insert(row.get(0));
        }
        Ok(Some(snap))
    }

    fn commit(&mut self, changes: &Changes, effects: &[Effect]) -> Result<()> {
        let mut tx = self.client.transaction()?;
        let tip = changes.tip.as_ref().map(serde_json::to_value).transpose()?;
        tx.execute(
            "INSERT INTO meta (id, snapshot_version, tip, now) VALUES (1, $1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET snapshot_version = excluded.snapshot_version, tip = excluded.tip, now = excluded.now",
            &[&(SNAPSHOT_VERSION as i32), &tip, &(changes.now as i64)],
        )?;
        for id in &changes.removed {
            tx.execute("DELETE FROM watches WHERE id = $1", &[id])?;
        }
        for w in &changes.watches {
            let c = Columns::of(w);
            tx.execute(
                "INSERT INTO watches (id, ext, phase, utxo_type, outpoint, label, doc) VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (id) DO UPDATE SET ext = excluded.ext, phase = excluded.phase, utxo_type = excluded.utxo_type,
                   outpoint = excluded.outpoint, label = excluded.label, doc = excluded.doc",
                &[&w.id, &w.ext, &c.phase, &c.utxo_type, &c.outpoint, &w.label, &serde_json::to_value(w)?],
            )?;
        }
        for (feed, list) in &changes.attestations {
            tx.execute(
                "INSERT INTO attestations (feed, doc) VALUES ($1, $2) ON CONFLICT (feed) DO UPDATE SET doc = excluded.doc",
                &[feed, &serde_json::to_value(list)?],
            )?;
        }
        for (op, sid) in &changes.rejected {
            tx.execute("INSERT INTO rejected (outpoint, attestation) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[op, sid])?;
        }
        for key in &changes.alerted {
            tx.execute("INSERT INTO alerted (key) VALUES ($1) ON CONFLICT DO NOTHING", &[key])?;
        }
        for e in effects {
            if let Some(v) = encode(e)? {
                tx.execute("INSERT INTO outbox (effect) VALUES ($1)", &[&v])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn pending(&mut self) -> Result<Vec<Pending>> {
        self.client
            .query("SELECT seq, effect FROM outbox ORDER BY seq", &[])?
            .into_iter()
            .map(|row| {
                let seq: i64 = row.get(0);
                let effect = decode(row.get(1)).with_context(|| format!("outbox entry {seq}"))?;
                Ok(Pending { seq, effect })
            })
            .collect()
    }

    fn delivered(&mut self, seq: i64) -> Result<()> {
        self.client.execute("DELETE FROM outbox WHERE seq = $1", &[&seq])?;
        Ok(())
    }
}
