//! Chain access for `run`: the [`Chain`] the host polls, and its Esplora implementation
//! over Esplora's REST API, so the daemon needs no node of its own.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use elements::encode::{deserialize, serialize};
use elements::hashes::{sha256, Hash};
use elements::{BlockHash, OutPoint, Script, Transaction, TxOut, Txid};
use serde_json::Value;
use watchtower_core::engine::BroadcastError;
use watchtower_core::{Seen, Tip};

/// A transaction, and whether and where it confirmed.
#[derive(Debug, Clone)]
pub struct TxInfo {
    pub tx: Transaction,
    pub seen: Seen,
}

pub trait Chain {
    fn tip(&self) -> Result<Tip>;
    fn block_hash(&self, height: u32) -> Result<BlockHash>;
    fn tx(&self, txid: &Txid) -> Result<Option<TxInfo>>;
    /// The transaction spending `op`, if any, and its height once confirmed.
    fn spender(&self, op: &OutPoint) -> Result<Option<(Txid, Option<u32>)>>;
    /// Recent transactions paying or spending `script`, with their heights once confirmed.
    fn script_txs(&self, script: &Script) -> Result<Vec<(Txid, Option<u32>)>>;
    /// A transaction the node already has counts as sent. That makes delivering a broadcast
    /// twice, after a crash between committing and delivering it, harmless.
    fn broadcast(&self, tx: &Transaction) -> Result<(), BroadcastError>;
}

/// The output `op` names.
pub fn prevout(chain: &dyn Chain, op: OutPoint) -> Result<TxOut> {
    let info = chain.tx(&op.txid)?.ok_or_else(|| anyhow!("transaction {} not found", op.txid))?;
    info.tx.output.get(op.vout as usize).cloned().ok_or_else(|| anyhow!("{}:{} has no such output", op.txid, op.vout))
}

/// The node's answer that it already has a transaction, from mempool or chain.
pub fn already_known(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["txn-already-in-mempool", "txn-already-known", "already in block chain", "already in the mempool", "already in mempool"]
        .iter()
        .any(|s| m.contains(s))
}

pub struct Esplora {
    base: String,
    agent: ureq::Agent,
}

impl Esplora {
    pub fn new(base: &str) -> Esplora {
        Esplora {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build(),
        }
    }

    fn get_text(&self, path: &str) -> Result<Option<String>> {
        let url = format!("{}{}", self.base, path);
        match self.agent.get(&url).call() {
            Ok(r) => Ok(Some(r.into_string()?)),
            Err(ureq::Error::Status(404, _)) => Ok(None),
            // ureq's message names the URL.
            Err(e) => Err(anyhow!("{e}")),
        }
    }

    fn get_json(&self, path: &str) -> Result<Option<Value>> {
        match self.get_text(path)? {
            Some(t) => Ok(Some(serde_json::from_str(&t).with_context(|| format!("{path}: not JSON"))?)),
            None => Ok(None),
        }
    }
}

/// A status object's height, when it says confirmed.
fn height(status: &Value) -> Option<u32> {
    status["confirmed"].as_bool().unwrap_or(false).then(|| status["block_height"].as_u64()).flatten().map(|h| h as u32)
}

impl Chain for Esplora {
    fn tip(&self) -> Result<Tip> {
        let hash = self.get_text("/blocks/tip/hash")?.ok_or_else(|| anyhow!("no tip"))?;
        let hash = hash.trim();
        let b = self.get_json(&format!("/block/{hash}"))?.ok_or_else(|| anyhow!("no tip block"))?;
        Ok(Tip {
            height: b["height"].as_u64().ok_or_else(|| anyhow!("block {hash}: no height"))? as u32,
            hash: hash.parse().with_context(|| format!("block hash {hash:?}"))?,
            mediantime: b["mediantime"].as_u64().ok_or_else(|| anyhow!("block {hash}: no mediantime"))?,
        })
    }

    fn block_hash(&self, height: u32) -> Result<BlockHash> {
        let text = self.get_text(&format!("/block-height/{height}"))?.ok_or_else(|| anyhow!("no block at {height}"))?;
        text.trim().parse().with_context(|| format!("block hash {text:?}"))
    }

    fn tx(&self, txid: &Txid) -> Result<Option<TxInfo>> {
        let Some(hex) = self.get_text(&format!("/tx/{txid}/hex"))? else { return Ok(None) };
        let tx: Transaction = deserialize(&hex::decode(hex.trim())?).map_err(|e| anyhow!("transaction {txid}: {e}"))?;
        let status = self.get_json(&format!("/tx/{txid}/status"))?.unwrap_or(Value::Null);
        let seen = match (height(&status), status["block_time"].as_u64()) {
            (Some(height), Some(time)) => Seen::Block { height, time },
            _ => Seen::Mempool,
        };
        Ok(Some(TxInfo { tx, seen }))
    }

    fn spender(&self, op: &OutPoint) -> Result<Option<(Txid, Option<u32>)>> {
        let v = self
            .get_json(&format!("/tx/{}/outspend/{}", op.txid, op.vout))?
            .ok_or_else(|| anyhow!("outspend {}:{}: not found", op.txid, op.vout))?;
        if !v["spent"].as_bool().unwrap_or(false) {
            return Ok(None);
        }
        let txid = v["txid"].as_str().ok_or_else(|| anyhow!("outspend: no txid"))?.parse()?;
        Ok(Some((txid, height(&v["status"]))))
    }

    fn script_txs(&self, script: &Script) -> Result<Vec<(Txid, Option<u32>)>> {
        // Esplora's REST scripthash is sha256(scriptPubKey) in natural byte order.
        let h = hex::encode(sha256::Hash::hash(script.as_bytes()).to_byte_array());
        let v = self.get_json(&format!("/scripthash/{h}/txs"))?.unwrap_or(Value::Array(vec![]));
        v.as_array()
            .into_iter()
            .flatten()
            .map(|t| Ok((t["txid"].as_str().ok_or_else(|| anyhow!("scripthash txs: no txid"))?.parse()?, height(&t["status"]))))
            .collect()
    }

    fn broadcast(&self, tx: &Transaction) -> Result<(), BroadcastError> {
        let url = format!("{}/tx", self.base);
        match self.agent.post(&url).send_string(&hex::encode(serialize(tx))) {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(_, r)) => {
                let msg = r.into_string().unwrap_or_default();
                if already_known(&msg) {
                    Ok(())
                } else {
                    Err(BroadcastError::classify(&msg))
                }
            }
            Err(e) => Err(BroadcastError::Other(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transaction_the_node_has_counts_as_sent() {
        for msg in [
            r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction already in block chain"}"#,
            r#"sendrawtransaction RPC error: {"code":-26,"message":"txn-already-in-mempool"}"#,
            "txn-already-known",
        ] {
            assert!(already_known(msg), "{msg}");
        }
        for msg in ["txn-mempool-conflict", "non-final", "min relay fee not met"] {
            assert!(!already_known(msg), "{msg}");
        }
    }
}
