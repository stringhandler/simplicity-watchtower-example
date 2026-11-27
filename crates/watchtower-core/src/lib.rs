//! The watchtower engine.
//!
//! A contract becomes watchable when its covenant announces each claim's state params in an
//! OP_RETURN, takes oracle attestations in the standard `ATTESTATION` and `CHAIN` witnesses, and ships a
//! watch extension ([`WatchExtension`]) beside its manifest. The [`Engine`] tracks registered
//! instances through the transactions a host reports, and answers claims when the
//! covenant agrees. It does no IO: an indexer embeds it by feeding it transactions, tips
//! and oracle attestations, and carrying out the [`Effect`]s it returns.

pub mod alert;
pub mod engine;
pub mod extension;
pub mod values;

pub use alert::{Alert, Severity};
pub use engine::{
    BroadcastError, BuildError, BuiltResponse, AddressDeriver, Effect, Engine, EngineConfig, TxFilter, NoPlugins, Phase,
    PolicyContext, PolicyHost, PolicyVerdict, Position, Response, ResponseBuilder, ResponseRequest, ResponseStatus,
    Seen, Snapshot, Tip, Utxo, Watch, WatchId, WatchRequest, Changes,
};
pub use extension::{ExtensionId, WatchExtension};
pub use values::{Fields, Value};
