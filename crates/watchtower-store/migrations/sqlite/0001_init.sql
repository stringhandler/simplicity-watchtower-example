-- The engine's state. Each watch is one row holding
-- the engine's `Watch` as JSON; ext, phase, utxo_type, outpoint and label are copies of it,
-- for people querying the store.

CREATE TABLE meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    snapshot_version INTEGER NOT NULL,
    tip TEXT,                          -- JSON; NULL before the first block
    now INTEGER NOT NULL
);

CREATE TABLE watches (
    id TEXT PRIMARY KEY,
    ext TEXT NOT NULL,
    phase TEXT NOT NULL,
    utxo_type TEXT,
    outpoint TEXT,
    label TEXT,
    doc TEXT NOT NULL
);

-- Each feed's statements, newest first, as one JSON list.
CREATE TABLE statements (
    feed TEXT PRIMARY KEY,
    doc TEXT NOT NULL
);

-- Statements the covenant rejected, by the outpoint they were to challenge.
CREATE TABLE rejected (
    outpoint TEXT NOT NULL,
    statement TEXT NOT NULL,
    PRIMARY KEY (outpoint, statement)
);

-- Keys of once-only alerts already raised.
CREATE TABLE alerted (
    key TEXT PRIMARY KEY
);

-- Effects committed with the state that produced them, deleted once delivered.
CREATE TABLE outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    effect TEXT NOT NULL
);
