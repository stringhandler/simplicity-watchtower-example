//! The watch extension's JSON Schema, `schemas/watch-extension-v1.schema.json`, is the source
//! of truth for the file's shape. These tests hold the parser to it: each case runs through
//! both, and they must agree. The exceptions are the load checks a schema can't express (the
//! manifest pin, tag uniqueness, ...), which the schema accepts and the parser rejects.

use std::path::{Path, PathBuf};

use elements::hashes::{sha256, Hash};
use serde_json::{json, Value};
use watchtower_core::WatchExtension;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn validator() -> jsonschema::Validator {
    let schema = read_json(&repo().join("schemas/watch-extension-v1.schema.json"));
    jsonschema::meta::validate(&schema).expect("the schema is a valid JSON Schema");
    jsonschema::draft7::new(&schema).unwrap()
}

/// Every `*.watch.json` under `dir`.
fn extensions_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            extensions_under(&path, out);
        } else if path.to_string_lossy().ends_with(".watch.json") {
            out.push(path);
        }
    }
}

/// lending_v5's watch extension, a copy kept as a fixture.
fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lending_v5.watch.json")
}

/// The fixture, and any extension under `examples/`, conform to the schema. Only the shape:
/// a fetched contract's manifest pin is `watchtower check`'s business.
#[test]
fn extensions_conform() {
    let schema = validator();
    let mut found = vec![fixture()];
    extensions_under(&repo().join("examples"), &mut found);
    for path in found {
        let doc = read_json(&path);
        let errors: Vec<String> = schema.iter_errors(&doc).map(|e| format!("{} at {}", e, e.instance_path())).collect();
        assert!(errors.is_empty(), "{}: {errors:#?}", path.display());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Both accept.
    Valid,
    /// Both reject.
    Invalid,
    /// The schema accepts; loading rejects with an error containing this text.
    LoadCheck(&'static str),
}
use Expect::*;

struct Cases {
    schema: jsonschema::Validator,
    dir: tempfile::TempDir,
    base: Value,
    failures: Vec<String>,
}

impl Cases {
    fn new() -> Cases {
        let dir = tempfile::tempdir().unwrap();
        let manifest = b"{\"stand-in\": true}";
        std::fs::write(dir.path().join("txmanifest.json"), manifest).unwrap();
        let mut base = read_json(&fixture());
        base["manifest"]["sha256"] = json!(hex::encode(sha256::Hash::hash(manifest).to_byte_array()));
        Cases { schema: validator(), dir, base, failures: Vec::new() }
    }

    fn case(&mut self, name: &str, expect: Expect, edit: impl FnOnce(&mut Value)) {
        let mut doc = self.base.clone();
        edit(&mut doc);
        let by_schema = self.schema.is_valid(&doc);
        let path = self.dir.path().join("txmanifest.watch.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        let by_parser = WatchExtension::load(&path).map_err(|e| format!("{e:#}"));
        let ok = match expect {
            Valid => by_schema && by_parser.is_ok(),
            Invalid => !by_schema && by_parser.is_err(),
            LoadCheck(text) => by_schema && by_parser.as_ref().is_err_and(|e| e.contains(text)),
        };
        if !ok {
            self.failures.push(format!(
                "{name}: expected {expect:?}; schema {}, parser {}",
                if by_schema { "accepts" } else { "rejects" },
                match &by_parser {
                    Ok(_) => "accepts".to_string(),
                    Err(e) => format!("rejects ({e})"),
                }
            ));
        }
    }
}

/// Set the value at a JSON pointer, inserting the key if it's missing.
fn set(doc: &mut Value, ptr: &str, v: Value) {
    let (parent, key) = ptr.rsplit_once('/').unwrap();
    match doc.pointer_mut(parent).unwrap_or_else(|| panic!("no {parent}")) {
        Value::Object(m) => {
            m.insert(key.to_string(), v);
        }
        Value::Array(a) => a[key.parse::<usize>().unwrap()] = v,
        other => panic!("{parent} is {other}"),
    }
}

fn remove(doc: &mut Value, ptr: &str) {
    let (parent, key) = ptr.rsplit_once('/').unwrap();
    let removed = doc.pointer_mut(parent).and_then(Value::as_object_mut).and_then(|m| m.remove(key));
    assert!(removed.is_some(), "no {ptr}");
}

const CH: &str = "/windows/0";
const FO: &str = "/track/0";
const IA: &str = "/instance_announcements";

/// Two instance announcements, with tags the fixture's track and window don't use.
fn instance_announcements() -> Value {
    json!([
        { "tag": 3, "announce": [{ "name": "ROOT_KEY", "type": "bytes32" }, { "name": "FEE_ASSET_ID", "type": "asset_id" }] },
        { "tag": 4, "announce": [{ "name": "MAX_FUTURE_SECONDS", "type": "u32" }] }
    ])
}

#[test]
fn the_parser_agrees_with_the_schema() {
    let mut c = Cases::new();

    // Accepted.
    c.case("the lending example", Valid, |_| {});
    c.case("only what's required", Valid, |d| {
        remove(d, "/$comment");
        remove(d, "/track");
        for p in ["fee_output", "plugin", "plugin_may_veto", "respond/params", "respond/instance_updates", "oracle/prefix", "oracle/newer_than"] {
            remove(d, &format!("{CH}/{p}"));
        }
    });
    c.case("nulls for optional fields", Valid, |d| {
        set(d, &format!("{CH}/fee_output"), Value::Null);
        set(d, &format!("{CH}/oracle/newer_than"), Value::Null);
        set(d, &format!("{CH}/plugin"), Value::Null);
    });
    c.case("a tracked state that doesn't announce", Valid, |d| {
        set(d, FO, json!({ "utxo_type": "lending_collateral_active" }));
    });
    c.case("a tracked state with a null tag", Valid, |d| {
        set(d, FO, json!({ "utxo_type": "lending_collateral_active", "tag": null, "announce": [], "instance_updates": {} }));
    });
    c.case("a tag with an empty layout", Valid, |d| {
        set(d, &format!("{FO}/announce"), json!([]));
        set(d, &format!("{FO}/instance_updates"), json!({}));
    });
    c.case("a window without an announcement, with a plugin", Valid, |d| {
        remove(d, &format!("{CH}/tag"));
        remove(d, &format!("{CH}/announce"));
        set(d, &format!("{CH}/plugin"), json!("recover.rhai"));
    });
    c.case("a plugin may name state params it recovers", Valid, |d| {
        set(d, &format!("{CH}/plugin"), json!("recover.rhai"));
        set(d, &format!("{CH}/oracle/newer_than"), json!("state.ANYTHING"));
    });
    c.case("literals", Valid, |d| {
        set(d, &format!("{CH}/deadline_blocks"), json!("144"));
        set(d, &format!("{CH}/fee_output/script_hash"), json!("0xDEADbeef"));
    });
    c.case("tags 3 and 255", Valid, |d| {
        set(d, &format!("{CH}/tag"), json!(3));
        set(d, &format!("{FO}/tag"), json!(255));
    });
    c.case("a sha256: prefix on the pin", Valid, |d| {
        let pin = d["manifest"]["sha256"].as_str().unwrap().to_string();
        set(d, "/manifest/sha256", json!(format!("sha256:{pin}")));
    });
    c.case("every field type", Valid, |d| {
        set(
            d,
            &format!("{FO}/announce"),
            json!([
                { "name": "A", "type": "u8" }, { "name": "B", "type": "u16" },
                { "name": "C", "type": "u32" }, { "name": "CURRENT_DEBT", "type": "u64" },
                { "name": "E", "type": "bytes32" }
            ]),
        );
    });

    c.case("an asset_id field", Valid, |d| {
        set(d, &format!("{FO}/announce"), json!([{ "name": "CURRENT_DEBT", "type": "u64" }, { "name": "E", "type": "asset_id" }]));
    });
    c.case("instance announcements", Valid, |d| {
        set(d, IA, instance_announcements());
    });
    c.case("no instance announcements", Valid, |d| set(d, IA, json!([])));

    // Rejected by both.
    c.case("watch_version 2", Invalid, |d| set(d, "/watch_version", json!(2)));
    c.case("instance_announcements null", Invalid, |d| set(d, IA, Value::Null));
    c.case("an instance announcement without a tag", Invalid, |d| {
        set(d, IA, instance_announcements());
        remove(d, &format!("{IA}/0/tag"));
    });
    c.case("an instance announcement with tag 0", Invalid, |d| {
        set(d, IA, instance_announcements());
        set(d, &format!("{IA}/0/tag"), json!(0));
    });
    c.case("an instance announcement that announces nothing", Invalid, |d| {
        set(d, IA, instance_announcements());
        set(d, &format!("{IA}/0/announce"), json!([]));
    });
    c.case("an unknown field in an instance announcement", Invalid, |d| {
        set(d, IA, instance_announcements());
        set(d, &format!("{IA}/0/unknown"), json!(1));
    });
    for field in ["watch_version", "manifest", "template", "windows"] {
        c.case(&format!("no {field}"), Invalid, |d| remove(d, &format!("/{field}")));
    }
    for field in ["utxo_type", "respond", "oracle", "deadline_blocks"] {
        c.case(&format!("a window without {field}"), Invalid, |d| remove(d, &format!("{CH}/{field}")));
    }
    for field in ["codec", "feed", "root_key", "max_future_seconds"] {
        c.case(&format!("an oracle without {field}"), Invalid, |d| remove(d, &format!("{CH}/oracle/{field}")));
    }
    c.case("a respond without action", Invalid, |d| remove(d, &format!("{CH}/respond/action")));
    c.case("a track without utxo_type", Invalid, |d| remove(d, &format!("{FO}/utxo_type")));
    c.case("a manifest without sha256", Invalid, |d| remove(d, "/manifest/sha256"));
    c.case("no windows", Invalid, |d| set(d, "/windows", json!([])));
    for obj in ["", "/manifest", FO, "/track/0/announce/0", CH, "/windows/0/respond", "/windows/0/oracle", "/windows/0/fee_output"] {
        c.case(&format!("an unknown field in {obj:?}"), Invalid, |d| set(d, &format!("{obj}/unknown"), json!(1)));
    }
    c.case("a $schema key", Invalid, |d| set(d, "/$schema", json!("watch-extension-v1.schema.json")));
    c.case("another codec", Invalid, |d| set(d, &format!("{CH}/oracle/codec"), json!("mycelia-v1")));
    c.case("a u128 field", Invalid, |d| set(d, &format!("{CH}/announce/0/type"), json!("u128")));
    for tag in [json!(0), json!(256), json!(-1), json!("1")] {
        c.case(&format!("tag {tag}"), Invalid, |d| set(d, &format!("{CH}/tag"), tag));
    }
    for v in ["instance.WINDOW_BLOCKS * 2", "", "instance.", "state.a-b", "-1", "0x", "0xg", "params.X", "1.5", "0X0a"] {
        c.case(&format!("value {v:?}"), Invalid, |d| set(d, &format!("{CH}/deadline_blocks"), json!(v)));
    }
    c.case("a value as a JSON number", Invalid, |d| set(d, &format!("{CH}/deadline_blocks"), json!(144)));
    c.case("an announcement without a tag", Invalid, |d| remove(d, &format!("{CH}/tag")));
    c.case("an announcement with a null tag", Invalid, |d| set(d, &format!("{CH}/tag"), Value::Null));
    c.case("no announcement and no plugin", Invalid, |d| {
        remove(d, &format!("{CH}/tag"));
        remove(d, &format!("{CH}/announce"));
    });
    c.case("track instance_updates without a tag", Invalid, |d| {
        remove(d, &format!("{FO}/tag"));
        remove(d, &format!("{FO}/announce"));
    });
    c.case("a short pin", Invalid, |d| set(d, "/manifest/sha256", json!("00ff")));
    c.case("a doubled sha256: prefix", Invalid, |d| {
        let pin = d["manifest"]["sha256"].as_str().unwrap().to_string();
        set(d, "/manifest/sha256", json!(format!("sha256:sha256:{pin}")));
    });
    c.case("a pin that isn't hex", Invalid, |d| set(d, "/manifest/sha256", json!("zz".repeat(32))));
    c.case("plugin_may_veto as a string", Invalid, |d| set(d, &format!("{CH}/plugin_may_veto"), json!("yes")));
    c.case("plugin_may_veto null", Invalid, |d| set(d, &format!("{CH}/plugin_may_veto"), Value::Null));
    c.case("track null", Invalid, |d| set(d, "/track", Value::Null));
    c.case("prefix null", Invalid, |d| set(d, &format!("{CH}/oracle/prefix"), Value::Null));
    c.case("a $comment that isn't a string", Invalid, |d| set(d, "/$comment", json!(1)));
    c.case("an empty fee_output", Invalid, |d| set(d, &format!("{CH}/fee_output"), json!({})));

    // Load checks: beyond a schema.
    c.case("a pin that doesn't match", LoadCheck("re-pin"), |d| set(d, "/manifest/sha256", json!("ab".repeat(32))));
    c.case("a tag used twice", LoadCheck("tag 1 is used twice"), |d| set(d, &format!("{FO}/tag"), json!(1)));
    c.case("a param announced twice", LoadCheck("announce lists CLAIM_PRICE twice"), |d| {
        set(d, &format!("{CH}/announce/0/name"), json!("CLAIM_PRICE"));
    });
    c.case("an announcement too big for one push", LoadCheck("fit one push"), |d| {
        set(
            d,
            &format!("{FO}/announce"),
            json!([
                { "name": "A", "type": "bytes32" }, { "name": "B", "type": "bytes32" },
                { "name": "CURRENT_DEBT", "type": "u64" }
            ]),
        );
    });
    c.case("state.X that isn't announced", LoadCheck("state.CLAIM_TIME is not announced"), |d| {
        set(d, &format!("{CH}/oracle/newer_than"), json!("state.CLAIM_TIME"));
    });
    c.case("a type both tracked and a window", LoadCheck("both tracked and a window"), |d| {
        set(d, &format!("{FO}/utxo_type"), json!("lending_collateral_liquidating"));
    });
    c.case("an instance announcement with a window's tag", LoadCheck("tag 1 is used twice"), |d| {
        set(d, IA, instance_announcements());
        set(d, &format!("{IA}/0/tag"), json!(1));
    });
    c.case("an instance field announced twice", LoadCheck("MAX_FUTURE_SECONDS is announced twice"), |d| {
        set(d, IA, instance_announcements());
        set(d, &format!("{IA}/0/announce/0/name"), json!("MAX_FUTURE_SECONDS"));
    });
    c.case("an instance announcement too big for one push", LoadCheck("fit one push"), |d| {
        set(d, IA, instance_announcements());
        set(
            d,
            &format!("{IA}/0/announce"),
            json!([{ "name": "A", "type": "bytes32" }, { "name": "B", "type": "bytes32" }, { "name": "C", "type": "u64" }]),
        );
    });

    assert!(c.failures.is_empty(), "the parser and the schema disagree:\n{}", c.failures.join("\n"));
}
