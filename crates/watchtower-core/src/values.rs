//! Extension values: every value is a reference (`instance.X`, `state.X`) or a literal,
//! never arithmetic. Arithmetic belongs in the covenant, which decides, or a plugin, which
//! advises, so the extension never has to define numeric semantics.

use std::collections::BTreeMap;
use std::fmt;

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Named string values: an instance's fields, a UTXO's state params, an action's params.
/// Integers are decimal and bytes are hex, as the manifest writes them.
pub type Fields = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `instance.X`: instance field `X`, with announced updates applied.
    Instance(String),
    /// `state.X`: state param `X` of the UTXO in hand.
    State(String),
    /// A decimal or `0x` hex literal.
    Literal(String),
}

impl Value {
    pub fn parse(text: &str) -> Result<Value> {
        let name = |n: &str| {
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                Ok(n.to_string())
            } else {
                Err(anyhow!("{text:?}: {n:?} is not a field name"))
            }
        };
        if let Some(n) = text.strip_prefix("instance.") {
            return Ok(Value::Instance(name(n)?));
        }
        if let Some(n) = text.strip_prefix("state.") {
            return Ok(Value::State(name(n)?));
        }
        let hex = text.strip_prefix("0x").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let decimal = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        if hex || decimal {
            return Ok(Value::Literal(text.to_string()));
        }
        bail!("{text:?} is not instance.X, state.X, a decimal or a 0x hex literal")
    }

    pub fn resolve(&self, instance: &Fields, state: &Fields) -> Result<String> {
        match self {
            Value::Instance(n) => instance.get(n).cloned().ok_or_else(|| anyhow!("the instance has no field {n}")),
            Value::State(n) => state.get(n).cloned().ok_or_else(|| anyhow!("the state has no param {n}")),
            Value::Literal(v) => Ok(v.clone()),
        }
    }

    /// The state param this value reads, if it reads one.
    pub fn state_param(&self) -> Option<&str> {
        match self {
            Value::State(n) => Some(n),
            _ => None,
        }
    }

    /// The instance field this value reads, if it reads one.
    pub fn instance_field(&self) -> Option<&str> {
        match self {
            Value::Instance(n) => Some(n),
            _ => None,
        }
    }

    pub fn resolve_u64(&self, instance: &Fields, state: &Fields) -> Result<u64> {
        let v = self.resolve(instance, state)?;
        v.parse().map_err(|_| anyhow!("{self} = {v:?} is not a decimal integer"))
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Instance(n) => write!(f, "instance.{n}"),
            Value::State(n) => write!(f, "state.{n}"),
            Value::Literal(v) => f.write_str(v),
        }
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
        let text = String::deserialize(d)?;
        Value::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Resolve each value of a map.
pub fn resolve_all(values: &BTreeMap<String, Value>, instance: &Fields, state: &Fields) -> Result<Fields> {
    values
        .iter()
        .map(|(k, v)| Ok((k.clone(), v.resolve(instance, state).map_err(|e| anyhow!("{k}: {e}"))?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms() {
        assert_eq!(Value::parse("instance.ROOT_KEY").unwrap(), Value::Instance("ROOT_KEY".into()));
        assert_eq!(Value::parse("state.CLAIM_PRICE").unwrap(), Value::State("CLAIM_PRICE".into()));
        assert_eq!(Value::parse("42").unwrap(), Value::Literal("42".into()));
        assert_eq!(Value::parse("0x0a").unwrap(), Value::Literal("0x0a".into()));
        for bad in ["", "instance.", "state.a-b", "1 + 2", "-1", "0x", "0xg", "params.X", "1.5"] {
            assert!(Value::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolution() {
        let instance = Fields::from([("A".into(), "1".into())]);
        let state = Fields::from([("B".into(), "2".into())]);
        assert_eq!(Value::parse("instance.A").unwrap().resolve(&instance, &state).unwrap(), "1");
        assert_eq!(Value::parse("state.B").unwrap().resolve_u64(&instance, &state).unwrap(), 2);
        assert!(Value::parse("state.A").unwrap().resolve(&instance, &state).is_err());
        assert!(Value::parse("0x01").unwrap().resolve_u64(&instance, &state).is_err());
    }
}
