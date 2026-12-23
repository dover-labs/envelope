//! Namespaces, kinds, digests and identifiers (spec sec. 3.1-3.2).

use crate::json::Value;
use sha2::{Digest, Sha256};

/// A namespace and major version, which together give the domain prefix
/// `ns || "/v" || major || "/"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    ns: String,
    major: u32,
}

impl Domain {
    /// Build a domain, checking the namespace grammar `^[a-z][a-z0-9-]{0,31}$`.
    pub fn new(ns: &str, major: u32) -> Result<Self, &'static str> {
        if !valid_ns(ns) {
            return Err("invalid namespace");
        }
        if major == 0 {
            return Err("major version must be positive");
        }
        Ok(Domain { ns: ns.to_string(), major })
    }
    /// Envelope's own domain, `envelope/v1/`.
    pub fn envelope() -> Self {
        Domain { ns: "envelope".into(), major: 1 }
    }
    pub fn ns(&self) -> &str {
        &self.ns
    }
    pub fn major(&self) -> u32 {
        self.major
    }
    /// The ASCII domain prefix.
    pub fn prefix(&self) -> Vec<u8> {
        format!("{}/v{}/", self.ns, self.major).into_bytes()
    }
    /// `digest(ns, major, kind, value)` over the canonical bytes of `value`.
    pub fn digest(&self, kind: &str, value: &Value) -> Result<Id, &'static str> {
        let bytes = crate::json::canonical(value).map_err(|_| "value is not canonicalizable")?;
        self.digest_bytes(kind, &bytes)
    }
    /// Digest of already-canonical bytes.
    pub fn digest_bytes(&self, kind: &str, canonical_bytes: &[u8]) -> Result<Id, &'static str> {
        if !valid_kind(kind) {
            return Err("invalid kind");
        }
        let mut h = Sha256::new();
        h.update(self.prefix());
        h.update(kind.as_bytes());
        h.update([0u8]);
        h.update(canonical_bytes);
        Ok(Id::from_hash(h.finalize().into()))
    }
}

pub fn valid_ns(ns: &str) -> bool {
    let b = ns.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn valid_kind(kind: &str) -> bool {
    let b = kind.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

/// An identifier: `"sha256:" || 64 lowercase hex`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(String);

impl Id {
    pub fn from_hash(h: [u8; 32]) -> Self {
        Id(format!("sha256:{}", hex(&h)))
    }
    /// Parse and validate an identifier string.
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("sha256:")?;
        if rest.len() == 64 && rest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            Some(Id(s.to_string()))
        } else {
            None
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The 32 raw hash bytes.
    pub fn hash_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        unhex_into(&self.0[7..], &mut out).expect("validated id");
        out
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

/// Decode lowercase hex only (the canonical form everywhere in Envelope).
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = vec![0u8; s.len() / 2];
    unhex_into(s, &mut out)?;
    Some(out)
}

fn unhex_into(s: &str, out: &mut [u8]) -> Option<()> {
    let b = s.as_bytes();
    if b.len() != out.len() * 2 {
        return None;
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    for (k, o) in out.iter_mut().enumerate() {
        *o = (val(b[2 * k])? << 4) | val(b[2 * k + 1])?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_str;

    #[test]
    fn cem_canonical_example_digest() {
        let v = parse_str("{\"b\":[1,true,null],\"a\":\"ç\\t\"}").unwrap();
        let d = Domain::new("cem", 1).unwrap().digest("test", &v).unwrap();
        assert_eq!(d.as_str(), "sha256:0a77f16b9af2f9d4b84a0bd0dffa788269ea2c1505e0c306e07aea15dc546bb7");
    }

    #[test]
    fn grammars() {
        assert!(Domain::new("brbr", 1).is_ok());
        assert!(Domain::new("Brbr", 1).is_err());
        assert!(Domain::new("1x", 1).is_err());
        assert!(Domain::new("cem", 0).is_err());
        assert!(valid_kind("raw-sample") && valid_kind("derived-inputs") && valid_kind("data-redaction"));
        assert!(!valid_kind("") && !valid_kind("A") && !valid_kind("a b"));
        assert!(Id::parse("sha256:0a77f16b9af2f9d4b84a0bd0dffa788269ea2c1505e0c306e07aea15dc546bb7").is_some());
        assert!(Id::parse("sha256:0A77f16b9af2f9d4b84a0bd0dffa788269ea2c1505e0c306e07aea15dc546bb7").is_none());
    }
}
