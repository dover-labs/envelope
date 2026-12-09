//! Anchor batches and receipts (spec sec. 7) and their confirmation.

use crate::digest::{Domain, Id};
use crate::json::{obj, parse_timestamp, Value};
use crate::keys::{b64, b64_decode_strict};
use crate::merkle::{self, Proof};
use crate::policy::Policy;
use crate::tlog;

/// Merkle root and per-position proofs for an anchor batch (spec sec. 7.1).
pub fn batch(ids: &[Id]) -> Result<(Id, Vec<Proof>), &'static str> {
    if ids.is_empty() {
        return Err("empty batch");
    }
    let mut sorted = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != ids.len() {
        return Err("batch repeats an identifier");
    }
    let d = Domain::envelope();
    let root = merkle::counted_root(&d, ids).expect("non-empty");
    let proofs = (0..ids.len()).map(|i| merkle::prove(&d, ids, i).expect("in range")).collect();
    Ok((root, proofs))
}

/// An anchor receipt, `envelope.anchor/1` (spec sec. 7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReceipt {
    pub anchored_root: Id,
    pub count: u64,
    pub log_type: String,
    pub log_id: String,
    pub entry: Value,
    pub anchored_at: String,
}

impl AnchorReceipt {
    pub fn to_value(&self) -> Value {
        obj([
            ("schema", Value::from("envelope.anchor/1")),
            ("anchored_root", Value::from(self.anchored_root.as_str())),
            ("count", Value::Int(self.count as i64)),
            ("log", obj([("type", Value::from(self.log_type.clone())), ("id", Value::from(self.log_id.clone()))])),
            ("entry", self.entry.clone()),
            ("anchored_at", Value::from(self.anchored_at.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<AnchorReceipt, String> {
        let m = v.as_obj().ok_or("receipt is not an object")?;
        let keys = ["schema", "anchored_root", "count", "log", "entry", "anchored_at"];
        if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
            return Err("receipt must have exactly schema, anchored_root, count, log, entry, anchored_at".into());
        }
        if m["schema"].as_str() != Some("envelope.anchor/1") {
            return Err("receipt schema".into());
        }
        let anchored_root = m["anchored_root"].as_str().and_then(Id::parse).ok_or("anchored_root")?;
        let count = m["count"].as_int().filter(|c| *c >= 1).ok_or("count must be >= 1")? as u64;
        let log = m["log"].as_obj().ok_or("log")?;
        if log.len() != 2 {
            return Err("log must have type and id".into());
        }
        let log_type = log.get("type").and_then(Value::as_str).ok_or("log type")?.to_string();
        let log_id = log.get("id").and_then(Value::as_str).ok_or("log id")?.to_string();
        let anchored_at = m["anchored_at"].as_str().ok_or("anchored_at")?.to_string();
        if parse_timestamp(&anchored_at).is_none() {
            return Err("anchored_at is not a timestamp".into());
        }
        if m["entry"].as_obj().is_none() {
            return Err("entry must be an object".into());
        }
        Ok(AnchorReceipt { anchored_root, count, log_type, log_id, entry: m["entry"].clone(), anchored_at })
    }

    pub fn id(&self) -> Id {
        Domain::envelope().digest("anchor", &self.to_value()).expect("canonical")
    }
}

/// Outcome of confirming one anchor for one subject (spec sec. 7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorStatus {
    /// Confirmed, with the time bound in seconds since the epoch.
    Confirmed { time_bound: i64 },
    /// Well-formed, but the log entry could not be confirmed (for example, no chain client).
    Unconfirmed(String),
    /// The log type is not implemented.
    Unsupported(String),
    /// Malformed, or the proof or log evidence does not check out.
    Invalid(String),
}

/// Confirms `chain` anchors. Implementations decide how they reach the chain; an
/// offline verifier has none, and chain anchors stay unconfirmed.
pub trait ChainClient {
    /// Check the entry against the chain (spec sec. 7.5) and return the time bound in
    /// seconds: the timestamp of the checkpoint that finalized the transaction,
    /// derived from the chain itself. `package` is the package the policy pins.
    fn confirm(&self, receipt: &AnchorReceipt, package: &str) -> Result<i64, String>;
}

/// Build the `entry` of an `envelope-log` receipt.
pub fn envelope_log_entry(leaf_index: u64, checkpoint_note: &str, inclusion: &[[u8; 32]]) -> Value {
    obj([
        ("leaf_index", Value::Int(leaf_index as i64)),
        ("checkpoint", Value::from(checkpoint_note)),
        ("inclusion", Value::Arr(inclusion.iter().map(|h| Value::from(b64(h))).collect())),
    ])
}

/// Confirm that `subject` is anchored by `receipt`, using `proof` for the batch
/// inclusion, under `policy`.
pub fn confirm(receipt: &AnchorReceipt, subject: &Id, proof: &Proof, policy: Option<&Policy>, chain: Option<&dyn ChainClient>) -> AnchorStatus {
    if proof.count != receipt.count {
        return AnchorStatus::Invalid("proof count differs from receipt count".into());
    }
    if !merkle::verify_counted(&Domain::envelope(), &receipt.anchored_root, subject, proof) {
        return AnchorStatus::Invalid("subject is not in the anchored batch".into());
    }
    let accepted = policy.and_then(|p| p.log(&receipt.log_type, &receipt.log_id));
    match receipt.log_type.as_str() {
        "envelope-log" => {
            let Some(lp) = accepted else {
                return AnchorStatus::Unconfirmed("log not accepted by the policy".into());
            };
            let Some(log_key) = &lp.log_key else {
                return AnchorStatus::Unconfirmed("policy gives no log key".into());
            };
            let e = match receipt.entry.as_obj() {
                Some(e) if e.len() == 3 => e,
                _ => return AnchorStatus::Invalid("envelope-log entry must have leaf_index, checkpoint, inclusion".into()),
            };
            let (Some(idx), Some(note), Some(incl)) = (
                e.get("leaf_index").and_then(Value::as_int),
                e.get("checkpoint").and_then(Value::as_str),
                e.get("inclusion").and_then(Value::as_arr),
            ) else {
                return AnchorStatus::Invalid("envelope-log entry members".into());
            };
            if idx < 0 {
                return AnchorStatus::Invalid("negative leaf_index".into());
            }
            let mut path = Vec::new();
            for h in incl {
                match h.as_str().and_then(b64_decode_strict).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                    Some(x) => path.push(x),
                    None => return AnchorStatus::Invalid("malformed inclusion hash".into()),
                }
            }
            if lp.witness_threshold == 0 {
                return AnchorStatus::Unconfirmed("policy requires no witness, so the log gives no time bound".into());
            }
            let v = match tlog::verify_checkpoint(note, &receipt.log_id, log_key, &lp.witnesses, lp.witness_threshold) {
                Ok(v) => v,
                Err(e) => return AnchorStatus::Invalid(format!("checkpoint: {e}")),
            };
            let leaf = tlog::leaf_hash(receipt.anchored_root.as_str().as_bytes());
            if !tlog::verify_inclusion(&leaf, idx as u64, v.checkpoint.size, &path, &v.checkpoint.root) {
                return AnchorStatus::Invalid("log inclusion proof fails".into());
            }
            match v.time_bound(lp.witness_threshold) {
                Some(t) => match i64::try_from(t) {
                    Ok(ts) => AnchorStatus::Confirmed { time_bound: ts },
                    Err(_) => AnchorStatus::Invalid("witness timestamp out of range".into()),
                },
                None => AnchorStatus::Unconfirmed("no time bound".into()),
            }
        }
        "chain" => {
            let Some(lp) = accepted else {
                return AnchorStatus::Unconfirmed("chain not accepted by the policy".into());
            };
            let Some(pkg) = lp.package.as_deref() else {
                return AnchorStatus::Unconfirmed("policy pins no package".into());
            };
            if receipt.entry.get("package").and_then(Value::as_str) != Some(pkg) {
                return AnchorStatus::Invalid("receipt package differs from the pinned package".into());
            }
            match chain {
                None => AnchorStatus::Unconfirmed("no chain client".into()),
                Some(c) => match c.confirm(receipt, pkg) {
                    Ok(t) => AnchorStatus::Confirmed { time_bound: t },
                    Err(e) => AnchorStatus::Invalid(format!("chain: {e}")),
                },
            }
        }
        other => AnchorStatus::Unsupported(format!("log type {other}")),
    }
}
