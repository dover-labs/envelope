//! Trust properties and policies (spec sec. 12).

use crate::digest::{Domain, Id};
use crate::json::Value;
use crate::keys::valid_key_id;
use crate::tlog::VKey;

/// The five trust properties (spec sec. 12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Property {
    Signed,
    Reproduced,
    Anchored,
    Attested,
    InputsAttested,
    Cosigned,
}

impl Property {
    pub fn name(&self) -> &'static str {
        match self {
            Property::Signed => "signed",
            Property::Reproduced => "reproduced",
            Property::Anchored => "anchored",
            Property::Attested => "attested",
            Property::InputsAttested => "inputs_attested",
            Property::Cosigned => "cosigned",
        }
    }
    pub fn parse(s: &str) -> Option<Property> {
        Some(match s {
            "signed" => Property::Signed,
            "reproduced" => Property::Reproduced,
            "anchored" => Property::Anchored,
            "attested" => Property::Attested,
            "inputs_attested" => Property::InputsAttested,
            "cosigned" => Property::Cosigned,
            _ => return None,
        })
    }
}

/// An accepted log (spec sec. 12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogPolicy {
    pub log_type: String,
    pub id: String,
    /// Required for `envelope-log`; `None` for chain logs.
    pub log_key: Option<VKey>,
    pub witnesses: Vec<VKey>,
    pub witness_threshold: usize,
    /// For `chain` logs: the pinned anchor package (spec sec. 7.5).
    pub package: Option<String>,
}

/// An accepted attestation type and its measurement allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationPolicy {
    pub att_type: String,
    pub measurements: Vec<String>,
    /// How long an enclave-key attestation stays usable (spec sec. 9.3).
    pub max_age_seconds: i64,
}

/// A parsed `envelope.policy/1`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Policy {
    pub min_level: Option<u8>,
    pub require: Vec<Property>,
    /// Key classes whose signatures count toward `signed`; `None` accepts every resolved key.
    pub signer_classes: Option<Vec<String>>,
    pub logs: Vec<LogPolicy>,
    /// Distinct accepted logs that must confirm an anchor (spec sec. 12.3).
    pub log_threshold: usize,
    pub attestations: Vec<AttestationPolicy>,
    pub cosigner_keys: Vec<String>,
    pub cosigner_threshold: usize,
    pub profile: Option<Value>,
    /// The policy document as given, for its digest.
    pub source: Option<Value>,
}

impl Policy {
    /// Parse a policy document, rejecting unknown members and malformed entries.
    pub fn from_value(v: &Value) -> Result<Policy, String> {
        let m = v.as_obj().ok_or("policy is not an object")?;
        let allowed = ["schema", "min_level", "require", "signer_classes", "logs", "log_threshold", "attestations", "cosigners", "profile"];
        if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(format!("unknown policy member {k}"));
        }
        if m.len() != allowed.len() {
            return Err("policy must have every member (use null or [] for none)".into());
        }
        if m["schema"].as_str() != Some("envelope.policy/1") {
            return Err("policy schema must be envelope.policy/1".into());
        }
        let min_level = match &m["min_level"] {
            Value::Null => None,
            Value::Int(n) if (0..=4).contains(n) => Some(*n as u8),
            _ => return Err("min_level must be 0-4 or null".into()),
        };
        let mut require = Vec::new();
        for r in m["require"].as_arr().ok_or("require must be an array")? {
            let p = r.as_str().and_then(Property::parse).ok_or("unknown property in require")?;
            if require.contains(&p) {
                return Err("require repeats a property".into());
            }
            require.push(p);
        }
        let mut logs = Vec::new();
        for l in m["logs"].as_arr().ok_or("logs must be an array")? {
            let lm = l.as_obj().ok_or("log entry is not an object")?;
            let keys = ["type", "id", "log_key", "witnesses", "witness_threshold", "package"];
            if lm.len() != keys.len() || !keys.iter().all(|k| lm.contains_key(*k)) {
                return Err("log entry must have type, id, log_key, witnesses, witness_threshold, package".into());
            }
            let log_type = lm["type"].as_str().ok_or("log type")?.to_string();
            let id = lm["id"].as_str().ok_or("log id")?.to_string();
            let log_key = match &lm["log_key"] {
                Value::Null => None,
                Value::Str(s) => Some(VKey::parse(s).ok_or("malformed log_key")?),
                _ => return Err("log_key must be a string or null".into()),
            };
            if log_type == "envelope-log" && log_key.is_none() {
                return Err("envelope-log entries need a log_key".into());
            }
            let mut witnesses = Vec::new();
            for w in lm["witnesses"].as_arr().ok_or("witnesses must be an array")? {
                witnesses.push(VKey::parse(w.as_str().ok_or("witness vkey")?).ok_or("malformed witness vkey")?);
            }
            let wt = lm["witness_threshold"].as_int().ok_or("witness_threshold")?;
            if wt < 0 || wt as usize > witnesses.len() {
                return Err("witness_threshold out of range".into());
            }
            let package = match &lm["package"] {
                Value::Null => None,
                Value::Str(s) => Some(s.clone()),
                _ => return Err("package must be a string or null".into()),
            };
            match log_type.as_str() {
                "envelope-log" if wt < 1 || package.is_some() => {
                    return Err("envelope-log entries need witness_threshold >= 1 and a null package".into())
                }
                "chain" if package.is_none() || log_key.is_some() || !witnesses.is_empty() || wt != 0 => {
                    return Err("chain entries need a package, a null log_key, no witnesses and witness_threshold 0".into())
                }
                _ => {}
            }
            if logs.iter().any(|x: &LogPolicy| x.log_type == log_type && x.id == id) {
                return Err("logs repeats a log".into());
            }
            logs.push(LogPolicy { log_type, id, log_key, witnesses, witness_threshold: wt as usize, package });
        }
        let mut attestations = Vec::new();
        for a in m["attestations"].as_arr().ok_or("attestations must be an array")? {
            let am = a.as_obj().ok_or("attestation entry")?;
            if am.len() != 3 {
                return Err("attestation entry must have type, measurements and max_age_seconds".into());
            }
            let max_age_seconds = am.get("max_age_seconds").and_then(Value::as_int).filter(|a| *a >= 0).ok_or("max_age_seconds")?;
            let att_type = am.get("type").and_then(Value::as_str).ok_or("attestation type")?.to_string();
            let measurements = am
                .get("measurements")
                .and_then(Value::as_arr)
                .ok_or("measurements")?
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or("measurement must be a string"))
                .collect::<Result<Vec<_>, _>>()?;
            attestations.push(AttestationPolicy { att_type, measurements, max_age_seconds });
        }
        let cm = m["cosigners"].as_obj().ok_or("cosigners must be an object")?;
        if cm.len() != 2 {
            return Err("cosigners must have keys and threshold".into());
        }
        let cosigner_keys = cm
            .get("keys")
            .and_then(Value::as_arr)
            .ok_or("cosigner keys")?
            .iter()
            .map(|x| match x.as_str() {
                Some(s) if valid_key_id(s) => Ok(s.to_string()),
                _ => Err("cosigner key must be a key id"),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let ct = cm.get("threshold").and_then(Value::as_int).ok_or("cosigner threshold")?;
        if ct < 1 {
            return Err("cosigner threshold must be at least 1".into());
        }
        let signer_classes = match &m["signer_classes"] {
            Value::Null => None,
            Value::Arr(a) => Some(
                a.iter()
                    .map(|x| x.as_str().map(str::to_string).ok_or("signer class must be a string"))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            _ => return Err("signer_classes must be an array or null".into()),
        };
        let log_threshold = m["log_threshold"].as_int().filter(|t| *t >= 1).ok_or("log_threshold must be >= 1")? as usize;
        if log_threshold > logs.len().max(1) {
            return Err("log_threshold exceeds the number of logs".into());
        }
        let profile = match &m["profile"] {
            Value::Null => None,
            other => Some(other.clone()),
        };
        Ok(Policy {
            min_level,
            require,
            signer_classes,
            logs,
            log_threshold,
            attestations,
            cosigner_keys,
            cosigner_threshold: ct as usize,
            profile,
            source: Some(v.clone()),
        })
    }

    /// `digest("envelope", 1, "policy", policy)`.
    pub fn digest(&self) -> Option<Id> {
        self.source.as_ref().and_then(|v| Domain::envelope().digest("policy", v).ok())
    }

    pub fn log(&self, log_type: &str, id: &str) -> Option<&LogPolicy> {
        self.logs.iter().find(|l| l.log_type == log_type && l.id == id)
    }

    pub fn attestation(&self, att_type: &str) -> Option<&AttestationPolicy> {
        self.attestations.iter().find(|a| a.att_type == att_type)
    }

    /// Whether a signer of this class counts toward `signed`.
    pub fn accepts_class(&self, class: &str) -> bool {
        self.signer_classes.as_ref().map(|c| c.iter().any(|x| x == class)).unwrap_or(true)
    }
}
