//! CEM v1 as an Envelope profile (spec sec. 15.3). Conformance fixture only: it is not a
//! CEM implementation and does not implement `cem-eval/1`. Envelope's library holds no
//! profile code.

use envelope::digest::{Domain, Id};
use envelope::json::{is_decimal_string, parse_timestamp, Value};
use envelope::profile::{Container, HookResult, Profile, Roles};

pub struct CemV1;

const CLASSES: [&str; 7] = [
    "guest-observed",
    "externally-observed",
    "provider-supplied",
    "hardware-attested",
    "cross-source-corroborated",
    "co-signed",
    "derived",
];

pub const LIMITATIONS: [&str; 5] = [
    "Guest-observed inputs: a customer-controlled agent cannot see facts unavailable to the guest or defeat a malicious host.",
    "The signature shows which collector key produced this bundle. It does not show that sources were truthful or that a provider fulfilled a contract.",
    "Missing evidence is reported as unobserved, never as matched.",
    "A potential discrepancy is not a finding of breach, fault or causation.",
    "The local chain can be rewritten by an attacker with root on the collector unless earlier bundle ids were checkpointed outside it.",
];

fn roles() -> Roles {
    Roles {
        schema: "schema".into(),
        created_at: "created_at".into(),
        producer_key_id: "collector.key_id".into(),
        window: Some("window".into()),
        records: "observations".into(),
        result: Some("evaluation".into()),
        profile_ref: Some("profile".into()),
        engine: Some("engine".into()),
        limitations: "limitations".into(),
        prev: "prev".into(),
    }
}

fn exact(v: &Value, keys: &[&str]) -> bool {
    match v.as_obj() {
        Some(m) => m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)),
        None => false,
    }
}

fn is_id(v: &Value) -> bool {
    v.as_str().and_then(Id::parse).is_some()
}

fn is_ts(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).and_then(parse_timestamp).is_some()
}

fn str_or_null(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Str(_)) | Some(Value::Null))
}

/// Observation structure (CEM spec sec. 4; `schemas/observation.schema.json`).
pub fn observation_ok(o: &Value) -> Result<(), String> {
    let keys = ["schema", "source", "node", "gpu", "gpu_uuid", "metric", "unit", "definition", "value", "observed_at", "raw_digest", "extra"];
    if !exact(o, &keys) {
        return Err("observation members".into());
    }
    if o.get("schema").and_then(Value::as_str) != Some("cem.observation/1") {
        return Err("observation schema".into());
    }
    let src = o.get("source").unwrap();
    if !exact(src, &["adapter", "adapter_version", "class"])
        || src.get("adapter").and_then(Value::as_str).map(str::is_empty).unwrap_or(true)
        || src.get("adapter_version").and_then(Value::as_str).map(str::is_empty).unwrap_or(true)
        || !src.get("class").and_then(Value::as_str).map(|c| CLASSES.contains(&c)).unwrap_or(false)
    {
        return Err("observation source".into());
    }
    let nonempty = |k: &str| o.get(k).and_then(Value::as_str).map(|s| !s.is_empty()).unwrap_or(false);
    if !nonempty("node") || !nonempty("unit") || !str_or_null(o.get("gpu")) || !str_or_null(o.get("gpu_uuid")) {
        return Err("observation identity".into());
    }
    let metric = o.get("metric").and_then(Value::as_str).unwrap_or("");
    let mb = metric.as_bytes();
    let metric_ok = !mb.is_empty()
        && mb[0].is_ascii_lowercase()
        && metric.contains('.')
        && metric.split('.').enumerate().all(|(i, part)| {
            !part.is_empty()
                && part.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
                && (i > 0 || part.as_bytes()[0].is_ascii_lowercase())
        });
    if !metric_ok {
        return Err("observation metric".into());
    }
    let def = o.get("definition").and_then(Value::as_str).unwrap_or("");
    let def_ok = match (def.split_once(':'), def.rsplit_once('@')) {
        (Some((ns, _)), Some((_, ver))) => {
            !ns.is_empty() && ns.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-') && !ver.is_empty() && ver.bytes().all(|c| c.is_ascii_digit())
        }
        _ => false,
    };
    if !def_ok || o.get("value").and_then(Value::as_str).is_none() || !is_ts(o.get("observed_at")) {
        return Err("observation definition, value or time".into());
    }
    match o.get("raw_digest") {
        Some(Value::Null) => {}
        Some(v) if is_id(v) => {}
        _ => return Err("observation raw_digest".into()),
    }
    match o.get("extra").and_then(Value::as_obj) {
        Some(m) if m.values().all(|v| v.as_str().is_some()) => Ok(()),
        _ => Err("observation extra".into()),
    }
}

/// CEM spec sec. 3.3 sort key.
fn sort_key(o: &Value, digest: &Id) -> (String, String, String, String, String, String) {
    let s = |k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    (s("observed_at"), s("node"), s("gpu"), s("metric"), s("value"), digest.as_str().to_string())
}

impl Profile for CemV1 {
    fn domain(&self) -> Domain {
        Domain::new("cem", 1).unwrap()
    }

    fn container(&self, schema: &str) -> Option<Container> {
        (schema == "cem.bundle/1").then(|| Container::Bundle { id_member: "bundle_id".into(), bundle_kind: "bundle".into(), roles: roles() })
    }

    fn check_structure(&self, _schema: &str, body: &Value) -> HookResult {
        let keys = ["schema", "created_at", "collector", "profile", "engine", "window", "observations", "evaluation", "source_classes", "limitations", "prev"];
        if !exact(body, &keys) {
            return HookResult::Fail("bundle body members".into());
        }
        let col = body.get("collector").unwrap();
        if !exact(col, &["id", "software", "key_id"]) || col.get("id").and_then(Value::as_str).is_none() || col.get("software").and_then(Value::as_str).is_none() {
            return HookResult::Fail("collector".into());
        }
        if body.get("engine").and_then(Value::as_str) != Some("cem-eval/1") || !is_ts(body.get("created_at")) {
            return HookResult::Fail("engine or created_at".into());
        }
        let obs = body.get("observations").unwrap();
        if !exact(obs, &["count", "root", "inline"]) || obs.get("count").and_then(Value::as_int).map(|c| c < 0).unwrap_or(true) || !is_id(obs.get("root").unwrap()) {
            return HookResult::Fail("observations block".into());
        }
        let classes = body.get("source_classes").and_then(Value::as_arr);
        let classes_ok = classes
            .map(|a| {
                let v: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                let mut d = v.clone();
                d.sort();
                d.dedup();
                v.len() == a.len() && d.len() == v.len() && v.iter().all(|c| CLASSES.contains(c))
            })
            .unwrap_or(false);
        if !classes_ok {
            return HookResult::Fail("source_classes".into());
        }
        let lim = body.get("limitations").and_then(Value::as_arr);
        let lim_ok = lim
            .map(|a| a.len() >= 5 && a.iter().all(|x| x.as_str().is_some()) && LIMITATIONS.iter().enumerate().all(|(i, l)| a[i].as_str() == Some(*l)))
            .unwrap_or(false);
        if !lim_ok {
            return HookResult::Fail("limitations must begin with the five mandatory strings".into());
        }
        match body.get("prev") {
            Some(Value::Null) => {}
            Some(v) if is_id(v) => {}
            _ => return HookResult::Fail("prev".into()),
        }
        if !body.get("evaluation").map(|e| e.as_obj().is_some()).unwrap_or(false) {
            return HookResult::Fail("evaluation".into());
        }
        HookResult::Pass
    }

    fn check_metadata(&self, body: &Value) -> HookResult {
        let ev = body.get("evaluation");
        let same = |k: &str| ev.and_then(|e| e.get(k)) == body.get(k);
        if same("window") && same("profile") && same("engine") {
            HookResult::Pass
        } else {
            HookResult::Fail("window, profile and engine must equal the evaluation's".into())
        }
    }

    fn committed_record_id(&self, record: &Value) -> Result<Id, String> {
        self.domain().digest("observation", record).map_err(|e| e.to_string())
    }

    fn check_records(&self, body: &Value, records: &[Value], params: Option<&Value>) -> HookResult {
        let (Some(start), Some(end)) = (
            body.path("window.start").and_then(Value::as_str).and_then(parse_timestamp),
            body.path("window.end").and_then(Value::as_str).and_then(parse_timestamp),
        ) else {
            return HookResult::Fail("window".into());
        };
        let nodes: Option<Vec<&str>> = params.and_then(|p| p.path("scope.nodes")).and_then(Value::as_arr).map(|a| a.iter().filter_map(Value::as_str).collect());
        let mut prev_key = None;
        for o in records {
            if let Err(e) = observation_ok(o) {
                return HookResult::Fail(e);
            }
            let t = parse_timestamp(o.get("observed_at").and_then(Value::as_str).unwrap()).unwrap();
            if t < start || t >= end {
                return HookResult::Fail("observation outside the window".into());
            }
            if let Some(n) = &nodes {
                if !n.contains(&o.get("node").and_then(Value::as_str).unwrap()) {
                    return HookResult::Fail("observation node outside scope".into());
                }
            }
            let key = sort_key(o, &self.committed_record_id(o).unwrap());
            if let Some(pk) = &prev_key {
                if &key <= pk {
                    return HookResult::Fail("observations not strictly increasing in CEM sec. 3.3 order".into());
                }
            }
            prev_key = Some(key);
        }
        HookResult::Pass
    }

    fn params_digest(&self, params: &Value) -> Option<Id> {
        self.domain().digest("profile", params).ok()
    }

    fn inputs_attested(&self, _subject: &Value, _policy_profile: Option<&Value>) -> Option<bool> {
        // CEM v1 source classes are collector-written labels (spec sec. 15.3).
        None
    }

    fn limitations(&self) -> Vec<String> {
        LIMITATIONS.iter().map(|s| s.to_string()).collect()
    }
}

#[allow(dead_code)]
pub fn decimal(s: &str) -> bool {
    is_decimal_string(s)
}
