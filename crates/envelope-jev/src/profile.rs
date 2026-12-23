// SPDX-License-Identifier: Apache-2.0
//! Envelope v1 domain profile for TypeSafe Jev (`ns = "jev"`, `major = 1`, `spec/jev-v1.md`).

use crate::q4::CalibrationBand;
use envelope::digest::{Domain, Id};
use envelope::json::{obj, parse_timestamp, Value};
use envelope::keys::{valid_key_id, SignatureObj};
use envelope::profile::{Container, HookResult, Profile, Roles};
use std::collections::BTreeMap;

/// Verbatim base Envelope limitations (`spec/jev-v1.md` sec. 6 clauses 1-4).
pub const BASE_LIMITATIONS: [&str; 4] = [
    "A signature shows which key produced these bytes. It does not show that the content is true.",
    "An anchor shows that an identifier existed by the anchor's time bound. It does not show that the record is true or complete, and records produced after the last anchor can still be withheld.",
    "An attestation shows what measured software reported inside vendor hardware. It does not exclude physical attacks on that hardware or a compromised vendor.",
    "A co-signature shows that its signer also signed. It does not show that the signers are independent of each other.",
];

/// Verbatim TypeSafe Jev profile limitations (`spec/jev-v1.md` sec. 6 clauses 5-8).
pub const JEV_LIMITATIONS: [&str; 4] = [
    "A TypeSafe Jev decision classification reflects a statistical mapping from input representations to discrete output tokens under frozen model parameters. It does not constitute a legal finding, judicial ruling, or factual certification.",
    "Hardwired silicon execution guarantees that model weights have not been modified post-fabrication and that execution followed declared shift-and-add topology. It does not guarantee that the training dataset was unbiased or that the classifier is free from domain specification errors.",
    "Confidence scores and calibration bands represent model-internal probability distributions and margin deltas. They do not represent real-world error probabilities when inputs diverge from the training distribution.",
    "The assignment of administrative consequences to classifier discriminants is governed entirely by downstream smart contracts and administrative protocols. The Jev profile establishes evidence of classification, never the consequence of a decision.",
];

const SOURCE_CLASSES: [&str; 4] = [
    "hardwired-asic",
    "tee-enclave",
    "wasm-det",
    "zkvm-proof",
];

pub struct JevV1;

impl JevV1 {
    pub fn domain_id() -> Domain {
        Domain::new("jev", 1).expect("valid domain")
    }
}

fn exact(v: &Value, keys: &[&str]) -> bool {
    match v.as_obj() {
        Some(m) => m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)),
        None => false,
    }
}

fn is_id(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).and_then(Id::parse).is_some()
}

fn is_ts(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str).and_then(parse_timestamp).is_some()
}

fn as_u8(v: Option<&Value>) -> Option<u8> {
    let n = v?.as_int()?;
    (0..=255).contains(&n).then_some(n as u8)
}

fn as_u16(v: Option<&Value>) -> Option<u16> {
    let n = v?.as_int()?;
    (0..=i64::from(u16::MAX)).contains(&n).then_some(n as u16)
}

/// Validate a `jev.classifier-ref/1` record and verify its self-addressing `classifier_id`.
pub fn check_classifier_ref(v: &Value) -> Result<Id, String> {
    let keys = [
        "schema",
        "classifier_id",
        "name",
        "version",
        "topology_class",
        "parameter_count",
        "weights_digest",
        "mask_digest",
        "vocabulary",
        "calibration_thresholds",
        "created_at",
    ];
    if !exact(v, &keys) {
        return Err("classifier-ref members".into());
    }
    if v.get("schema").and_then(Value::as_str) != Some("jev.classifier-ref/1") {
        return Err("classifier-ref schema".into());
    }
    let declared = v
        .get("classifier_id")
        .and_then(Value::as_str)
        .and_then(Id::parse)
        .ok_or("classifier_id")?;

    let name = v.get("name").and_then(Value::as_str).ok_or("name")?;
    let name_ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !name_ok {
        return Err("classifier name grammar".into());
    }
    if v.get("version").and_then(Value::as_int).map(|n| n < 1).unwrap_or(true) {
        return Err("classifier version must be >= 1".into());
    }
    if v.get("topology_class").and_then(Value::as_str).map(str::is_empty).unwrap_or(true) {
        return Err("topology_class".into());
    }
    if v.get("parameter_count").and_then(Value::as_int).map(|n| n <= 0).unwrap_or(true) {
        return Err("parameter_count must be positive".into());
    }
    if !is_id(v.get("weights_digest")) {
        return Err("weights_digest".into());
    }
    match v.get("mask_digest") {
        Some(Value::Null) => {}
        Some(x) if is_id(Some(x)) => {}
        _ => return Err("mask_digest must be digest or null".into()),
    }
    let vocab = v.get("vocabulary").and_then(Value::as_arr).ok_or("vocabulary")?;
    if vocab.len() < 2 {
        return Err("vocabulary must contain at least 2 distinct tokens".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in vocab {
        let tok = item.as_str().ok_or("vocabulary token must be string")?;
        if tok.is_empty() || !tok.is_ascii() || !seen.insert(tok) {
            return Err("vocabulary tokens must be distinct non-empty ASCII".into());
        }
    }
    let thr = v.get("calibration_thresholds").ok_or("calibration_thresholds")?;
    if !exact(thr, &["tier_a_min_margin_q8", "tier_b_min_margin_q8"]) {
        return Err("calibration_thresholds members".into());
    }
    let a = as_u8(thr.get("tier_a_min_margin_q8")).ok_or("tier_a_min_margin_q8")?;
    let b = as_u8(thr.get("tier_b_min_margin_q8")).ok_or("tier_b_min_margin_q8")?;
    if a < b {
        return Err("tier_a_min_margin_q8 must be >= tier_b_min_margin_q8".into());
    }
    if !is_ts(v.get("created_at")) {
        return Err("created_at".into());
    }

    // Recompute classifier_id = digest("jev", 1, "classifier-ref", R') excluding classifier_id.
    let mut stripped = v.as_obj().unwrap().clone();
    stripped.remove("classifier_id");
    let computed = JevV1::domain_id()
        .digest("classifier-ref", &Value::Obj(stripped))
        .map_err(|e| e.to_string())?;
    if computed != declared {
        return Err(format!("classifier_id mismatch: declared {declared}, computed {computed}"));
    }
    Ok(computed)
}

/// Validate a `jev.gate-result/1` record body (without `sig`, or with optional `sig`).
pub fn check_gate_result(v: &Value, classifier: Option<&Value>) -> Result<(), String> {
    let m = v.as_obj().ok_or("gate-result is not an object")?;
    let base_keys = [
        "schema",
        "classifier_ref",
        "input_digest",
        "discriminant",
        "enum_output",
        "confidence_q8",
        "margin_q8",
        "calibration_band",
        "hardware_execution_cycles",
        "observed_at",
    ];
    let has_sig = m.contains_key("sig");
    let expected_len = base_keys.len() + usize::from(has_sig);
    if m.len() != expected_len || !base_keys.iter().all(|k| m.contains_key(*k)) {
        return Err("gate-result closed schema violation".into());
    }
    if let Some(sig_val) = m.get("sig") {
        SignatureObj::from_value(sig_val).ok_or("malformed sig")?;
    }
    if v.get("schema").and_then(Value::as_str) != Some("jev.gate-result/1") {
        return Err("gate-result schema".into());
    }
    if !is_id(v.get("classifier_ref")) || !is_id(v.get("input_digest")) {
        return Err("classifier_ref or input_digest".into());
    }
    let disc = as_u16(v.get("discriminant")).ok_or("discriminant out of u16 range")?;
    let enum_out = v.get("enum_output").and_then(Value::as_str).ok_or("enum_output")?;
    if enum_out.is_empty() || !enum_out.is_ascii() {
        return Err("enum_output must be non-empty ASCII".into());
    }
    let _conf = as_u8(v.get("confidence_q8")).ok_or("confidence_q8 out of [0,255]")?;
    let margin = as_u8(v.get("margin_q8")).ok_or("margin_q8 out of [0,255]")?;
    let band = v
        .get("calibration_band")
        .and_then(Value::as_str)
        .and_then(CalibrationBand::parse)
        .ok_or("invalid calibration_band")?;
    match v.get("hardware_execution_cycles") {
        Some(Value::Null) => {}
        Some(Value::Int(n)) if *n >= 0 && *n <= i64::from(u32::MAX) => {}
        _ => return Err("hardware_execution_cycles must be u32 or null".into()),
    }
    if !is_ts(v.get("observed_at")) {
        return Err("observed_at".into());
    }

    if let Some(cref) = classifier {
        let cref_id = check_classifier_ref(cref)?;
        if v.get("classifier_ref").and_then(Value::as_str) != Some(cref_id.as_str()) {
            return Err("gate-result classifier_ref does not match supplied classifier".into());
        }
        let vocab = cref.get("vocabulary").and_then(Value::as_arr).unwrap();
        let expected_tok = vocab
            .get(usize::from(disc))
            .and_then(Value::as_str)
            .ok_or("discriminant out of classifier vocabulary bounds")?;
        if expected_tok != enum_out {
            return Err("enum_output does not match vocabulary[discriminant]".into());
        }
        let thr = cref.get("calibration_thresholds").unwrap();
        let a = as_u8(thr.get("tier_a_min_margin_q8")).unwrap();
        let b = as_u8(thr.get("tier_b_min_margin_q8")).unwrap();
        let expected_band = CalibrationBand::from_margin(margin, a, b);
        if band != expected_band {
            return Err(format!(
                "calibration_band {} inconsistent with margin_q8 {}",
                band.as_str(),
                margin
            ));
        }
    }
    Ok(())
}

/// Deterministic `jev-eval/1` summary over inline `jev.gate-result/1` records.
pub fn compute_bundle_summary(records: &[Value]) -> Result<Value, String> {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for rec in records {
        let tok = rec
            .get("enum_output")
            .and_then(Value::as_str)
            .ok_or("missing enum_output")?;
        *counts.entry(tok.to_string()).or_insert(0) += 1;
    }
    let mut map = BTreeMap::new();
    for (k, c) in counts {
        map.insert(k, Value::Int(c));
    }
    Ok(Value::Obj(map))
}

/// Build a canonical `jev.result/1` attestation and its `jev/v1/result` digest (`spec/jev-v1.md` sec. 3.4).
#[allow(clippy::too_many_arguments)]
pub fn build_result_attestation(
    subject_id: &Id,
    classifier_digest: &Id,
    window_start: &str,
    window_end: &str,
    discriminant: u16,
    enum_output: &str,
    status: &str,
    trust_level: u8,
    properties: &[&str],
    policy_digest: &Id,
    anchor_log_type: &str,
    anchor_log_id: &str,
    anchored_root: &Id,
    time_bound: &str,
) -> Result<(Value, Id), &'static str> {
    let mut sorted_props: Vec<&str> = properties.to_vec();
    sorted_props.sort_unstable();
    let val = obj([
        ("schema", Value::from("jev.result/1")),
        ("subject_id", Value::from(subject_id.as_str())),
        ("classifier_digest", Value::from(classifier_digest.as_str())),
        (
            "window",
            obj([("start", Value::from(window_start)), ("end", Value::from(window_end))]),
        ),
        ("discriminant", Value::Int(i64::from(discriminant))),
        ("enum_output", Value::from(enum_output)),
        ("status", Value::from(status)),
        ("trust_level", Value::Int(i64::from(trust_level))),
        (
            "properties",
            Value::Arr(sorted_props.into_iter().map(Value::from).collect()),
        ),
        ("policy_digest", Value::from(policy_digest.as_str())),
        (
            "anchor",
            obj([
                (
                    "log",
                    obj([
                        ("type", Value::from(anchor_log_type)),
                        ("id", Value::from(anchor_log_id)),
                    ]),
                ),
                ("anchored_root", Value::from(anchored_root.as_str())),
                ("time_bound", Value::from(time_bound)),
            ]),
        ),
    ]);
    let digest = JevV1::domain_id().digest("result", &val)?;
    Ok((val, digest))
}

fn bundle_roles() -> Roles {
    Roles {
        schema: "schema".into(),
        created_at: "created_at".into(),
        producer_key_id: "emitter.key_id".into(),
        window: Some("window".into()),
        records: "results".into(),
        result: Some("summary".into()),
        profile_ref: Some("classifier".into()),
        engine: Some("engine".into()),
        limitations: "limitations".into(),
        prev: "prev".into(),
    }
}

fn sort_key(rec: &Value, id: &Id) -> (String, String, String) {
    let s = |k: &str| rec.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    (s("observed_at"), s("input_digest"), id.as_str().to_string())
}

impl Profile for JevV1 {
    fn domain(&self) -> Domain {
        Self::domain_id()
    }

    fn container(&self, schema: &str) -> Option<Container> {
        match schema {
            "jev.gate-result/1" => Some(Container::record()),
            "jev.bundle/1" => Some(Container::Bundle {
                id_member: "bundle_id".into(),
                bundle_kind: "bundle".into(),
                roles: bundle_roles(),
            }),
            _ => None,
        }
    }

    fn check_structure(&self, schema: &str, value: &Value) -> HookResult {
        match schema {
            "jev.gate-result/1" => match check_gate_result(value, None) {
                Ok(()) => HookResult::Pass,
                Err(e) => HookResult::Fail(e),
            },
            "jev.bundle/1" => {
                let keys = [
                    "schema",
                    "created_at",
                    "emitter",
                    "classifier",
                    "engine",
                    "window",
                    "results",
                    "summary",
                    "source_classes",
                    "limitations",
                    "prev",
                ];
                if !exact(value, &keys) {
                    return HookResult::Fail("jev.bundle/1 body members".into());
                }
                let em = value.get("emitter").unwrap();
                if !exact(em, &["key_id"])
                    || !em.get("key_id").and_then(Value::as_str).is_some_and(valid_key_id)
                {
                    return HookResult::Fail("emitter".into());
                }
                let clf = value.get("classifier").unwrap();
                if !exact(clf, &["id", "digest"])
                    || clf.get("id").and_then(Value::as_str).map(str::is_empty).unwrap_or(true)
                    || !is_id(clf.get("digest"))
                {
                    return HookResult::Fail("classifier ref block".into());
                }
                if value.get("engine").and_then(Value::as_str) != Some("jev-eval/1")
                    || !is_ts(value.get("created_at"))
                {
                    return HookResult::Fail("engine or created_at".into());
                }
                let res = value.get("results").unwrap();
                if !exact(res, &["count", "root", "inline"])
                    || res.get("count").and_then(Value::as_int).map(|c| c < 0).unwrap_or(true)
                    || !is_id(res.get("root"))
                    || !matches!(res.get("inline"), Some(Value::Null) | Some(Value::Arr(_)))
                {
                    return HookResult::Fail("results block".into());
                }
                let sc_ok = value
                    .get("source_classes")
                    .and_then(Value::as_arr)
                    .map(|a| {
                        let v: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                        let mut sorted = v.clone();
                        sorted.sort_unstable();
                        sorted.dedup();
                        v.len() == a.len()
                            && sorted == v
                            && v.iter().all(|c| SOURCE_CLASSES.contains(c))
                    })
                    .unwrap_or(false);
                if !sc_ok {
                    return HookResult::Fail("source_classes must be sorted unique valid classes".into());
                }
                let lim_ok = value
                    .get("limitations")
                    .and_then(Value::as_arr)
                    .map(|a| {
                        let expected: Vec<&str> = BASE_LIMITATIONS
                            .iter()
                            .chain(JEV_LIMITATIONS.iter())
                            .copied()
                            .collect();
                        a.len() >= expected.len()
                            && a.iter().all(|x| x.as_str().is_some_and(|s| !s.is_empty()))
                            && expected
                                .iter()
                                .enumerate()
                                .all(|(i, s)| a[i].as_str() == Some(*s))
                    })
                    .unwrap_or(false);
                if !lim_ok {
                    return HookResult::Fail("limitations must begin with all 8 mandatory base+jev clauses".into());
                }
                match value.get("prev") {
                    Some(Value::Null) => {}
                    Some(x) if is_id(Some(x)) => {}
                    _ => return HookResult::Fail("prev".into()),
                }
                let sum_ok = value
                    .get("summary")
                    .and_then(Value::as_obj)
                    .is_some_and(|m| m.values().all(|v| v.as_int().is_some_and(|n| n >= 0)));
                if !sum_ok {
                    return HookResult::Fail("summary must map strings to non-negative integers".into());
                }
                HookResult::Pass
            }
            _ => HookResult::Fail(format!("unknown schema {schema}")),
        }
    }

    fn committed_record_id(&self, record: &Value) -> Result<Id, String> {
        let mut body = record
            .as_obj()
            .ok_or("record not an object")?
            .clone();
        body.remove("sig");
        self.domain()
            .digest("gate-result", &Value::Obj(body))
            .map_err(|e| e.to_string())
    }

    fn check_records(&self, body: &Value, records: &[Value], params: Option<&Value>) -> HookResult {
        let (Some(start), Some(end)) = (
            body.path("window.start").and_then(Value::as_str).and_then(parse_timestamp),
            body.path("window.end").and_then(Value::as_str).and_then(parse_timestamp),
        ) else {
            return HookResult::Fail("window".into());
        };
        let mut prev_key = None;
        for rec in records {
            if let Err(e) = check_gate_result(rec, params) {
                return HookResult::Fail(e);
            }
            let ts = parse_timestamp(rec.get("observed_at").and_then(Value::as_str).unwrap()).unwrap();
            if ts < start || ts >= end {
                return HookResult::Fail("gate-result observed_at outside bundle window".into());
            }
            let id = match self.committed_record_id(rec) {
                Ok(id) => id,
                Err(e) => return HookResult::Fail(e),
            };
            let key = sort_key(rec, &id);
            if let Some(pk) = &prev_key {
                if &key <= pk {
                    return HookResult::Fail("inline gate results not strictly increasing".into());
                }
            }
            prev_key = Some(key);
        }
        HookResult::Pass
    }

    fn params_digest(&self, params: &Value) -> Option<Id> {
        check_classifier_ref(params).ok()
    }

    fn reproduce(&self, body: &Value, records: &[Value], _params: &Value) -> HookResult {
        let computed = match compute_bundle_summary(records) {
            Ok(s) => s,
            Err(e) => return HookResult::Fail(e),
        };
        match body.get("summary") {
            Some(declared) if declared == &computed => HookResult::Pass,
            _ => HookResult::Fail("bundle summary does not match deterministic jev-eval/1 recomputation".into()),
        }
    }

    fn limitations(&self) -> Vec<String> {
        JEV_LIMITATIONS.iter().map(|s| (*s).to_string()).collect()
    }
}
