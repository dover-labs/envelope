//! The verification procedure (spec sec. 13): checks, properties, level and report.

use crate::anchor::{self, AnchorStatus, ChainClient};
use crate::attestation::{self, AttestationConfig, AttestationStatus};
use crate::container::{parse_subject, Subject};
use crate::digest::Id;
use crate::json::{self, obj, parse_timestamp, Value};
use crate::keys::{KeyResolver, DOMAIN_BUNDLE, DOMAIN_SIG};
use crate::merkle;
use crate::policy::{Policy, Property};
use crate::profile::{HookResult, Profile, Roles};
use crate::sidecar::Sidecar;

/// Envelope's mandatory limitation statements (spec sec. 14), verbatim.
pub const LIMITATIONS: [&str; 4] = [
    "A signature shows which key produced these bytes. It does not show that the content is true.",
    "An anchor shows that an identifier existed by the anchor's time bound. It does not show that the record is true or complete, and records produced after the last anchor can still be withheld.",
    "An attestation shows what measured software reported inside vendor hardware. It does not exclude physical attacks on that hardware or a compromised vendor.",
    "A co-signature shows that its signer also signed. It does not show that the signers are independent of each other.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Skipped,
    Unsupported,
    Unconfirmed,
}

impl Status {
    pub fn name(&self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Fail => "fail",
            Status::Skipped => "skipped",
            Status::Unsupported => "unsupported",
            Status::Unconfirmed => "unconfirmed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

/// A confirmed anchor of the subject: batch root, position in the batch, time bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorHit {
    pub root: Id,
    pub index: u64,
    pub time_bound: i64,
    pub log_type: String,
    pub log_id: String,
    pub receipt_id: Id,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub subject: Option<Id>,
    pub checks: Vec<Check>,
    pub signed: bool,
    pub reproduced: bool,
    pub anchored: bool,
    pub attested: bool,
    pub inputs_attested: Option<bool>,
    pub cosigned: bool,
    pub level: Option<u8>,
    pub policy: Option<bool>,
    pub anchors: Vec<AnchorHit>,
    /// Signing keys the resolver could not resolve; they neither count nor fail.
    pub unresolved_signers: Vec<String>,
    /// Signing keys that verified, with their classes.
    pub signers: Vec<(String, String)>,
    pub limitations: Vec<String>,
}

/// Checks whose failure makes the subject invalid. Sidecar elements (anchors,
/// attestations, co-signatures) can only fail to contribute: sidecars are unsigned,
/// so anyone could append bad evidence to them.
fn is_subject_check(name: &str) -> bool {
    !(name.starts_with("anchor.") || name.starts_with("attestation.") || name.starts_with("cosignature.") || name == "sidecar" || name == "policy")
}

impl Report {
    fn add(&mut self, name: &str, status: Status, detail: impl Into<String>) {
        self.checks.push(Check { name: name.to_string(), status, detail: detail.into() });
    }
    fn hook(&mut self, name: &str, r: HookResult) {
        match r {
            HookResult::Pass => self.add(name, Status::Pass, ""),
            HookResult::Fail(d) => self.add(name, Status::Fail, d),
            HookResult::Skipped(d) => self.add(name, Status::Skipped, d),
        }
    }
    pub fn status_of(&self, name: &str) -> Option<Status> {
        self.checks.iter().find(|c| c.name == name).map(|c| c.status)
    }
    /// No subject check failed.
    pub fn valid(&self) -> bool {
        !self.checks.iter().any(|c| c.status == Status::Fail && is_subject_check(&c.name))
    }
    pub fn properties(&self) -> Vec<Property> {
        let mut p = Vec::new();
        if self.signed {
            p.push(Property::Signed);
        }
        if self.reproduced {
            p.push(Property::Reproduced);
        }
        if self.anchored {
            p.push(Property::Anchored);
        }
        if self.attested {
            p.push(Property::Attested);
        }
        if self.inputs_attested == Some(true) {
            p.push(Property::InputsAttested);
        }
        if self.cosigned {
            p.push(Property::Cosigned);
        }
        p
    }
    pub fn has(&self, p: Property) -> bool {
        self.properties().contains(&p)
    }
    /// The report as a JSON value; `detail` strings are informative only.
    pub fn to_value(&self) -> Value {
        let tri = |b: Option<bool>| match b {
            Some(true) => Value::from("true"),
            Some(false) => Value::from("false"),
            None => Value::from("not_applicable"),
        };
        let bs = |b: bool| Value::from(if b { "true" } else { "false" });
        obj([
            ("subject", self.subject.as_ref().map(|s| Value::from(s.as_str())).unwrap_or(Value::Null)),
            ("valid", Value::Bool(self.valid())),
            ("level", self.level.map(|l| Value::Int(l as i64)).unwrap_or(Value::Null)),
            (
                "properties",
                obj([
                    ("signed", bs(self.signed)),
                    ("reproduced", bs(self.reproduced)),
                    ("anchored", bs(self.anchored)),
                    ("attested", bs(self.attested)),
                    ("inputs_attested", tri(self.inputs_attested)),
                    ("cosigned", bs(self.cosigned)),
                ]),
            ),
            ("policy", self.policy.map(Value::Bool).unwrap_or(Value::Null)),
            ("unresolved_signers", Value::Arr(self.unresolved_signers.iter().map(|k| Value::from(k.clone())).collect())),
            (
                "checks",
                Value::Arr(
                    self.checks
                        .iter()
                        .map(|c| obj([("name", Value::from(c.name.clone())), ("status", Value::from(c.status.name())), ("detail", Value::from(c.detail.clone()))]))
                        .collect(),
                ),
            ),
            ("limitations", Value::Arr(self.limitations.iter().map(|l| Value::from(l.clone())).collect())),
        ])
    }
}

/// Everything a verification needs besides the subject.
pub struct Verifier<'a> {
    pub profile: &'a dyn Profile,
    pub keys: &'a dyn KeyResolver,
    pub policy: Option<&'a Policy>,
    /// The profile parameter document (CEM: the contract profile), if supplied.
    pub params: Option<&'a Value>,
    pub attestation: AttestationConfig,
    pub chain: Option<&'a dyn ChainClient>,
}

fn window_of(body: &Value, roles: &Roles) -> Option<(i64, i64)> {
    let w = body.path(roles.window.as_ref()?)?;
    let s = parse_timestamp(w.get("start")?.as_str()?)?;
    let e = parse_timestamp(w.get("end")?.as_str()?)?;
    Some((s, e))
}

impl<'a> Verifier<'a> {
    pub fn new(profile: &'a dyn Profile, keys: &'a dyn KeyResolver) -> Self {
        Verifier { profile, keys, policy: None, params: None, attestation: AttestationConfig::default(), chain: None }
    }

    /// Verify raw bytes: strict input first (check 1), then everything else.
    pub fn verify_bytes(&self, subject: &[u8], prev: Option<&Value>, sidecar: Option<&[u8]>) -> Report {
        match json::parse(subject) {
            Err(e) => {
                let mut r = self.empty_report();
                r.add("input.strict", Status::Fail, e.to_string());
                r
            }
            Ok(v) => {
                let sc = match sidecar.map(json::parse) {
                    None => None,
                    Some(Ok(s)) => Some(s),
                    Some(Err(e)) => {
                        let mut r = self.verify(&v, prev, None);
                        r.add("sidecar", Status::Fail, format!("sidecar input: {e}"));
                        return r;
                    }
                };
                self.verify(&v, prev, sc.as_ref())
            }
        }
    }

    fn empty_report(&self) -> Report {
        let mut limitations: Vec<String> = LIMITATIONS.iter().map(|s| (*s).to_string()).collect();
        limitations.extend(self.profile.limitations());
        Report { limitations, ..Default::default() }
    }

    /// Verify a parsed subject with optional previous chain element and sidecar.
    pub fn verify(&self, value: &Value, prev: Option<&Value>, sidecar: Option<&Value>) -> Report {
        let mut r = self.empty_report();
        r.add("input.strict", Status::Pass, "");
        let subject = match parse_subject(self.profile, value) {
            Ok(s) => s,
            Err((check, e)) => {
                if check == "schema" {
                    r.add("container.shape", Status::Pass, "");
                }
                r.add(check, Status::Fail, e.0);
                return r;
            }
        };
        r.add("container.shape", Status::Pass, "");
        r.add("schema", Status::Pass, subject.schema());
        r.subject = Some(subject.id().clone());
        let domain = self.profile.domain();

        match &subject {
            Subject::Bundle { stated_id, id, body, sig, roles, schema, .. } => {
                if id.as_str() == stated_id {
                    r.add("id", Status::Pass, "");
                } else {
                    r.add("id", Status::Fail, "body digest differs from the stated id");
                }
                // check 5 and 6
                let producer = body.path(&roles.producer_key_id).and_then(Value::as_str);
                match sig {
                    None => {
                        r.add("key.pinned", Status::Fail, "malformed signature object");
                        r.add("signature", Status::Fail, "malformed signature object");
                    }
                    Some(sig) => {
                        let pk = self.keys.resolve(&sig.key_id);
                        if producer != Some(sig.key_id.as_str()) {
                            r.add("key.pinned", Status::Fail, "signature key differs from the producer key in the body");
                        } else if pk.is_none() {
                            r.add("key.pinned", Status::Fail, "producer key is not pinned");
                        } else {
                            r.add("key.pinned", Status::Pass, "");
                        }
                        let ok = match (pk, Id::parse(stated_id)) {
                            (Some(pk), Some(sid)) => sig.verify(&pk, &domain, DOMAIN_BUNDLE, &sid),
                            _ => false,
                        };
                        r.add("signature", if ok { Status::Pass } else { Status::Fail }, if ok { "ed25519" } else { "does not verify" });
                        if ok {
                            let class = self.keys.class(&sig.key_id).unwrap_or_else(|| "pinned".into());
                            r.signers.push((sig.key_id.clone(), class));
                        }
                    }
                }
                r.hook("profile.body", self.profile.check_structure(schema, body));
                // check 8: generic window form, then the profile's rules
                let mut meta = self.profile.check_metadata(body);
                if let Some(wp) = &roles.window {
                    match window_of(body, roles) {
                        Some((s, e)) if s < e => {}
                        _ => meta = HookResult::Fail(format!("{wp} must be timestamps with start < end")),
                    }
                }
                r.hook("profile.metadata", meta);
                // checks 9 and 10
                let block = body.path(&roles.records);
                let inline = block.and_then(|b| b.get("inline")).and_then(Value::as_arr);
                match (block, inline) {
                    (Some(b), Some(recs)) => {
                        let ids: Result<Vec<Id>, String> = recs.iter().map(|x| self.profile.committed_record_id(x)).collect();
                        match ids {
                            Ok(ids) => {
                                let root = merkle::root(&domain, &ids);
                                let ok = b.get("root").and_then(Value::as_str) == Some(root.as_str())
                                    && b.get("count").and_then(Value::as_int) == Some(ids.len() as i64);
                                r.add("records.root", if ok { Status::Pass } else { Status::Fail }, format!("{} records", ids.len()));
                                r.hook("records.wellformed", self.profile.check_records(body, recs, self.params));
                            }
                            Err(e) => {
                                r.add("records.root", Status::Fail, format!("malformed record: {e}"));
                                r.add("records.wellformed", Status::Fail, e);
                            }
                        }
                    }
                    (Some(b), None) if b.get("inline").map(Value::is_null).unwrap_or(false) => {
                        r.add("records.root", Status::Skipped, "digests-only bundle");
                        r.add("records.wellformed", Status::Skipped, "digests-only bundle");
                    }
                    _ => {
                        r.add("records.root", Status::Fail, "records block malformed");
                        r.add("records.wellformed", Status::Fail, "records block malformed");
                    }
                }
                // checks 11 and 12
                let null = Value::Null;
                let digest_ok = match (self.params, &roles.profile_ref) {
                    (_, None) => {
                        r.add("profile.digest", Status::Skipped, "profile has no parameter document");
                        true
                    }
                    (Some(params), Some(pr)) => {
                        let want = body.path(pr).and_then(|x| x.get("digest")).and_then(Value::as_str);
                        let got = self.profile.params_digest(params);
                        let ok = got.as_ref().map(|g| Some(g.as_str()) == want).unwrap_or(false);
                        r.add("profile.digest", if ok { Status::Pass } else { Status::Fail }, "");
                        ok
                    }
                    _ => {
                        r.add("profile.digest", Status::Skipped, "no parameter document supplied");
                        false
                    }
                };
                let params_for_engine = if roles.profile_ref.is_none() { Some(&null) } else { self.params };
                match (params_for_engine, inline, digest_ok) {
                    (Some(params), Some(recs), true) => r.hook("result.reproduce", self.profile.reproduce(body, recs, params)),
                    (_, None, _) => r.add("result.reproduce", Status::Skipped, "records not inline"),
                    _ => r.add("result.reproduce", Status::Skipped, "no matching parameter document"),
                }
                // checks 13 and 14
                match prev {
                    None => {
                        r.add("chain.link", Status::Skipped, "no previous element supplied");
                        r.add("chain.order", Status::Skipped, "no previous element supplied");
                    }
                    Some(pv) => match parse_subject(self.profile, pv) {
                        Ok(Subject::Bundle { id: pid, body: pbody, .. }) => {
                            let link = body.path(&roles.prev).and_then(Value::as_str) == Some(pid.as_str());
                            r.add("chain.link", if link { Status::Pass } else { Status::Fail }, "");
                            if roles.window.is_some() {
                                let ok = match (window_of(&pbody, roles), window_of(body, roles)) {
                                    (Some((_, pe)), Some((s, _))) => s >= pe,
                                    _ => false,
                                };
                                r.add("chain.order", if ok { Status::Pass } else { Status::Fail }, "");
                            } else {
                                r.add("chain.order", Status::Skipped, "profile maps no window");
                            }
                        }
                        _ => {
                            r.add("chain.link", Status::Fail, "previous element is not a bundle of this profile");
                            r.add("chain.order", Status::Fail, "previous element is not a bundle of this profile");
                        }
                    },
                }
            }
            Subject::Record { id, sigs, schema, value, .. } => {
                r.add("id", Status::Pass, "computed");
                if sigs.is_empty() {
                    r.add("key.pinned", Status::Skipped, "unsigned record");
                    r.add("signature", Status::Skipped, "unsigned record");
                } else {
                    // Signatures by unresolved keys are ignored and listed (spec sec. 5.1).
                    let mut resolved = Vec::new();
                    for s in sigs {
                        match self.keys.resolve(&s.key_id) {
                            Some(pk) => resolved.push((s, pk)),
                            None => r.unresolved_signers.push(s.key_id.clone()),
                        }
                    }
                    if resolved.is_empty() {
                        r.add("key.pinned", Status::Skipped, "no signing key resolves");
                        r.add("signature", Status::Skipped, "no signature by a resolved key");
                    } else {
                        r.add("key.pinned", Status::Pass, format!("{} of {} signing keys resolve", resolved.len(), sigs.len()));
                        let all = resolved.iter().all(|(s, pk)| s.verify(pk, &domain, DOMAIN_SIG, id));
                        r.add("signature", if all { Status::Pass } else { Status::Fail }, format!("{} signature(s) by resolved keys", resolved.len()));
                        if all {
                            for (s, _) in &resolved {
                                let class = self.keys.class(&s.key_id).unwrap_or_else(|| "pinned".into());
                                r.signers.push((s.key_id.clone(), class));
                            }
                        }
                    }
                }
                r.hook("profile.body", self.profile.check_structure(schema, value));
                r.hook("profile.metadata", self.profile.check_metadata(value));
                for n in ["records.root", "records.wellformed", "profile.digest", "result.reproduce", "chain.link", "chain.order"] {
                    r.add(n, Status::Skipped, "not applicable to signed records");
                }
            }
        }

        let class_ok = |c: &str| self.policy.map(|p| p.accepts_class(c)).unwrap_or(true);
        r.signed = r.valid() && r.status_of("signature") == Some(Status::Pass) && r.signers.iter().any(|(_, c)| class_ok(c));
        r.reproduced = r.valid() && r.status_of("result.reproduce") == Some(Status::Pass);
        r.inputs_attested = self.profile.inputs_attested(value, self.policy.and_then(|p| p.profile.as_ref()));

        // Sidecar: checks 15, 17, 18.
        if let Some(sv) = sidecar {
            match Sidecar::from_value(sv) {
                Err(e) => r.add("sidecar", Status::Fail, e),
                Ok(sc) if sc.subject.as_ref() != Some(subject.id()) => r.add("sidecar", Status::Fail, "sidecar names another subject"),
                Ok(sc) => {
                    r.add("sidecar", Status::Pass, "");
                    self.sidecar_checks(&mut r, &subject, &sc);
                }
            }
        }

        // Properties hold only for a valid subject (spec sec. 12.1).
        if !r.valid() {
            r.signed = false;
            r.reproduced = false;
            r.anchored = false;
            r.attested = false;
            r.cosigned = false;
            if r.inputs_attested.is_some() {
                r.inputs_attested = Some(false);
            }
        }
        // Level (spec sec. 12.2) and policy (check 19).
        r.level = if !r.signed || !r.valid() {
            None
        } else {
            let steps = [r.anchored, r.attested, r.inputs_attested == Some(true), r.cosigned];
            Some(steps.iter().take_while(|b| **b).count() as u8)
        };
        if let Some(p) = self.policy {
            let level_ok = match p.min_level {
                None => true,
                Some(m) => r.level.map(|l| l >= m).unwrap_or(false),
            };
            let req_ok = p.require.iter().all(|q| r.has(*q));
            let ok = level_ok && req_ok && r.valid();
            r.policy = Some(ok);
            r.add("policy", if ok { Status::Pass } else { Status::Fail }, "");
        }
        r
    }

    fn sidecar_checks(&self, r: &mut Report, subject: &Subject, sc: &Sidecar) {
        for (i, (receipt, proof)) in sc.anchors.iter().enumerate() {
            let name = format!("anchor.{i}");
            match anchor::confirm(receipt, subject.id(), proof, self.policy, self.chain) {
                AnchorStatus::Confirmed { time_bound } => {
                    r.anchors.push(AnchorHit {
                        root: receipt.anchored_root.clone(),
                        index: proof.index,
                        time_bound,
                        log_type: receipt.log_type.clone(),
                        log_id: receipt.log_id.clone(),
                        receipt_id: receipt.id(),
                    });
                    r.add(&name, Status::Pass, json::format_timestamp(time_bound));
                }
                AnchorStatus::Unconfirmed(d) => r.add(&name, Status::Unconfirmed, d),
                AnchorStatus::Unsupported(d) => r.add(&name, Status::Unsupported, d),
                AnchorStatus::Invalid(d) => r.add(&name, Status::Fail, d),
            }
        }
        // anchored: enough distinct accepted logs confirmed (spec sec. 12.1)
        let mut logs: Vec<(&str, &str)> = r.anchors.iter().map(|a| (a.log_type.as_str(), a.log_id.as_str())).collect();
        logs.sort();
        logs.dedup();
        let need = self.policy.map(|p| p.log_threshold.max(1)).unwrap_or(1);
        r.anchored = !logs.is_empty() && logs.len() >= need;
        let earliest_anchor = r.anchors.iter().map(|a| a.time_bound).min();
        let signer_keys: Vec<String> = match subject {
            Subject::Bundle { sig: Some(s), .. } => vec![s.key_id.clone()],
            Subject::Record { sigs, .. } => sigs.iter().map(|s| s.key_id.clone()).collect(),
            _ => vec![],
        };
        for (i, a) in sc.attestations.iter().enumerate() {
            let name = format!("attestation.{i}");
            match attestation::verify(a, &self.attestation) {
                AttestationStatus::Verified { measurement, time_bound, enclave_key_id } => {
                    let pol = self.policy.and_then(|p| p.attestation(&a.att_type));
                    let allowed = pol.map(|p| p.measurements.contains(&measurement)).unwrap_or(false);
                    // enclave-key conditions (spec sec. 9.3)
                    let scope_ok = match &enclave_key_id {
                        None => Ok(()),
                        Some(k) if !r.signers.iter().any(|(s, _)| s == k) => Err("enclave key has no verified signature on the subject".to_string()),
                        Some(_) => match (earliest_anchor, pol) {
                            (Some(t), Some(p)) if t <= time_bound.saturating_add(p.max_age_seconds) => Ok(()),
                            (Some(_), Some(_)) => Err("subject anchored after max_age_seconds".to_string()),
                            _ => Err("enclave-key attestation needs a confirmed anchor of the subject".to_string()),
                        },
                    };
                    match (allowed, scope_ok) {
                        (true, Ok(())) => {
                            r.attested = true;
                            r.add(&name, Status::Pass, format!("{} at {}", measurement, json::format_timestamp(time_bound)));
                        }
                        (false, _) => r.add(&name, Status::Unconfirmed, format!("measurement not on the policy allowlist: {measurement}")),
                        (true, Err(e)) => r.add(&name, Status::Unconfirmed, e),
                    }
                }
                AttestationStatus::Unsupported(d) => r.add(&name, Status::Unsupported, d),
                AttestationStatus::Invalid(d) => r.add(&name, Status::Fail, d),
            }
        }
        let mut counted: Vec<String> = Vec::new();
        for (i, c) in sc.cosignatures.iter().enumerate() {
            let name = format!("cosignature.{i}");
            let pinned = self.policy.map(|p| p.cosigner_keys.contains(&c.key_id)).unwrap_or(false);
            if signer_keys.contains(&c.key_id) {
                r.add(&name, Status::Fail, "cosigner also signed the subject");
            } else if !pinned {
                r.add(&name, Status::Unconfirmed, "cosigner not pinned by the policy");
            } else {
                match c.verify(self.keys) {
                    Ok(()) => {
                        if !counted.contains(&c.key_id) {
                            counted.push(c.key_id.clone());
                        }
                        r.add(&name, Status::Pass, "");
                    }
                    Err(e) => r.add(&name, Status::Fail, e),
                }
            }
        }
        let k = self.policy.map(|p| p.cosigner_threshold.max(1)).unwrap_or(usize::MAX);
        r.cosigned = counted.len() >= k;
    }

    /// Verify a chain (spec sec. 6, sec. 7.3): every element, every link, and the anchors.
    /// `expected_anchored` lists ids known from logs (CEM checkpoints); each must
    /// appear in the chain, in order.
    pub fn verify_chain(&self, elements: &[Value], sidecars: &[Option<Value>], expected_anchored: Option<&[Id]>) -> ChainReport {
        let mut reports = Vec::new();
        let mut checks = Vec::new();
        if elements.is_empty() {
            checks.push(Check { name: "chain".into(), status: Status::Fail, detail: "empty".into() });
            return ChainReport { reports, checks };
        }
        for (i, e) in elements.iter().enumerate() {
            let prev = if i > 0 { Some(&elements[i - 1]) } else { None };
            let sc = sidecars.get(i).and_then(|s| s.as_ref());
            reports.push(self.verify(e, prev, sc));
        }
        let first_prev_null = match parse_subject(self.profile, &elements[0]) {
            Ok(Subject::Bundle { body, roles, .. }) => body.path(&roles.prev).map(Value::is_null).unwrap_or(false),
            _ => false,
        };
        checks.push(Check { name: "chain.start".into(), status: if first_prev_null { Status::Pass } else { Status::Fail }, detail: String::new() });
        // Anchor order: same batch -> increasing index; different batches -> time bounds
        // do not run backwards.
        let hits: Vec<(usize, &AnchorHit)> = reports.iter().enumerate().flat_map(|(i, r)| r.anchors.iter().map(move |a| (i, a))).collect();
        let mut order_ok = true;
        for (x, (i, a)) in hits.iter().enumerate() {
            for (j, b) in hits.iter().skip(x + 1) {
                if i == j {
                    continue;
                }
                let (first, second) = if i < j { (a, b) } else { (b, a) };
                if first.root == second.root {
                    order_ok &= first.index < second.index;
                } else {
                    order_ok &= first.time_bound <= second.time_bound;
                }
            }
        }
        checks.push(Check {
            name: "chain.anchors".into(),
            status: if hits.is_empty() { Status::Skipped } else if order_ok { Status::Pass } else { Status::Fail },
            detail: format!("{} confirmed anchor(s)", hits.len()),
        });
        if let Some(expected) = expected_anchored {
            let ids: Vec<Option<&Id>> = reports.iter().map(|r| r.subject.as_ref()).collect();
            let mut pos = Vec::new();
            let mut present = true;
            for e in expected {
                match ids.iter().position(|x| *x == Some(e)) {
                    Some(p) => pos.push(p),
                    None => present = false,
                }
            }
            checks.push(Check {
                name: "checkpoint.present".into(),
                status: if present { Status::Pass } else { Status::Fail },
                detail: if present { String::new() } else { "an anchored id is missing from the chain (truncation or rewrite)".into() },
            });
            let sorted = pos.windows(2).all(|w| w[0] < w[1]);
            checks.push(Check { name: "checkpoint.order".into(), status: if sorted { Status::Pass } else { Status::Fail }, detail: String::new() });
        }
        ChainReport { reports, checks }
    }
}

/// Derive a result attestation (spec sec. 16). Returns `None` unless the subject is
/// valid and satisfies the policy. `subject`, `status`, `window` and
/// `profile_digest` come from the profile.
pub fn result_attestation(
    profile: &dyn Profile,
    report: &Report,
    policy: &Policy,
    subject: Value,
    status: &str,
    window: Option<Value>,
    profile_digest: Option<&Id>,
) -> Option<(Value, Id)> {
    if report.policy != Some(true) || !report.valid() {
        return None;
    }
    let mut props: Vec<&str> = policy.require.iter().map(|p| p.name()).collect();
    props.sort();
    let anchor = if policy.require.contains(&Property::Anchored) || policy.min_level.map(|l| l >= 1).unwrap_or(false) {
        report
            .anchors
            .iter()
            .min_by(|a, b| a.time_bound.cmp(&b.time_bound).then(a.receipt_id.cmp(&b.receipt_id)))
            .map(|a| {
                obj([
                    ("log", obj([("type", Value::from(a.log_type.clone())), ("id", Value::from(a.log_id.clone()))])),
                    ("anchored_root", Value::from(a.root.as_str())),
                    ("time_bound", Value::from(json::format_timestamp(a.time_bound))),
                ])
            })
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let d = profile.domain();
    let v = obj([
        ("schema", Value::from(format!("{}.result/1", d.ns()))),
        ("subject_id", Value::from(report.subject.as_ref()?.as_str())),
        ("profile_digest", profile_digest.map(|x| Value::from(x.as_str())).unwrap_or(Value::Null)),
        ("window", window.unwrap_or(Value::Null)),
        ("subject", subject),
        ("status", Value::from(status)),
        ("policy_digest", Value::from(policy.digest()?.as_str())),
        ("trust_level", policy.min_level.map(|l| Value::Int(l as i64)).unwrap_or(Value::Null)),
        ("properties", Value::Arr(props.into_iter().map(Value::from).collect())),
        ("anchor", anchor),
    ]);
    let id = d.digest("result", &v).ok()?;
    Some((v, id))
}

#[derive(Clone, Debug)]
pub struct ChainReport {
    pub reports: Vec<Report>,
    pub checks: Vec<Check>,
}

impl ChainReport {
    pub fn valid(&self) -> bool {
        self.reports.iter().all(Report::valid) && !self.checks.iter().any(|c| c.status == Status::Fail)
    }
}
