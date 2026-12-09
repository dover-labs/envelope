//! Sidecars, `envelope.sidecar/1` (spec sec. 11).

use crate::anchor::AnchorReceipt;
use crate::attestation::AttestationRecord;
use crate::cosign::Cosignature;
use crate::digest::Id;
use crate::json::{obj, Value};
use crate::merkle::Proof;

#[derive(Clone, Debug, Default)]
pub struct Sidecar {
    pub subject: Option<Id>,
    pub anchors: Vec<(AnchorReceipt, Proof)>,
    pub attestations: Vec<AttestationRecord>,
    pub cosignatures: Vec<Cosignature>,
}

impl Sidecar {
    pub fn new(subject: &Id) -> Self {
        Sidecar { subject: Some(subject.clone()), ..Default::default() }
    }

    pub fn to_value(&self) -> Value {
        obj([
            ("schema", Value::from("envelope.sidecar/1")),
            ("subject", self.subject.as_ref().map(|s| Value::from(s.as_str())).unwrap_or(Value::Null)),
            (
                "anchors",
                Value::Arr(
                    self.anchors
                        .iter()
                        .map(|(r, p)| obj([("receipt", r.to_value()), ("proof", p.to_value())]))
                        .collect(),
                ),
            ),
            ("attestations", Value::Arr(self.attestations.iter().map(|a| a.to_value()).collect())),
            ("cosignatures", Value::Arr(self.cosignatures.iter().map(|c| c.to_value()).collect())),
        ])
    }

    /// Parse a sidecar. Elements that are malformed or name another subject make the
    /// whole sidecar invalid, so a verifier never silently drops evidence it was shown.
    pub fn from_value(v: &Value) -> Result<Sidecar, String> {
        let m = v.as_obj().ok_or("sidecar is not an object")?;
        let keys = ["schema", "subject", "anchors", "attestations", "cosignatures"];
        if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
            return Err("sidecar must have exactly schema, subject, anchors, attestations, cosignatures".into());
        }
        if m["schema"].as_str() != Some("envelope.sidecar/1") {
            return Err("sidecar schema".into());
        }
        let subject = m["subject"].as_str().and_then(Id::parse).ok_or("sidecar subject")?;
        let mut anchors = Vec::new();
        for a in m["anchors"].as_arr().ok_or("anchors must be an array")? {
            let am = a.as_obj().ok_or("anchor element")?;
            if am.len() != 2 {
                return Err("anchor element must have receipt and proof".into());
            }
            let r = AnchorReceipt::from_value(am.get("receipt").ok_or("receipt")?)?;
            let p = Proof::from_value(am.get("proof").ok_or("proof")?).ok_or("malformed proof")?;
            anchors.push((r, p));
        }
        let mut attestations = Vec::new();
        for a in m["attestations"].as_arr().ok_or("attestations must be an array")? {
            let rec = AttestationRecord::from_value(a)?;
            if rec.subject != subject {
                return Err("attestation names another subject".into());
            }
            attestations.push(rec);
        }
        let mut cosignatures = Vec::new();
        for c in m["cosignatures"].as_arr().ok_or("cosignatures must be an array")? {
            let cs = Cosignature::from_value(c)?;
            if cs.subject != subject {
                return Err("cosignature names another subject".into());
            }
            cosignatures.push(cs);
        }
        Ok(Sidecar { subject: Some(subject), anchors, attestations, cosignatures })
    }
}
