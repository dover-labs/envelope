//! Attestations, `envelope.attestation/1` (spec sec. 9).

use crate::digest::Id;
use crate::json::{obj, Value};
use crate::keys::{b64, b64_decode_strict};

/// How the attestation names its subject (spec sec. 9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    ReportData,
    EnclaveKey,
}

impl Binding {
    pub fn name(&self) -> &'static str {
        match self {
            Binding::ReportData => "report-data",
            Binding::EnclaveKey => "enclave-key",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationRecord {
    pub att_type: String,
    pub subject: Id,
    pub binding: Binding,
    pub evidence: Vec<u8>,
    pub enclave_sig: Option<Vec<u8>>,
}

impl AttestationRecord {
    pub fn to_value(&self) -> Value {
        obj([
            ("schema", Value::from("envelope.attestation/1")),
            ("type", Value::from(self.att_type.clone())),
            ("subject", Value::from(self.subject.as_str())),
            ("binding", Value::from(self.binding.name())),
            ("evidence", Value::from(b64(&self.evidence))),
            ("enclave_sig", self.enclave_sig.as_ref().map(|s| Value::from(b64(s))).unwrap_or(Value::Null)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, String> {
        let m = v.as_obj().ok_or("attestation is not an object")?;
        let keys = ["schema", "type", "subject", "binding", "evidence", "enclave_sig"];
        if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
            return Err("attestation must have exactly schema, type, subject, binding, evidence, enclave_sig".into());
        }
        if m["schema"].as_str() != Some("envelope.attestation/1") {
            return Err("attestation schema".into());
        }
        let att_type = m["type"].as_str().ok_or("type")?.to_string();
        let subject = m["subject"].as_str().and_then(Id::parse).ok_or("subject")?;
        let binding = match m["binding"].as_str() {
            Some("report-data") => Binding::ReportData,
            Some("enclave-key") => Binding::EnclaveKey,
            _ => return Err("binding must be report-data or enclave-key".into()),
        };
        let evidence = m["evidence"].as_str().and_then(b64_decode_strict).ok_or("evidence must be canonical base64")?;
        let enclave_sig = match &m["enclave_sig"] {
            Value::Null => None,
            Value::Str(s) => Some(b64_decode_strict(s).ok_or("enclave_sig must be canonical base64")?),
            _ => return Err("enclave_sig must be a string or null".into()),
        };
        match (binding, &enclave_sig) {
            (Binding::EnclaveKey, None) => return Err("enclave-key binding needs enclave_sig".into()),
            (Binding::ReportData, Some(_)) => return Err("report-data binding takes no enclave_sig".into()),
            _ => {}
        }
        Ok(AttestationRecord { att_type, subject, binding, evidence, enclave_sig })
    }
}

/// Verifier configuration for attestations.
#[derive(Clone, Debug)]
pub struct AttestationConfig {
    /// DER root certificates accepted for `aws-nitro/1`. The default is the AWS Nitro
    /// root only. Conformance tests add a test root explicitly.
    pub nitro_roots: Vec<Vec<u8>>,
}

impl Default for AttestationConfig {
    fn default() -> Self {
        #[cfg(feature = "nitro")]
        {
            AttestationConfig { nitro_roots: vec![crate::nitro::aws_root_der()] }
        }
        #[cfg(not(feature = "nitro"))]
        {
            AttestationConfig { nitro_roots: Vec::new() }
        }
    }
}

/// Outcome of verifying one attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationStatus {
    /// Evidence and binding verify. Acceptance also needs the measurement on the
    /// policy allowlist.
    Verified { measurement: String, time_bound: i64, enclave_key_id: Option<String> },
    Unsupported(String),
    Invalid(String),
}

/// Verify an attestation's evidence and binding (spec sec. 9.4).
pub fn verify(rec: &AttestationRecord, cfg: &AttestationConfig) -> AttestationStatus {
    match rec.att_type.as_str() {
        #[cfg(feature = "nitro")]
        "aws-nitro/1" => crate::nitro::verify_record(rec, cfg),
        "amd-sev-snp/1" | "intel-tdx/1" | "nvidia-gpu/1" => {
            AttestationStatus::Unsupported(format!("{} is reserved in v1", rec.att_type))
        }
        other => AttestationStatus::Unsupported(format!("unknown attestation type {other}")),
    }
}
