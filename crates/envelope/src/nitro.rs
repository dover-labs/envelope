//! AWS Nitro Enclaves attestation documents, `aws-nitro/1` (spec sec. 9.4).
//!
//! Structure checks, limits and certificate rules follow Mysten Labs' verifier in
//! `sui-types/src/nitro_attestation.rs` (Apache-2.0), adapted: the chain must start
//! with a configured root byte for byte, validity is checked at the document's own
//! timestamp, and certificate signatures are verified with pure-Rust P-384 code so
//! the crate builds for WebAssembly and zkVM targets.

use crate::attestation::{AttestationConfig, AttestationRecord, AttestationStatus, Binding};
use crate::digest::{hex, Domain};
use crate::keys::{message, PublicKey, DOMAIN_ENCLAVE};
use ciborium::value::{Integer, Value as Cbor};
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use x509_parser::prelude::*;

const MAX_CERT_CHAIN_LENGTH: usize = 10;
const MAX_USER_DATA_LENGTH: usize = 512;
const MAX_NONCE_LENGTH: usize = 512;
const MAX_PK_LENGTH: usize = 1024;
const MAX_PCRS_LENGTH: usize = 32;
const MAX_CERT_LENGTH: usize = 1024;
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";

/// DER of the AWS Nitro Enclaves root certificate (G1). SHA-256 fingerprint
/// 641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b.
pub fn aws_root_der() -> Vec<u8> {
    include_bytes!("roots/aws-nitro-root-g1.der").to_vec()
}

/// A parsed attestation document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroDocument {
    pub module_id: String,
    pub timestamp_ms: u64,
    pub pcrs: Vec<(u8, Vec<u8>)>,
    pub certificate: Vec<u8>,
    pub cabundle: Vec<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
}

impl NitroDocument {
    pub fn pcr(&self, i: u8) -> Option<&[u8]> {
        self.pcrs.iter().find(|(k, _)| *k == i).map(|(_, v)| v.as_slice())
    }
    /// `nitro:sha384:<pcr0>:<pcr1>:<pcr2>` (spec sec. 9.2).
    pub fn measurement(&self) -> Result<String, String> {
        let mut parts = Vec::new();
        for i in 0..3u8 {
            let p = self.pcr(i).ok_or(format!("PCR{i} missing"))?;
            if p.len() != 48 {
                return Err(format!("PCR{i} is not 48 bytes"));
            }
            parts.push(hex(p));
        }
        Ok(format!("nitro:sha384:{}", parts.join(":")))
    }
}

fn read_one(bytes: &[u8]) -> Result<Cbor, String> {
    let mut cur = std::io::Cursor::new(bytes);
    let v: Cbor = ciborium::de::from_reader(&mut cur).map_err(|e| format!("CBOR: {e}"))?;
    if cur.position() as usize != bytes.len() {
        return Err("trailing bytes after CBOR item".into());
    }
    Ok(v)
}

fn bytes_of(v: &Cbor) -> Option<&[u8]> {
    match v {
        Cbor::Bytes(b) => Some(b),
        _ => None,
    }
}

/// Parse the COSE_Sign1 structure and the document; return (document, signed
/// message, signature).
pub fn parse(evidence: &[u8]) -> Result<(NitroDocument, Vec<u8>, Vec<u8>), String> {
    let top = read_one(evidence)?;
    let inner = match top {
        Cbor::Tag(18, b) => *b,
        Cbor::Tag(_, _) => return Err("COSE: unexpected tag".into()),
        other => other,
    };
    let Cbor::Array(items) = inner else { return Err("COSE: not an array".into()) };
    if items.len() != 4 {
        return Err("COSE: array must have four items".into());
    }
    let protected = bytes_of(&items[0]).ok_or("COSE: protected header is not bytes")?.to_vec();
    if !matches!(items[1], Cbor::Map(_)) {
        return Err("COSE: unprotected header is not a map".into());
    }
    let payload = bytes_of(&items[2]).ok_or("COSE: payload is not bytes")?.to_vec();
    let signature = bytes_of(&items[3]).ok_or("COSE: signature is not bytes")?.to_vec();
    match read_one(&protected)? {
        Cbor::Map(m) if m.len() == 1 && m[0].0 == Cbor::Integer(Integer::from(1)) && m[0].1 == Cbor::Integer(Integer::from(-35)) => {}
        _ => return Err("COSE: protected header must be {1: -35}".into()),
    }
    if signature.len() != 96 || payload.is_empty() || payload.len() >= 16384 {
        return Err("COSE: bad signature or payload length".into());
    }
    let doc = parse_document(&payload)?;
    let sig_structure = Cbor::Array(vec![
        Cbor::Text("Signature1".into()),
        Cbor::Bytes(protected),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload),
    ]);
    let mut msg = Vec::new();
    ciborium::ser::into_writer(&sig_structure, &mut msg).map_err(|e| format!("CBOR encode: {e}"))?;
    Ok((doc, msg, signature))
}

fn parse_document(payload: &[u8]) -> Result<NitroDocument, String> {
    let Cbor::Map(entries) = read_one(payload)? else { return Err("document is not a map".into()) };
    let mut get = std::collections::BTreeMap::new();
    for (k, v) in entries {
        let Cbor::Text(k) = k else { return Err("document key is not text".into()) };
        if get.contains_key(&k) {
            return Err(format!("duplicate document key {k}"));
        }
        get.insert(k, v);
    }
    let text = |k: &str| match get.get(k) {
        Some(Cbor::Text(t)) => Ok(t.clone()),
        _ => Err(format!("{k} missing or not text")),
    };
    let opt_bytes = |k: &str, max: usize| -> Result<Option<Vec<u8>>, String> {
        match get.get(k) {
            None | Some(Cbor::Null) => Ok(None),
            Some(Cbor::Bytes(b)) if b.len() <= max => Ok(Some(b.clone())),
            _ => Err(format!("{k} malformed or too long")),
        }
    };
    let module_id = text("module_id")?;
    if module_id.is_empty() {
        return Err("module_id empty".into());
    }
    if text("digest")? != "SHA384" {
        return Err("digest must be SHA384".into());
    }
    let timestamp_ms = match get.get("timestamp") {
        Some(Cbor::Integer(i)) => u64::try_from(*i).map_err(|_| "timestamp out of range")?,
        _ => return Err("timestamp missing".into()),
    };
    if timestamp_ms == 0 {
        return Err("timestamp is zero".into());
    }
    let pcrs = match get.get("pcrs") {
        Some(Cbor::Map(m)) if !m.is_empty() && m.len() <= MAX_PCRS_LENGTH => {
            let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
            for (k, v) in m {
                let idx = match k {
                    Cbor::Integer(i) => u8::try_from(*i).map_err(|_| "PCR index out of range")?,
                    _ => return Err("PCR index is not an integer".into()),
                };
                if idx as usize >= MAX_PCRS_LENGTH || out.iter().any(|(j, _)| *j == idx) {
                    return Err("PCR index out of range or repeated".into());
                }
                let b = bytes_of(v).ok_or("PCR value is not bytes")?;
                if ![32, 48, 64].contains(&b.len()) {
                    return Err("PCR length must be 32, 48 or 64".into());
                }
                out.push((idx, b.to_vec()));
            }
            out
        }
        _ => return Err("pcrs missing or malformed".into()),
    };
    let certificate = match get.get("certificate") {
        Some(Cbor::Bytes(b)) if !b.is_empty() && b.len() <= MAX_CERT_LENGTH => b.clone(),
        _ => return Err("certificate missing or malformed".into()),
    };
    let cabundle = match get.get("cabundle") {
        Some(Cbor::Array(a)) if !a.is_empty() && a.len() < MAX_CERT_CHAIN_LENGTH => a
            .iter()
            .map(|c| match c {
                Cbor::Bytes(b) if !b.is_empty() && b.len() <= MAX_CERT_LENGTH => Ok(b.clone()),
                _ => Err("cabundle entry malformed".to_string()),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("cabundle missing or malformed".into()),
    };
    Ok(NitroDocument {
        module_id,
        timestamp_ms,
        pcrs,
        certificate,
        cabundle,
        public_key: opt_bytes("public_key", MAX_PK_LENGTH)?,
        user_data: opt_bytes("user_data", MAX_USER_DATA_LENGTH)?,
        nonce: opt_bytes("nonce", MAX_NONCE_LENGTH)?,
    })
}

fn ec_key(cert: &X509Certificate<'_>) -> Result<VerifyingKey, String> {
    VerifyingKey::from_sec1_bytes(&cert.public_key().subject_public_key.data).map_err(|_| "certificate key is not P-384".into())
}

/// Verify the chain `roots[k] = cabundle[0], ..., certificate` at time `t_secs`.
pub fn verify_chain(doc: &NitroDocument, roots: &[Vec<u8>], t_secs: i64) -> Result<(), String> {
    if doc.cabundle.is_empty() {
        return Err("cabundle is empty".into());
    }
    if !roots.iter().any(|r| *r == doc.cabundle[0]) {
        return Err("chain does not start with a pinned root".into());
    }
    let mut chain: Vec<&[u8]> = doc.cabundle.iter().map(|c| c.as_slice()).collect();
    chain.push(&doc.certificate);
    if chain.len() > MAX_CERT_CHAIN_LENGTH {
        return Err("chain too long".into());
    }
    let at = ASN1Time::from_timestamp(t_secs).map_err(|_| "bad timestamp")?;
    let parsed: Vec<X509Certificate<'_>> = chain
        .iter()
        .map(|der| {
            let (rest, c) = X509Certificate::from_der(der).map_err(|e| format!("certificate: {e}"))?;
            if !rest.is_empty() {
                return Err("trailing bytes after certificate".to_string());
            }
            Ok(c)
        })
        .collect::<Result<_, _>>()?;
    let n = parsed.len();
    for (i, cert) in parsed.iter().enumerate() {
        if !cert.validity().is_valid_at(at) {
            return Err(format!("certificate {i} not valid at the document time"));
        }
        let ku = cert.key_usage().map_err(|_| "bad key usage")?.ok_or("missing key usage")?;
        let is_leaf = i == n - 1;
        if is_leaf {
            if !ku.value.digital_signature() {
                return Err("leaf certificate lacks digitalSignature".into());
            }
            if let Some(bc) = cert.basic_constraints().map_err(|_| "bad basic constraints")? {
                if bc.value.ca || bc.value.path_len_constraint.is_some() {
                    return Err("leaf certificate is a CA".into());
                }
            }
        } else {
            if !ku.value.key_cert_sign() {
                return Err("CA certificate lacks keyCertSign".into());
            }
            let bc = cert.basic_constraints().map_err(|_| "bad basic constraints")?.ok_or("CA certificate lacks basic constraints")?;
            if !bc.critical || !bc.value.ca {
                return Err("CA certificate basic constraints invalid".into());
            }
            if let Some(pl) = bc.value.path_len_constraint {
                // CA certificates that follow this one before the leaf.
                let following = n - i - 2;
                if following > pl as usize {
                    return Err("pathLenConstraint exceeded".into());
                }
            }
        }
        if i > 0 {
            let issuer = &parsed[i - 1];
            if cert.issuer() != issuer.subject() {
                return Err(format!("certificate {i} issuer mismatch"));
            }
            if cert.signature_algorithm.algorithm.to_id_string() != OID_ECDSA_SHA384 {
                return Err("certificate signature is not ecdsa-with-SHA384".into());
            }
            let sig = Signature::from_der(&cert.signature_value.data).map_err(|_| "certificate signature encoding")?;
            ec_key(issuer)?
                .verify(cert.tbs_certificate.as_ref(), &sig)
                .map_err(|_| format!("certificate {i} signature fails"))?;
        }
    }
    Ok(())
}

/// Verify an `aws-nitro/1` attestation record (spec sec. 9.4).
pub fn verify_record(rec: &AttestationRecord, cfg: &AttestationConfig) -> AttestationStatus {
    let inv = AttestationStatus::Invalid;
    let (doc, msg, sig) = match parse(&rec.evidence) {
        Ok(x) => x,
        Err(e) => return inv(e),
    };
    let t_secs = (doc.timestamp_ms / 1000) as i64;
    if let Err(e) = verify_chain(&doc, &cfg.nitro_roots, t_secs) {
        return inv(e);
    }
    let leaf = match X509Certificate::from_der(&doc.certificate) {
        Ok((_, c)) => c,
        Err(e) => return inv(format!("leaf: {e}")),
    };
    let key = match ec_key(&leaf) {
        Ok(k) => k,
        Err(e) => return inv(e),
    };
    let Ok(signature) = Signature::from_slice(&sig) else { return inv("COSE signature encoding".into()) };
    if key.verify(&msg, &signature).is_err() {
        return inv("COSE signature fails".into());
    }
    let measurement = match doc.measurement() {
        Ok(m) => m,
        Err(e) => return inv(e),
    };
    if doc.pcr(0).map(|p| p.iter().all(|b| *b == 0)).unwrap_or(true) {
        return inv("PCR0 is all zeros: a debug-mode enclave".into());
    }
    let mut enclave_key_id = None;
    match rec.binding {
        Binding::ReportData => {
            if doc.user_data.as_deref() != Some(rec.subject.as_str().as_bytes()) {
                return inv("user_data does not name the subject".into());
            }
        }
        Binding::EnclaveKey => {
            let Some(pk) = doc.public_key.as_deref().and_then(|b| <[u8; 32]>::try_from(b).ok()).and_then(|b| PublicKey::from_bytes(&b)) else {
                return inv("public_key is not a valid 32-byte Ed25519 key".into());
            };
            let Some(es) = &rec.enclave_sig else { return inv("missing enclave_sig".into()) };
            if !pk.verify(&message(&Domain::envelope(), DOMAIN_ENCLAVE, &rec.subject), es) {
                return inv("enclave signature fails".into());
            }
            enclave_key_id = Some(pk.key_id());
        }
    }
    AttestationStatus::Verified { measurement, time_bound: t_secs, enclave_key_id }
}
