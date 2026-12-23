// SPDX-License-Identifier: Apache-2.0
//! Hardwired silicon attestation verifier (`hardwired-asic/1`, `spec/jev-v1.md` sec. 5).
//!
//! Verifies:
//! 1. Strict DER `SEQUENCE` of X.509 v3 Ed25519 certificates `[root_ca, ..., device_leaf]`
//!    whose first certificate matches a caller-pinned trust anchor byte for byte.
//! 2. Full certificate chain validity, BasicConstraints, KeyUsage, issuer/subject binding,
//!    and strict Ed25519 signatures along every link in the chain.
//! 3. Mandatory experimental profile OID extensions (`1.3.6.1.3.20261.{1,2,3}`):
//!    - `1.3.6.1.3.20261.1`: 32-byte SHA-256 photomask digest (`mask_digest`)
//!    - `1.3.6.1.3.20261.2`: non-empty silicon serial / PUF identifier
//!    - `1.3.6.1.3.20261.3`: 1-byte hardware security fuse bitfield (JTAG, scan chains,
//!      weight override fused off)
//! 4. Strict Ed25519 device signature (`enclave_sig`) by the leaf certificate public key
//!    over `envelope/v1/enclave-sig\0<subject_id>`.

use envelope::attestation::{AttestationRecord, AttestationStatus, Binding};
use envelope::digest::{Domain, Id};
use envelope::keys::{message, PublicKey, DOMAIN_ENCLAVE};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

pub const ATTESTATION_TYPE: &str = "hardwired-asic/1";

/// Experimental profile OIDs under IANA `iso.org.dod.internet.experimental` (`1.3.6.1.3`).
pub const OID_PHOTOMASK_DIGEST: &str = "1.3.6.1.3.20261.1";
pub const OID_SILICON_SERIAL: &str = "1.3.6.1.3.20261.2";
pub const OID_SECURITY_FUSES: &str = "1.3.6.1.3.20261.3";

/// RFC 8410 Ed25519 OID (`id-Ed25519`).
pub const OID_ED25519: &str = "1.3.101.112";

/// Bit 0: JTAG fused off, Bit 1: scan chains fused off, Bit 2: weight override fused off.
pub const REQUIRED_SECURITY_FUSE_MASK: u8 = 0b0000_0111;

const MAX_CERT_CHAIN_LENGTH: usize = 6;
const MAX_CERT_LENGTH: usize = 4096;

/// Caller-pinned trust anchors for `hardwired-asic/1` verification.
///
/// Fails closed if `trusted_roots` is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsicTrustConfig {
    /// Exact DER bytes of trusted root CA certificates.
    pub trusted_roots: Vec<Vec<u8>>,
}

impl AsicTrustConfig {
    pub fn new(trusted_roots: Vec<Vec<u8>>) -> Self {
        Self { trusted_roots }
    }
}

/// Extracted immutable silicon measurements from a verified `hardwired-asic/1` leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsicMeasurement {
    pub mask_digest: Id,
    pub silicon_serial: Vec<u8>,
    pub security_fuses: u8,
    pub not_before: i64,
    pub not_after: i64,
    pub device_key: PublicKey,
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    } else {
        assert!(len <= 0xffff_ffff, "DER length exceeds 4 octets");
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

/// Encode an ordered certificate chain `[root_ca_der, ..., leaf_der]` as a canonical DER `SEQUENCE`.
pub fn encode_cert_chain_der(certs: &[&[u8]]) -> Vec<u8> {
    let body_len: usize = certs.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(1 + 4 + body_len);
    out.push(0x30);
    encode_der_len(body_len, &mut out);
    for c in certs {
        out.extend_from_slice(c);
    }
    out
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".into());
    }
    let tag = input[0];
    let b1 = input[1];
    let (len, hdr_len) = if b1 < 0x80 {
        (b1 as usize, 2usize)
    } else if b1 == 0x80 {
        return Err("indefinite DER length forbidden".into());
    } else {
        let n_octets = (b1 & 0x7f) as usize;
        if n_octets == 0 || n_octets > 4 || input.len() < 2 + n_octets {
            return Err("invalid DER length header".into());
        }
        // Reject non-canonical (leading-zero) long-form length encodings.
        if input[2] == 0 {
            return Err("non-canonical DER length".into());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + n_octets] {
            val = (val << 8) | (b as usize);
        }
        if val < 0x80 {
            return Err("non-canonical DER short length encoded in long form".into());
        }
        (val, 2 + n_octets)
    };
    let end = hdr_len.checked_add(len).ok_or("DER length overflow")?;
    if end > input.len() {
        return Err("DER value exceeds buffer".into());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

/// Parse a DER `SEQUENCE` of X.509 certificates with zero trailing bytes.
pub fn parse_cert_chain_der(evidence: &[u8]) -> Result<Vec<&[u8]>, String> {
    let (tag, mut body, rest) = read_der_tlv(evidence)?;
    if tag != 0x30 {
        return Err("evidence must be a DER SEQUENCE of certificates".into());
    }
    if !rest.is_empty() {
        return Err("trailing bytes after certificate chain SEQUENCE".into());
    }
    let mut certs = Vec::new();
    while !body.is_empty() {
        let (ctag, cval, next) = read_der_tlv(body)?;
        if ctag != 0x30 {
            return Err("certificate chain entry is not a DER SEQUENCE".into());
        }
        let consumed = body.len() - next.len();
        if consumed == 0 || consumed > MAX_CERT_LENGTH || cval.is_empty() {
            return Err("certificate length out of bounds".into());
        }
        certs.push(&body[..consumed]);
        body = next;
        if certs.len() > MAX_CERT_CHAIN_LENGTH {
            return Err("certificate chain exceeds maximum length".into());
        }
    }
    if certs.len() < 2 {
        return Err("certificate chain must include pinned root CA and leaf certificate".into());
    }
    Ok(certs)
}

fn extract_ed25519_key(cert: &X509Certificate<'_>) -> Result<PublicKey, String> {
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err("certificate public key algorithm is not Ed25519".into());
    }
    if spki.algorithm.parameters.is_some() {
        return Err("Ed25519 AlgorithmIdentifier must omit parameters".into());
    }
    let raw: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes")?;
    PublicKey::from_bytes(&raw).ok_or_else(|| "Ed25519 public key is non-canonical or small-order".into())
}

/// Extract and validate the three mandatory OID extensions and Ed25519 device key
/// from a DER-encoded X.509 leaf certificate.
pub fn parse_asic_leaf_der(der: &[u8]) -> Result<AsicMeasurement, String> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| format!("x509 parse: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing bytes after leaf certificate".into());
    }
    let device_key = extract_ed25519_key(&cert)?;

    let mut mask_digest: Option<Id> = None;
    let mut silicon_serial: Option<Vec<u8>> = None;
    let mut security_fuses: Option<u8> = None;

    for ext in cert.extensions() {
        let oid = ext.oid.to_id_string();
        match oid.as_str() {
            OID_PHOTOMASK_DIGEST => {
                if mask_digest.is_some() {
                    return Err("duplicate photomask digest OID".into());
                }
                let bytes: [u8; 32] = ext
                    .value
                    .try_into()
                    .map_err(|_| "photomask digest OID must contain exactly 32 bytes")?;
                mask_digest = Some(Id::from_hash(bytes));
            }
            OID_SILICON_SERIAL => {
                if silicon_serial.is_some() {
                    return Err("duplicate silicon serial OID".into());
                }
                if ext.value.is_empty() {
                    return Err("silicon serial OID must be non-empty".into());
                }
                silicon_serial = Some(ext.value.to_vec());
            }
            OID_SECURITY_FUSES => {
                if security_fuses.is_some() {
                    return Err("duplicate security fuses OID".into());
                }
                if ext.value.len() != 1 {
                    return Err("hardware security fuses OID must contain exactly 1 byte".into());
                }
                security_fuses = Some(ext.value[0]);
            }
            _ => {}
        }
    }

    let mask_digest = mask_digest.ok_or("missing photomask digest OID 1.3.6.1.3.20261.1")?;
    let silicon_serial = silicon_serial.ok_or("missing silicon serial OID 1.3.6.1.3.20261.2")?;
    let security_fuses = security_fuses.ok_or("missing security fuses OID 1.3.6.1.3.20261.3")?;

    if (security_fuses & REQUIRED_SECURITY_FUSE_MASK) != REQUIRED_SECURITY_FUSE_MASK {
        return Err("hardware security fuses do not certify JTAG, scan chains, and weight override disabled".into());
    }

    let validity = cert.validity();
    Ok(AsicMeasurement {
        mask_digest,
        silicon_serial,
        security_fuses,
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        device_key,
    })
}

fn verify_asic_chain(chain_der: &[&[u8]], cfg: &AsicTrustConfig, t_secs: i64) -> Result<(), String> {
    if cfg.trusted_roots.is_empty() {
        return Err("no trusted root certificates configured".into());
    }
    if !cfg.trusted_roots.iter().any(|r| r.as_slice() == chain_der[0]) {
        return Err("certificate chain does not start with a pinned root".into());
    }

    let at = ASN1Time::from_timestamp(t_secs).map_err(|_| "invalid verification timestamp")?;
    let parsed: Vec<X509Certificate<'_>> = chain_der
        .iter()
        .map(|der| {
            let (rest, cert) = X509Certificate::from_der(der).map_err(|e| format!("certificate parse: {e}"))?;
            if !rest.is_empty() {
                return Err("trailing bytes after certificate".to_string());
            }
            Ok(cert)
        })
        .collect::<Result<_, _>>()?;

    let n = parsed.len();
    for (i, cert) in parsed.iter().enumerate() {
        if !cert.validity().is_valid_at(at) {
            return Err(format!("certificate {i} not valid at observed_at"));
        }
        let ku = cert
            .key_usage()
            .map_err(|_| "malformed keyUsage extension")?
            .ok_or("missing keyUsage extension")?;
        let is_leaf = i == n - 1;
        if is_leaf {
            if !ku.value.digital_signature() {
                return Err("leaf certificate lacks digitalSignature keyUsage".into());
            }
            if let Some(bc) = cert.basic_constraints().map_err(|_| "malformed basicConstraints extension")? {
                if bc.value.ca || bc.value.path_len_constraint.is_some() {
                    return Err("leaf certificate must not be a CA".into());
                }
            }
        } else {
            if !ku.value.key_cert_sign() {
                return Err("CA certificate lacks keyCertSign keyUsage".into());
            }
            let bc = cert
                .basic_constraints()
                .map_err(|_| "malformed basicConstraints extension")?
                .ok_or("CA certificate lacks basicConstraints extension")?;
            if !bc.critical || !bc.value.ca {
                return Err("CA certificate basicConstraints must be critical with ca=true".into());
            }
            if let Some(pl) = bc.value.path_len_constraint {
                let following_cas = n - i - 2;
                if following_cas > pl as usize {
                    return Err("CA pathLenConstraint exceeded".into());
                }
            }
        }
        if i > 0 {
            let issuer = &parsed[i - 1];
            if cert.issuer() != issuer.subject() {
                return Err(format!("certificate {i} issuer does not match parent subject"));
            }
            if cert.signature_algorithm.algorithm.to_id_string() != OID_ED25519 {
                return Err(format!("certificate {i} signature algorithm is not Ed25519"));
            }
            if cert.signature_algorithm.parameters.is_some() {
                return Err(format!("certificate {i} Ed25519 signature must omit parameters"));
            }
            let issuer_pk = extract_ed25519_key(issuer)?;
            if !issuer_pk.verify(cert.tbs_certificate.as_ref(), cert.signature_value.data.as_ref()) {
                return Err(format!("certificate {i} Ed25519 signature verification failed"));
            }
        }
    }
    Ok(())
}

/// Verify a `hardwired-asic/1` attestation record against caller-pinned CA roots,
/// expected `mask_digest`, and `observed_unix_ts`.
///
/// Requires `binding == enclave-key` with a strict 64-byte Ed25519 `enclave_sig` by the
/// verified leaf device key over `envelope/v1/enclave-sig\0<subject_id>`.
pub fn verify_hardwired_asic(
    rec: &AttestationRecord,
    cfg: &AsicTrustConfig,
    expected_mask_digest: &Id,
    observed_unix_ts: i64,
) -> AttestationStatus {
    if rec.att_type != ATTESTATION_TYPE {
        return AttestationStatus::Unsupported(format!("expected {ATTESTATION_TYPE}, got {}", rec.att_type));
    }
    if rec.binding != Binding::EnclaveKey {
        return AttestationStatus::Invalid("hardwired-asic/1 requires enclave-key binding".into());
    }
    let Some(enclave_sig) = rec.enclave_sig.as_deref() else {
        return AttestationStatus::Invalid("hardwired-asic/1 requires enclave_sig".into());
    };
    if enclave_sig.len() != 64 {
        return AttestationStatus::Invalid("hardwired-asic/1 enclave_sig must be 64 bytes".into());
    }

    let chain_der = match parse_cert_chain_der(&rec.evidence) {
        Ok(c) => c,
        Err(e) => return AttestationStatus::Invalid(e),
    };
    if let Err(e) = verify_asic_chain(&chain_der, cfg, observed_unix_ts) {
        return AttestationStatus::Invalid(e);
    }

    let leaf_der = chain_der[chain_der.len() - 1];
    let meas = match parse_asic_leaf_der(leaf_der) {
        Ok(m) => m,
        Err(e) => return AttestationStatus::Invalid(e),
    };

    if observed_unix_ts < meas.not_before || observed_unix_ts > meas.not_after {
        return AttestationStatus::Invalid("device certificate expired or not yet valid at observed_at".into());
    }
    if &meas.mask_digest != expected_mask_digest {
        return AttestationStatus::Invalid(format!(
            "photomask digest mismatch: got {}, expected {}",
            meas.mask_digest, expected_mask_digest
        ));
    }

    let msg = message(&Domain::envelope(), DOMAIN_ENCLAVE, &rec.subject);
    if !meas.device_key.verify(&msg, enclave_sig) {
        return AttestationStatus::Invalid("device enclave_sig verification failed".into());
    }

    AttestationStatus::Verified {
        measurement: meas.mask_digest.as_str().to_string(),
        time_bound: observed_unix_ts,
        enclave_key_id: Some(meas.device_key.key_id()),
    }
}
