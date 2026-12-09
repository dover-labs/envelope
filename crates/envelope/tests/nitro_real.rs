//! Real AWS Nitro attestation documents from Mysten Labs' Sui test suite (Apache-2.0).

use envelope::attestation::{AttestationConfig, AttestationRecord, AttestationStatus, Binding};
use envelope::digest::{unhex, Id};
use envelope::nitro;

fn fixture(name: &str) -> Vec<u8> {
    let hex = std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    unhex(hex.trim()).unwrap()
}

#[test]
fn real_documents_verify_against_aws_root() {
    for f in ["nitro-fixed_valid_attestation.hex", "nitro-valid_pcr16_attestation.hex"] {
        let ev = fixture(f);
        let (doc, _msg, _sig) = nitro::parse(&ev).unwrap();
        let roots = vec![nitro::aws_root_der()];
        nitro::verify_chain(&doc, &roots, (doc.timestamp_ms / 1000) as i64).unwrap();
        // A day later the leaf certificate has expired: archival checks use the document time.
        assert!(nitro::verify_chain(&doc, &roots, (doc.timestamp_ms / 1000) as i64 + 86_400).is_err());
        let m = doc.measurement().unwrap();
        assert!(m.starts_with("nitro:sha384:"));
        println!("{f}: ts={} user_data={:?} pk_len={:?} {}", doc.timestamp_ms, doc.user_data.as_ref().map(|u| u.len()), doc.public_key.as_ref().map(|p| p.len()), m);
        // The full record verifies up to the binding, which these documents do not carry.
        let subject = Id::parse("sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let rec = AttestationRecord { att_type: "aws-nitro/1".into(), subject, binding: Binding::ReportData, evidence: ev.clone(), enclave_sig: None };
        match envelope::attestation::verify(&rec, &AttestationConfig::default()) {
            // The first document comes from a debug-mode enclave (all-zero PCRs), which
            // Envelope rejects; the second carries real PCRs and fails only the binding.
            AttestationStatus::Invalid(e) => assert!(e.contains("user_data") || (f.contains("fixed") && e.contains("debug")), "{e}"),
            other => panic!("expected binding failure, got {other:?}"),
        }
        // Without the AWS root pinned, the chain is refused.
        let none = AttestationConfig { nitro_roots: vec![] };
        assert!(matches!(envelope::attestation::verify(&rec, &none), AttestationStatus::Invalid(e) if e.contains("pinned root")));
        // A flipped payload byte breaks the COSE signature or the parse.
        let mut bad = ev.clone();
        let k = bad.len() - 200;
        bad[k] ^= 1;
        let rec2 = AttestationRecord { evidence: bad, ..rec };
        assert!(matches!(envelope::attestation::verify(&rec2, &AttestationConfig::default()), AttestationStatus::Invalid(_)));
    }
}
