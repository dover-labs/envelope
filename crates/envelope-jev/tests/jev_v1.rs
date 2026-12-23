// SPDX-License-Identifier: Apache-2.0
//! End-to-end verification tests for TypeSafe Jev v1 (`crates/envelope-jev`).

use envelope::attestation::{AttestationRecord, AttestationStatus, Binding};
use envelope::digest::{sha256, Domain, Id};
use envelope::json::{self, obj, Value};
use envelope::keys::{message, PinnedKeys, SecretKey, DOMAIN_ENCLAVE};
use envelope::merkle;
use envelope::profile::Profile;
use envelope::verify::{Status, Verifier};
use envelope_jev::asic::{
    encode_cert_chain_der, verify_hardwired_asic, AsicTrustConfig, ATTESTATION_TYPE,
    REQUIRED_SECURITY_FUSE_MASK,
};
use envelope_jev::profile::{
    build_result_attestation, check_classifier_ref, compute_bundle_summary, BASE_LIMITATIONS,
    JEV_LIMITATIONS, JevV1,
};
use envelope_jev::q4::{classify_q8_logits, matvec_q4, shift_add_mul, CalibrationBand};

fn sample_classifier() -> (Value, Id) {
    let domain = Domain::new("jev", 1).unwrap();
    let weights_digest = Id::from_hash(sha256(b"sample-gate-q4-weights-v1"));
    let mask_digest = Id::from_hash(sha256(b"sample-gate-gdsii-mask-v1"));
    let base = obj([
        ("schema", Value::from("jev.classifier-ref/1")),
        ("name", Value::from("sample-gate-v1")),
        ("version", Value::Int(1)),
        ("topology_class", Value::from("shift-add-tree/q4")),
        ("parameter_count", Value::Int(14_200_000)),
        ("weights_digest", Value::from(weights_digest.as_str())),
        ("mask_digest", Value::from(mask_digest.as_str())),
        (
            "vocabulary",
            Value::Arr(vec![
                Value::from("CLASS_APPROVE"),
                Value::from("CLASS_CAP_EXCEEDED"),
                Value::from("CLASS_SCOPE_MISMATCH"),
                Value::from("CLASS_ANOMALY"),
                Value::from("CLASS_INDETERMINATE"),
            ]),
        ),
        (
            "calibration_thresholds",
            obj([
                ("tier_a_min_margin_q8", Value::Int(204)),
                ("tier_b_min_margin_q8", Value::Int(128)),
            ]),
        ),
        ("created_at", Value::from("2026-11-28T12:00:00Z")),
    ]);
    let cid = domain.digest("classifier-ref", &base).unwrap();
    let mut map = base.as_obj().unwrap().clone();
    map.insert("classifier_id".into(), Value::from(cid.as_str()));
    (Value::Obj(map), cid)
}

#[allow(clippy::too_many_arguments)]
fn gate_record_unsigned(
    cid: &Id,
    input_bytes: &[u8],
    discriminant: u16,
    enum_out: &str,
    conf_q8: u8,
    margin_q8: u8,
    band: CalibrationBand,
    observed_at: &str,
) -> Value {
    let inp = Id::from_hash(sha256(input_bytes));
    obj([
        ("schema", Value::from("jev.gate-result/1")),
        ("classifier_ref", Value::from(cid.as_str())),
        ("input_digest", Value::from(inp.as_str())),
        ("discriminant", Value::Int(i64::from(discriminant))),
        ("enum_output", Value::from(enum_out)),
        ("confidence_q8", Value::Int(i64::from(conf_q8))),
        ("margin_q8", Value::Int(i64::from(margin_q8))),
        ("calibration_band", Value::from(band.as_str())),
        ("hardware_execution_cycles", Value::Int(6)),
        ("observed_at", Value::from(observed_at)),
    ])
}

#[test]
fn q4_shift_add_matches_exact_integer_multiplication_zero_ulp() {
    let activations = [-1_000_000i64, -127, -1, 0, 1, 42, 65535, 1_000_000];
    for &x in &activations {
        for w in -8i8..=7i8 {
            assert_eq!(
                shift_add_mul(x, w).unwrap(),
                x * i64::from(w),
                "mismatch for x={x}, w={w}"
            );
        }
    }
    assert!(shift_add_mul(10, 8).is_err());
    assert!(shift_add_mul(10, -9).is_err());
    // Fail-closed overflow parity with C99 `jev_q4.h`
    assert!(shift_add_mul(i64::MIN, -1).is_err());
    assert!(shift_add_mul(i64::MAX, 2).is_err());
    assert!(shift_add_mul(i64::MAX / 4 + 1, 7).is_err());
    assert!(shift_add_mul(i64::MIN / 4, -8).is_err());
    assert!(matvec_q4(&[1], &[1], 1, 1, &[i64::MAX]).is_err());

    let extreme = classify_q8_logits(&[i64::MAX, i64::MIN], 200, 128).unwrap();
    assert_eq!(extreme.discriminant, 0);
    assert_eq!(extreme.confidence_q8, 255);
    assert_eq!(extreme.margin_q8, 255);
    assert_eq!(extreme.calibration_band, CalibrationBand::TierAHighCertainty);

    // 5-class Q4 linear head over 4-feature integer input
    let x = [120i32, -40, 80, 16];
    let w: Vec<i8> = vec![
        7, -2, 5, 1,  // class 0 (strong match)
        -3, 4, -2, 0, // class 1
        1, 1, -5, 2,  // class 2
        -4, -3, 1, 1, // class 3
        0, 0, 0, 0,   // class 4
    ];
    let bias = [0i64; 5];
    let logits = matvec_q4(&x, &w, 5, 4, &bias).unwrap();
    assert_eq!(logits[0], 120 * 7 + (-40) * (-2) + 80 * 5 + 16);
    let cls = classify_q8_logits(&logits, 204, 128).unwrap();
    assert_eq!(cls.discriminant, 0);
    assert_eq!(cls.calibration_band, CalibrationBand::TierAHighCertainty);
    assert!(cls.confidence_q8 >= 245);
    assert!(cls.margin_q8 >= 204);
}

fn validate_against_schema(root_schema: &Value, def_name: &str, val: &Value) -> Result<(), String> {
    let defs = root_schema
        .get("$defs")
        .and_then(Value::as_obj)
        .ok_or("missing $defs")?;
    let schema = defs
        .get(def_name)
        .ok_or_else(|| format!("missing $defs/{def_name}"))?;
    validate_node(defs, schema, val, def_name)
}

fn validate_node(
    defs: &std::collections::BTreeMap<String, Value>,
    schema: &Value,
    val: &Value,
    path: &str,
) -> Result<(), String> {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        let name = r
            .strip_prefix("#/$defs/")
            .ok_or_else(|| format!("{path}: unsupported $ref {r}"))?;
        let target = defs
            .get(name)
            .ok_or_else(|| format!("{path}: missing $ref target {name}"))?;
        return validate_node(defs, target, val, path);
    }
    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_arr) {
        let mut matched = 0usize;
        for branch in one_of {
            if validate_node(defs, branch, val, path).is_ok() {
                matched += 1;
            }
        }
        if matched != 1 {
            return Err(format!("{path}: oneOf matched {matched} branches"));
        }
        return Ok(());
    }
    if let Some(c) = schema.get("const") {
        if val != c {
            return Err(format!("{path}: const mismatch"));
        }
    }
    if let Some(e) = schema.get("enum").and_then(Value::as_arr) {
        if !e.contains(val) {
            return Err(format!("{path}: value not in enum"));
        }
    }
    if let Some(ty) = schema.get("type").and_then(Value::as_str) {
        match ty {
            "null" => {
                if !matches!(val, Value::Null) {
                    return Err(format!("{path}: expected null"));
                }
            }
            "string" => {
                let s = val.as_str().ok_or_else(|| format!("{path}: expected string"))?;
                if let Some(min_l) = schema.get("minLength").and_then(Value::as_int) {
                    if (s.len() as i64) < min_l {
                        return Err(format!("{path}: string shorter than minLength"));
                    }
                }
            }
            "integer" => {
                let n = val.as_int().ok_or_else(|| format!("{path}: expected integer"))?;
                if let Some(min_v) = schema.get("minimum").and_then(Value::as_int) {
                    if n < min_v {
                        return Err(format!("{path}: integer {n} < minimum {min_v}"));
                    }
                }
                if let Some(max_v) = schema.get("maximum").and_then(Value::as_int) {
                    if n > max_v {
                        return Err(format!("{path}: integer {n} > maximum {max_v}"));
                    }
                }
            }
            "array" => {
                let arr = val.as_arr().ok_or_else(|| format!("{path}: expected array"))?;
                if let Some(min_i) = schema.get("minItems").and_then(Value::as_int) {
                    if (arr.len() as i64) < min_i {
                        return Err(format!("{path}: array length < minItems"));
                    }
                }
                if schema.get("uniqueItems") == Some(&Value::Bool(true)) {
                    let mut seen = std::collections::BTreeSet::new();
                    for item in arr {
                        if !seen.insert(item.to_canonical_string()) {
                            return Err(format!("{path}: duplicate array item"));
                        }
                    }
                }
                if let Some(item_schema) = schema.get("items") {
                    for (idx, item) in arr.iter().enumerate() {
                        validate_node(defs, item_schema, item, &format!("{path}[{idx}]"))?;
                    }
                }
            }
            "object" => {
                let obj_map = val.as_obj().ok_or_else(|| format!("{path}: expected object"))?;
                if let Some(req) = schema.get("required").and_then(Value::as_arr) {
                    for rk in req {
                        let k = rk.as_str().unwrap();
                        if !obj_map.contains_key(k) {
                            return Err(format!("{path}: missing required key {k}"));
                        }
                    }
                }
                let props = schema.get("properties").and_then(Value::as_obj);
                let addl = schema.get("additionalProperties");
                for (k, v) in obj_map {
                    if let Some(ps) = props.and_then(|p| p.get(k)) {
                        validate_node(defs, ps, v, &format!("{path}.{k}"))?;
                    } else if addl == Some(&Value::Bool(false)) {
                        return Err(format!("{path}: unexpected additional property {k}"));
                    } else if let Some(addl_schema) = addl.filter(|a| a.as_obj().is_some()) {
                        validate_node(defs, addl_schema, v, &format!("{path}.{k}"))?;
                    }
                }
            }
            other => return Err(format!("{path}: unsupported type {other}")),
        }
    }
    Ok(())
}

#[test]
fn atomic_gate_result_and_bundle_verify_through_envelope_verifier() {
    let domain = Domain::new("jev", 1).unwrap();
    let sk = SecretKey::from_seed(&[0x42; 32]);
    let keys = PinnedKeys::new(vec![sk.public()]);

    let (clf, cid) = sample_classifier();
    assert_eq!(check_classifier_ref(&clf).unwrap(), cid);

    // 1. Atomic signed jev.gate-result/1
    let r0 = gate_record_unsigned(
        &cid,
        b"payload-0001.bin",
        0,
        "CLASS_APPROVE",
        251,
        218,
        CalibrationBand::TierAHighCertainty,
        "2026-11-28T21:15:00Z",
    );
    let r0_id = domain.digest("gate-result", &r0).unwrap();
    let sig_obj = sk.sign_id(&domain, "sig", &r0_id);
    let mut signed_r0_map = r0.as_obj().unwrap().clone();
    signed_r0_map.insert("sig".into(), sig_obj.to_value());
    let signed_r0 = Value::Obj(signed_r0_map);

    let mut v = Verifier::new(&JevV1, &keys);
    v.params = Some(&clf);
    let rep_atomic = v.verify(&signed_r0, None, None);
    assert!(rep_atomic.valid(), "atomic record failed: {:?}", rep_atomic.checks);
    assert_eq!(rep_atomic.limitations.len(), 8);

    // 2. Signed jev.bundle/1 with 2 inline records + jev-eval/1 summary reproduction
    let r1 = gate_record_unsigned(
        &cid,
        b"payload-0002.bin",
        1,
        "CLASS_CAP_EXCEEDED",
        210,
        150,
        CalibrationBand::TierBModerateCertainty,
        "2026-11-28T21:30:00Z",
    );
    let records = vec![r0.clone(), r1.clone()];
    let leaves: Vec<Id> = records
        .iter()
        .map(|r| JevV1.committed_record_id(r).unwrap())
        .collect();
    let root = merkle::root(&domain, &leaves);
    let summary = compute_bundle_summary(&records).unwrap();
    let limitations: Vec<Value> = BASE_LIMITATIONS
        .iter()
        .chain(JEV_LIMITATIONS.iter())
        .map(|s| Value::from(*s))
        .collect();

    let body = obj([
        ("schema", Value::from("jev.bundle/1")),
        ("created_at", Value::from("2026-11-28T22:00:00Z")),
        ("emitter", obj([("key_id", Value::from(sk.public().key_id()))])),
        (
            "classifier",
            obj([
                ("id", Value::from("sample-gate-v1")),
                ("digest", Value::from(cid.as_str())),
            ]),
        ),
        ("engine", Value::from("jev-eval/1")),
        (
            "window",
            obj([
                ("start", Value::from("2026-11-28T21:00:00Z")),
                ("end", Value::from("2026-11-28T22:00:00Z")),
            ]),
        ),
        (
            "results",
            obj([
                ("count", Value::Int(2)),
                ("root", Value::from(root.as_str())),
                ("inline", Value::Arr(records)),
            ]),
        ),
        ("summary", summary),
        (
            "source_classes",
            Value::Arr(vec![Value::from("hardwired-asic")]),
        ),
        ("limitations", Value::Arr(limitations)),
        ("prev", Value::Null),
    ]);
    let bundle_id = domain.digest("bundle", &body).unwrap();
    let bsig = sk.sign_id(&domain, "bundle-signature", &bundle_id);
    let bundle = obj([
        ("bundle_id", Value::from(bundle_id.as_str())),
        ("body", body.clone()),
        ("signature", bsig.to_value()),
    ]);

    let rep_bundle = v.verify(&bundle, None, None);
    assert!(rep_bundle.valid(), "bundle failed: {:?}", rep_bundle.checks);
    let rep_check = rep_bundle
        .checks
        .iter()
        .find(|c| c.name == "result.reproduce")
        .unwrap();
    assert_eq!(rep_check.status, Status::Pass);

    // Negative mutation: tamper summary count -> result.reproduce MUST fail
    let mut bad_body = body.as_obj().unwrap().clone();
    bad_body.insert("summary".into(), obj([("CLASS_APPROVE", Value::Int(99))]));
    let bad_body_val = Value::Obj(bad_body);
    let bad_id = domain.digest("bundle", &bad_body_val).unwrap();
    let bad_sig = sk.sign_id(&domain, "bundle-signature", &bad_id);
    let bad_bundle = obj([
        ("bundle_id", Value::from(bad_id.as_str())),
        ("body", bad_body_val),
        ("signature", bad_sig.to_value()),
    ]);
    let rep_bad = v.verify(&bad_bundle, None, None);
    assert!(!rep_bad.valid());
    let bad_check = rep_bad
        .checks
        .iter()
        .find(|c| c.name == "result.reproduce")
        .unwrap();
    assert_eq!(bad_check.status, Status::Fail);

    // 3. Compact result attestation jev.result/1 (`spec/jev-v1.md` sec. 3.4)
    let policy_digest = Id::from_hash(sha256(b"policy-v1"));
    let anchored_root = Id::from_hash(sha256(b"ledger-checkpoint-root"));
    let (res_val, res_digest) = build_result_attestation(
        &bundle_id,
        &cid,
        "2026-11-28T21:00:00Z",
        "2026-11-28T22:00:00Z",
        0,
        "CLASS_APPROVE",
        "matched",
        3,
        &["signed", "anchored", "attested", "inputs_attested"],
        &policy_digest,
        "chain",
        "ledger:mainnet",
        &anchored_root,
        "2026-11-28T22:05:00Z",
    )
    .unwrap();
    assert_eq!(res_val.get("schema").and_then(Value::as_str), Some("jev.result/1"));
    assert!(res_digest.as_str().starts_with("sha256:"));

    // 4. Strict JSON Schema conformance check across all 4 emitted record schemas
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/jev-v1/jev-v1.schema.json");
    let schema_doc = json::parse(&std::fs::read(&schema_path).expect("read jev-v1.schema.json"))
        .expect("parse jev-v1.schema.json");
    validate_against_schema(&schema_doc, "classifier_ref", &clf).unwrap();
    validate_against_schema(&schema_doc, "gate_result", &r0).unwrap();
    validate_against_schema(&schema_doc, "gate_result", &signed_r0).unwrap();
    validate_against_schema(&schema_doc, "bundle", &bundle).unwrap();
    validate_against_schema(&schema_doc, "result", &res_val).unwrap();

    // Negative schema check: unknown extra property must be rejected under additionalProperties: false
    let mut bad_rec = r0.as_obj().unwrap().clone();
    bad_rec.insert("unexpected".into(), Value::Int(1));
    assert!(validate_against_schema(&schema_doc, "gate_result", &Value::Obj(bad_rec)).is_err());

    // Negative check: malformed sig on gate-result must fail closed
    let mut bad_sig_rec = r0.as_obj().unwrap().clone();
    bad_sig_rec.insert("sig".into(), Value::from("not-a-signature-object"));
    assert!(envelope_jev::profile::check_gate_result(&Value::Obj(bad_sig_rec), Some(&clf)).is_err());
}

// Minimal DER encoder helpers to build real Ed25519-signed X.509 v3 CA and ASIC leaf certificates.
fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x100 {
        vec![0x81, n as u8]
    } else {
        vec![0x82, (n >> 8) as u8, (n & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend(p);
    }
    der_tlv(0x30, &body)
}

fn der_cn(cn: &str) -> Vec<u8> {
    // DN: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String cn } } }
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[oid_cn, val]);
    der_seq(&[der_tlv(0x31, &atv)])
}

fn der_ext(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid_bytes)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, value));
    der_seq(&parts)
}

fn der_bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn sign_x509_ed25519(
    serial_byte: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pk: &[u8; 32],
    exts: Vec<Vec<u8>>,
    signer_sk: &SecretKey,
) -> Vec<u8> {
    // Ed25519 OID 1.3.101.112 -> 2b 65 70 (no parameters per RFC 8410)
    let sig_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
    let serial_num = der_tlv(0x02, &[serial_byte]);
    let validity = der_seq(&[
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"280101000000Z"),
    ]);
    let spki = der_seq(&[sig_alg.clone(), der_bit_string(subject_pk, 0)]);
    let exts_tagged = der_tlv(0xa3, &der_seq(&exts));

    let tbs = der_seq(&[
        version,
        serial_num,
        sig_alg.clone(),
        der_cn(issuer_cn),
        validity,
        der_cn(subject_cn),
        spki,
        exts_tagged,
    ]);
    let sig = signer_sk.sign_raw(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig, 0)])
}

fn build_ca_cert_der(ca_sk: &SecretKey, cn: &str) -> Vec<u8> {
    // BasicConstraints (2.5.29.19 -> 55 1d 13), critical=true, SEQUENCE { BOOLEAN TRUE }
    let bc_val = der_seq(&[der_tlv(0x01, &[0xff])]);
    // KeyUsage (2.5.29.15 -> 55 1d 0f), critical=true, BIT STRING keyCertSign (bit 5 -> 0x04, 2 unused bits)
    let ku_val = der_bit_string(&[0x04], 2);
    sign_x509_ed25519(
        1,
        cn,
        cn,
        ca_sk.public().raw(),
        vec![
            der_ext(&[0x55, 0x1d, 0x13], true, &bc_val),
            der_ext(&[0x55, 0x1d, 0x0f], true, &ku_val),
        ],
        ca_sk,
    )
}

fn build_leaf_asic_cert_der(
    ca_sk: &SecretKey,
    issuer_cn: &str,
    device_sk: &SecretKey,
    mask_bytes: &[u8; 32],
    serial: &[u8],
    fuses: u8,
) -> Vec<u8> {
    // KeyUsage digitalSignature (bit 0 -> 0x80, 7 unused bits)
    let ku_val = der_bit_string(&[0x80], 7);
    // Experimental profile OID 1.3.6.1.3.20261.{1,2,3}:
    // 1.3 -> 2b, 6 -> 06, 1 -> 01, 3 -> 03, 20261 (0x4f25) -> 81 9e 25
    let oid_base = [0x2b, 0x06, 0x01, 0x03, 0x81, 0x9e, 0x25];
    let mut o1 = oid_base.to_vec();
    o1.push(1);
    let mut o2 = oid_base.to_vec();
    o2.push(2);
    let mut o3 = oid_base.to_vec();
    o3.push(3);

    sign_x509_ed25519(
        2,
        issuer_cn,
        "Sample ASIC Device 01",
        device_sk.public().raw(),
        vec![
            der_ext(&[0x55, 0x1d, 0x0f], true, &ku_val),
            der_ext(&o1, false, mask_bytes),
            der_ext(&o2, false, serial),
            der_ext(&o3, false, &[fuses]),
        ],
        ca_sk,
    )
}

#[test]
fn hardwired_asic_x509_oid_verification() {
    let ca_sk = SecretKey::from_seed(&[0x11; 32]);
    let rogue_ca_sk = SecretKey::from_seed(&[0x99; 32]);
    let device_sk = SecretKey::from_seed(&[0x22; 32]);

    let mask_hash = sha256(b"sample-asic-mask-v1");
    let mask_id = Id::from_hash(mask_hash);
    let subject = Id::from_hash(sha256(b"jev-gate-subject-01"));
    let ts_2026 = 1_795_890_000; // Nov 2026

    let root_der = build_ca_cert_der(&ca_sk, "Sample ASIC Root CA");
    let leaf_der = build_leaf_asic_cert_der(
        &ca_sk,
        "Sample ASIC Root CA",
        &device_sk,
        &mask_hash,
        b"PUF-SAMPLE-0009",
        REQUIRED_SECURITY_FUSE_MASK,
    );
    let evidence = encode_cert_chain_der(&[&root_der, &leaf_der]);
    let enclave_sig = device_sk
        .sign_raw(&message(&Domain::envelope(), DOMAIN_ENCLAVE, &subject))
        .to_vec();

    let cfg = AsicTrustConfig::new(vec![root_der.clone()]);
    let rec = AttestationRecord {
        att_type: ATTESTATION_TYPE.into(),
        subject: subject.clone(),
        binding: Binding::EnclaveKey,
        evidence: evidence.clone(),
        enclave_sig: Some(enclave_sig.clone()),
    };

    assert_eq!(
        verify_hardwired_asic(&rec, &cfg, &mask_id, ts_2026),
        AttestationStatus::Verified {
            measurement: mask_id.as_str().to_string(),
            time_bound: ts_2026,
            enclave_key_id: Some(device_sk.public().key_id()),
        }
    );

    // Negative 1: empty trusted_roots -> MUST fail closed
    assert!(matches!(
        verify_hardwired_asic(&rec, &AsicTrustConfig::default(), &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 2: unpinned rogue CA chain -> MUST reject
    let rogue_root = build_ca_cert_der(&rogue_ca_sk, "Sample ASIC Root CA");
    let rogue_leaf = build_leaf_asic_cert_der(
        &rogue_ca_sk,
        "Sample ASIC Root CA",
        &device_sk,
        &mask_hash,
        b"PUF-SAMPLE-0009",
        REQUIRED_SECURITY_FUSE_MASK,
    );
    let rec_rogue = AttestationRecord {
        evidence: encode_cert_chain_der(&[&rogue_root, &rogue_leaf]),
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_rogue, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 3: leaf signed by rogue CA but paired with pinned root -> signature MUST fail
    let rec_bad_ca_sig = AttestationRecord {
        evidence: encode_cert_chain_der(&[&root_der, &rogue_leaf]),
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_bad_ca_sig, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 4: tampered device enclave_sig -> MUST reject
    let mut bad_sig = enclave_sig.clone();
    bad_sig[0] ^= 0xff;
    let rec_bad_sig = AttestationRecord {
        enclave_sig: Some(bad_sig),
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_bad_sig, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 5: wrong subject (replayed enclave_sig) -> MUST reject
    let rec_wrong_subj = AttestationRecord {
        subject: Id::from_hash(sha256(b"other-subject")),
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_wrong_subj, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 6: report-data binding rejected
    let rec_report_data = AttestationRecord {
        binding: Binding::ReportData,
        enclave_sig: None,
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_report_data, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 7: unfused JTAG bit -> MUST reject
    let bad_fuses_leaf = build_leaf_asic_cert_der(
        &ca_sk,
        "Sample ASIC Root CA",
        &device_sk,
        &mask_hash,
        b"PUF-SAMPLE-0009",
        0b0000_0110,
    );
    let rec_bad_fuses = AttestationRecord {
        evidence: encode_cert_chain_der(&[&root_der, &bad_fuses_leaf]),
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_bad_fuses, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 8: wrong mask_digest -> MUST reject
    let other_mask = Id::from_hash(sha256(b"other-mask"));
    assert!(matches!(
        verify_hardwired_asic(&rec, &cfg, &other_mask, ts_2026),
        AttestationStatus::Invalid(_)
    ));

    // Negative 9: expired timestamp -> MUST reject
    assert!(matches!(
        verify_hardwired_asic(&rec, &cfg, &mask_id, 1_900_000_000),
        AttestationStatus::Invalid(_)
    ));

    // Negative 10: trailing bytes appended to evidence SEQUENCE -> MUST reject
    let mut trailing = evidence.clone();
    trailing.push(0x00);
    let rec_trailing = AttestationRecord {
        evidence: trailing,
        ..rec.clone()
    };
    assert!(matches!(
        verify_hardwired_asic(&rec_trailing, &cfg, &mask_id, ts_2026),
        AttestationStatus::Invalid(_)
    ));
}

#[test]
fn q4_cross_language_golden_vectors_match_c99_bit_exact() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../testvectors/jev-v1/q4_golden_vectors.tsv");
    let text = std::fs::read_to_string(&path).expect("read q4_golden_vectors.tsv");

    let mut count = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        assert_eq!(cols.len(), 13, "expected 13 columns in {}", cols[0]);
        let id = cols[0];
        let rows: usize = cols[1].parse().unwrap();
        let n_cols: usize = cols[2].parse().unwrap();
        let tier_a: u8 = cols[3].parse().unwrap();
        let tier_b: u8 = cols[4].parse().unwrap();

        let inp: Vec<i32> = cols[5].split(',').map(|s| s.parse().unwrap()).collect();
        let weights: Vec<i8> = cols[6].split(',').map(|s| s.parse().unwrap()).collect();
        let bias: Vec<i64> = cols[7].split(',').map(|s| s.parse().unwrap()).collect();
        let exp_logits: Vec<i64> = cols[8].split(',').map(|s| s.parse().unwrap()).collect();
        let exp_disc: u16 = cols[9].parse().unwrap();
        let exp_conf: u8 = cols[10].parse().unwrap();
        let exp_margin: u8 = cols[11].parse().unwrap();
        let exp_band = match cols[12] {
            "0" => CalibrationBand::TierAHighCertainty,
            "1" => CalibrationBand::TierBModerateCertainty,
            "2" => CalibrationBand::TierCLowConfidence,
            other => panic!("unexpected band {other} in {id}"),
        };

        let got_logits = matvec_q4(&inp, &weights, rows, n_cols, &bias).unwrap();
        assert_eq!(got_logits, exp_logits, "logits mismatch in {id}");

        let cls = classify_q8_logits(&got_logits, tier_a, tier_b).unwrap();
        assert_eq!(cls.discriminant, exp_disc, "discriminant mismatch in {id}");
        assert_eq!(cls.confidence_q8, exp_conf, "confidence_q8 mismatch in {id}");
        assert_eq!(cls.margin_q8, exp_margin, "margin_q8 mismatch in {id}");
        assert_eq!(cls.calibration_band, exp_band, "band mismatch in {id}");
        count += 1;
    }
    assert_eq!(count, 10);
}
