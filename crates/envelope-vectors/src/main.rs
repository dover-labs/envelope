//! Envelope test-vector generator and checker.
//!
//! envelope-vectors subject print the attested subject id (input to tools/make_nitro_fixture.py)
//! envelope-vectors write <dir> write testvectors/v1 into <dir>
//! envelope-vectors check <dir> regenerate and compare byte for byte
//!
//! Every file is deterministic. The synthetic Nitro fixture is an input
//! (`attestation/nitro-synthetic.json`), produced once by the Python tool.

mod demo;
mod pretty;

use demo::{note, sum_of, Demo, BATCH, LIMITATION};
use envelope::anchor::{self, AnchorReceipt};
use envelope::attestation::{AttestationConfig, AttestationRecord, Binding};
use envelope::container::{sign_bundle, sign_record};
use envelope::cosign::Cosignature;
use envelope::digest::{hex, sha256, unhex, Domain, Id};
use envelope::json::{self, obj, Value};
use envelope::keys::{b64, b64_decode_strict, message, PinnedKeys, SecretKey, DOMAIN_COSIGNATURE, DOMAIN_SIG};
use envelope::merkle;
use envelope::policy::Policy;
use envelope::profile::Profile;
use envelope::sidecar::Sidecar;
use envelope::tlog::{self, Log, Witness};
use envelope::verify::{result_attestation, Report, Verifier};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const T: u64 = 1_768_089_600; // 2026-01-11T00:00:00Z, the synthetic attestation time
const LOG_ORIGIN: &str = "log.example.org/envelope-conformance";

fn seed(b: u8) -> [u8; 32] {
    [b; 32]
}

struct Keys {
    named: Vec<(&'static str, [u8; 32])>,
}

impl Keys {
    fn new() -> Self {
        Keys {
            named: vec![
                ("producer", seed(0x11)),
                ("cosigner_a", seed(0x21)),
                ("cosigner_b", seed(0x22)),
                ("outsider", seed(0x31)),
                ("log", seed(0x41)),
                ("witness_0", seed(0x51)),
                ("witness_1", seed(0x52)),
                ("witness_2", seed(0x53)),
                ("enclave", sha256(b"enclave")),
            ],
        }
    }
    fn sk(&self, name: &str) -> SecretKey {
        SecretKey::from_seed(&self.named.iter().find(|(n, _)| *n == name).unwrap().1)
    }
    fn kid(&self, name: &str) -> String {
        self.sk(name).public().key_id()
    }
    fn pinned(&self, names: &[&str]) -> PinnedKeys {
        PinnedKeys::new(names.iter().map(|n| self.sk(n).public()).collect())
    }
    fn to_value(&self) -> Value {
        Value::Obj(
            self.named
                .iter()
                .map(|(n, s)| {
                    let sk = SecretKey::from_seed(s);
                    (
                        n.to_string(),
                        obj([
                            ("seed_hex", Value::from(hex(s))),
                            ("public_hex", Value::from(hex(sk.public().raw()))),
                            ("key_id", Value::from(sk.public().key_id())),
                        ]),
                    )
                })
                .collect(),
        )
    }
}

fn s(x: &str) -> Value {
    Value::from(x)
}

fn arr<I: IntoIterator<Item = Value>>(it: I) -> Value {
    Value::Arr(it.into_iter().collect())
}

fn ids(v: &[Id]) -> Value {
    arr(v.iter().map(|i| s(i.as_str())))
}

/// The note signed by the enclave key: the subject of the attestation vectors.
fn attested_note(k: &Keys) -> (Value, Id) {
    sign_record(&Demo, &note("attested note", 7), &[&k.sk("enclave")]).unwrap()
}

fn encoding() -> Value {
    let accept = [
        ("{\"b\":[1,true,null],\"a\":\"ç\\t\"}", "{\"a\":\"ç\\t\",\"b\":[1,true,null]}"),
        (" { \"z\" : 0 , \"a\" : [ ] , \"m\" : { } } ", "{\"a\":[],\"m\":{},\"z\":0}"),
        ("\"\\u0001\\u001F\\u007f\\/\\u2028\\ud83d\\ude00\\\"\\\\\"", "\"\\u0001\\u001f\u{7f}/\u{2028}😀\\\"\\\\\""),
        ("[9007199254740991,-9007199254740991,0,-1]", "[9007199254740991,-9007199254740991,0,-1]"),
        ("\"\\b\\f\\n\\r\\t\"", "\"\\b\\f\\n\\r\\t\""),
        ("{\"B\":1,\"a\":2,\"_\":3,\"1\":4}", "{\"1\":4,\"B\":1,\"_\":3,\"a\":2}"),
    ];
    let reject: [(&[u8], &str); 14] = [
        (b"{\"a\":1,\"a\":2}", "duplicate key"),
        (b"1.0", "fraction"),
        (b"1e3", "exponent"),
        (b"-0", "negative zero"),
        (b"9007199254740992", "integer out of range"),
        (b"01", "leading zero"),
        (b"\"\\ud800\"", "unpaired surrogate"),
        (b"{\"\xc3\xa9\":1}", "non-ASCII key"),
        (b"\xef\xbb\xbf{}", "byte-order mark"),
        (b"\"\xc0\x80\"", "invalid UTF-8"),
        (b"\"\xed\xa0\x80\"", "invalid UTF-8 (encoded surrogate)"),
        (b"[1] [2]", "trailing content"),
        (b"\"a\x01\"", "control character in string"),
        (b"{\"a\":1,}", "trailing comma"),
    ];
    for (i, o) in accept {
        assert_eq!(json::parse_str(i).unwrap().to_canonical_string(), o);
    }
    for (i, _) in reject {
        assert!(json::parse(i).is_err());
    }
    obj([
        ("accept", arr(accept.iter().map(|(i, o)| obj([("input", s(i)), ("canonical", s(o))])))),
        ("reject", arr(reject.iter().map(|(i, why)| obj([("input_b64", s(&b64(i))), ("why", s(why))])))),
    ])
}

fn digests() -> Value {
    let cases = [
        ("cem", 1, "test", json::parse_str("{\"b\":[1,true,null],\"a\":\"ç\\t\"}").unwrap()),
        ("envelope", 1, "test", Value::Int(1)),
        ("demo", 1, "note", note("hello", 1)),
        ("brbr", 1, "transfer", obj([("schema", s("brbr.transfer/1")), ("amount", s("100"))])),
        ("demo", 2, "note", note("hello", 1)),
        ("demo", 1, "note.signed", note("hello", 1)),
    ];
    arr(cases.iter().map(|(ns, major, kind, v)| {
        let d = Domain::new(ns, *major).unwrap().digest(kind, v).unwrap();
        obj([("ns", s(ns)), ("major", Value::Int(*major as i64)), ("kind", s(kind)), ("value", v.clone()), ("digest", s(d.as_str()))])
    }))
}

fn merkle_vectors() -> Value {
    let d = Domain::envelope();
    let leaves: Vec<Id> = (0..9).map(|k| d.digest("test", &Value::Int(k)).unwrap()).collect();
    let mut plain = BTreeMap::new();
    let mut counted = BTreeMap::new();
    for n in 0..=9 {
        plain.insert(n.to_string(), s(merkle::root(&d, &leaves[..n]).as_str()));
        if n > 0 {
            counted.insert(n.to_string(), s(merkle::counted_root(&d, &leaves[..n]).unwrap().as_str()));
        }
    }
    let mut proofs = Vec::new();
    for n in 1..=9usize {
        for i in 0..n {
            let p = merkle::prove(&d, &leaves[..n], i).unwrap();
            proofs.push(obj([("n", Value::Int(n as i64)), ("leaf", s(leaves[i].as_str())), ("proof", p.to_value())]));
        }
    }
    let p4 = merkle::prove(&d, &leaves[..5], 4).unwrap();
    let alias = merkle::Proof { index: 1, count: 2, path: p4.path.clone() };
    assert!(merkle::verify(&d, &merkle::root(&d, &leaves[..5]), &leaves[4], &alias));
    assert!(!merkle::verify_counted(&d, &merkle::counted_root(&d, &leaves[..5]).unwrap(), &leaves[4], &alias));
    obj([
        ("prefix", s("envelope/v1/")),
        ("leaves", ids(&leaves)),
        ("plain_roots", Value::Obj(plain)),
        ("counted_roots", Value::Obj(counted)),
        ("proofs", arr(proofs)),
        (
            "malleable",
            obj([
                ("about", s("The last of five leaves verifies at (1,2) against the plain root but not against the counted root.")),
                ("n", Value::Int(5)),
                ("leaf", s(leaves[4].as_str())),
                ("alias_proof", alias.to_value()),
                ("valid_plain", Value::Bool(true)),
                ("valid_counted", Value::Bool(false)),
            ]),
        ),
    ])
}

fn signatures(k: &Keys) -> Value {
    let d = Domain::new("demo", 1).unwrap();
    let id = d.digest("note", &note("hello", 1)).unwrap();
    let sk = k.sk("producer");
    let good = sk.sign_id(&d, DOMAIN_SIG, &id);
    let raw = b64_decode_strict(&good.value).unwrap();
    // S + L: same signature in a non-canonical S
    let l: [u8; 32] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let mut mall = raw.clone();
    let mut carry = 0u16;
    for i in 0..32 {
        let t = mall[32 + i] as u16 + l[i] as u16 + carry;
        mall[32 + i] = t as u8;
        carry = t >> 8;
    }
    let mut flipped = raw.clone();
    flipped[10] ^= 1;
    let case = |about: &str, pk_hex: String, dom: &Domain, sd: &str, sig: Vec<u8>, sig_text: Option<String>, valid: bool| {
        obj([
            ("about", s(about)),
            ("public_hex", s(&pk_hex)),
            ("ns", s(dom.ns())),
            ("major", Value::Int(dom.major() as i64)),
            ("sig_domain", s(sd)),
            ("id", s(id.as_str())),
            ("message_hex", s(&hex(&message(dom, sd, &id)))),
            ("signature_b64", s(&sig_text.unwrap_or_else(|| b64(&sig)))),
            ("valid", Value::Bool(valid)),
        ])
    };
    let pk = hex(sk.public().raw());
    let mut small = vec![0u8; 32];
    small[0] = 1; // identity point: small order
    let mut cases = vec![
        case("valid", pk.clone(), &d, DOMAIN_SIG, raw.clone(), None, true),
        case("wrong signature domain", pk.clone(), &d, DOMAIN_COSIGNATURE, raw.clone(), None, false),
        case("wrong namespace", pk.clone(), &Domain::new("cem", 1).unwrap(), DOMAIN_SIG, raw.clone(), None, false),
        case("non-canonical S (S + L)", pk.clone(), &d, DOMAIN_SIG, mall, None, false),
        case("flipped bit in R", pk.clone(), &d, DOMAIN_SIG, flipped, None, false),
        case("non-canonical base64 (missing padding)", pk.clone(), &d, DOMAIN_SIG, vec![], Some(good.value.trim_end_matches('=').to_string()), false),
        case("small-order public key", hex(&small), &d, DOMAIN_SIG, raw.clone(), None, false),
    ];
    // Check each expectation against the implementation.
    for c in &mut cases {
        let pk = envelope::keys::PublicKey::from_hex(c.get("public_hex").unwrap().as_str().unwrap());
        let dom = Domain::new(c.get("ns").unwrap().as_str().unwrap(), c.get("major").unwrap().as_int().unwrap() as u32).unwrap();
        let sd = c.get("sig_domain").unwrap().as_str().unwrap();
        let ok = match (pk, b64_decode_strict(c.get("signature_b64").unwrap().as_str().unwrap())) {
            (Some(pk), Some(sig)) => pk.verify(&message(&dom, sd, &id), &sig),
            _ => false,
        };
        assert_eq!(ok, c.get("valid").unwrap() == &Value::Bool(true), "{:?}", c.get("about"));
    }
    arr(cases)
}

/// A log with witnesses, used by the tlog and anchor vectors.
struct LogSetup {
    log: Log,
    witnesses: Vec<Witness>,
}

fn log_setup(k: &Keys) -> LogSetup {
    let log = Log::new(LOG_ORIGIN, k.sk("log"));
    let witnesses = (0..3)
        .map(|i| Witness::new(&format!("witness-{i}.example.org"), k.sk(&format!("witness_{i}")), log.vkey()))
        .collect();
    LogSetup { log, witnesses }
}

fn tlog_vectors(k: &Keys) -> Value {
    let mut ls = log_setup(k);
    let roots: Vec<String> = (0..7).map(|i| Domain::envelope().digest("test", &Value::Int(100 + i)).unwrap().as_str().to_string()).collect();
    for r in &roots {
        ls.log.append(r.as_bytes());
    }
    let leaves: Vec<[u8; 32]> = roots.iter().map(|r| tlog::leaf_hash(r.as_bytes())).collect();
    let mut incl = Vec::new();
    for n in 1..=7usize {
        for (m, root_str) in roots.iter().enumerate().take(n) {
            incl.push(obj([
                ("size", Value::Int(n as i64)),
                ("index", Value::Int(m as i64)),
                ("leaf_data", s(root_str)),
                ("root_b64", s(&b64(&tlog::tree_hash(&leaves[..n])))),
                ("path_b64", arr(tlog::inclusion_proof(&leaves[..n], m).iter().map(|h| s(&b64(h))))),
            ]));
        }
    }
    let mut cons = Vec::new();
    for n in 1..=7usize {
        for m in 1..=n {
            cons.push(obj([
                ("old_size", Value::Int(m as i64)),
                ("new_size", Value::Int(n as i64)),
                ("old_root_b64", s(&b64(&tlog::tree_hash(&leaves[..m])))),
                ("new_root_b64", s(&b64(&tlog::tree_hash(&leaves[..n])))),
                ("path_b64", arr(tlog::consistency_proof(&leaves[..n], m).iter().map(|h| s(&b64(h))))),
            ]));
        }
    }
    // A checkpoint cosigned by three witnesses; witness 2 backdates.
    let mut note_txt = ls.log.signed_checkpoint();
    for (i, t) in [(0usize, T + 100), (1, T + 200), (2, T + 50)] {
        note_txt = ls.witnesses[i].cosign(&note_txt, &[], t).unwrap();
    }
    let wkeys: Vec<_> = ls.witnesses.iter().map(|w| w.vkey()).collect();
    let v = tlog::verify_checkpoint(&note_txt, LOG_ORIGIN, &ls.log.vkey(), &wkeys, 3).unwrap();
    assert_eq!(v.time_bound(2), Some(T + 100));
    let tampered = note_txt.replacen("\n7\n", "\n8\n", 1);
    assert!(tlog::verify_checkpoint(&tampered, LOG_ORIGIN, &ls.log.vkey(), &wkeys, 0).is_err());
    obj([
        ("origin", s(LOG_ORIGIN)),
        ("log_vkey", s(&ls.log.vkey().encode())),
        ("witness_vkeys", arr(wkeys.iter().map(|w| s(&w.encode())))),
        ("leaves", arr(roots.iter().map(|r| s(r)))),
        ("inclusion", arr(incl)),
        ("consistency", arr(cons)),
        (
            "checkpoint",
            obj([
                ("note", s(&note_txt)),
                ("size", Value::Int(7)),
                ("root_b64", s(&b64(&tlog::tree_hash(&leaves)))),
                ("witness_times", arr([Value::Int((T + 100) as i64), Value::Int((T + 200) as i64), Value::Int((T + 50) as i64)])),
                ("time_bound_w1", Value::Int((T + 50) as i64)),
                ("time_bound_w2", Value::Int((T + 100) as i64)),
                ("time_bound_w3", Value::Int((T + 200) as i64)),
                ("tampered_note", s(&tampered)),
                ("tampered_valid", Value::Bool(false)),
            ]),
        ),
    ])
}

// Verification scenarios

#[allow(clippy::too_many_arguments)]
fn policy_value(
    k: &Keys,
    ls: &LogSetup,
    min_level: Option<i64>,
    require: &[&str],
    witness_threshold: i64,
    log_threshold: i64,
    extra_logs: Vec<Value>,
    att: Vec<Value>,
    cosigners: &[&str],
    cos_threshold: i64,
    signer_classes: Option<Vec<&str>>,
) -> Value {
    let mut logs = vec![obj([
        ("type", s("envelope-log")),
        ("id", s(LOG_ORIGIN)),
        ("log_key", s(&ls.log.vkey().encode())),
        ("witnesses", arr(ls.witnesses.iter().map(|w| s(&w.vkey().encode())))),
        ("witness_threshold", Value::Int(witness_threshold)),
        ("package", Value::Null),
    ])];
    logs.extend(extra_logs);
    obj([
        ("schema", s("envelope.policy/1")),
        ("min_level", min_level.map(Value::Int).unwrap_or(Value::Null)),
        ("require", arr(require.iter().map(|r| s(r)))),
        ("signer_classes", signer_classes.map(|c| arr(c.into_iter().map(s))).unwrap_or(Value::Null)),
        ("logs", arr(logs)),
        ("log_threshold", Value::Int(log_threshold)),
        ("attestations", arr(att)),
        ("cosigners", obj([("keys", arr(cosigners.iter().map(|c| s(&k.kid(c))))), ("threshold", Value::Int(cos_threshold))])),
        ("profile", Value::Null),
    ])
}

struct Scenario {
    name: &'static str,
    about: &'static str,
    subject: Value,
    prev: Option<Value>,
    sidecar: Option<Value>,
    policy: Option<Value>,
    keys: Vec<&'static str>,
    test_root: bool,
}

fn run(sc: &Scenario, k: &Keys, nitro_root: &[u8]) -> Report {
    let keys = k.pinned(&sc.keys);
    let policy = sc.policy.as_ref().map(|p| Policy::from_value(p).unwrap());
    let mut v = Verifier::new(&Demo, &keys);
    v.policy = policy.as_ref();
    if sc.test_root {
        v.attestation = AttestationConfig { nitro_roots: vec![nitro_root.to_vec()] };
    }
    v.verify(&sc.subject, sc.prev.as_ref(), sc.sidecar.as_ref())
}

fn expect_value(r: &Report) -> Value {
    let full = r.to_value();
    obj([
        ("subject", full.get("subject").unwrap().clone()),
        ("valid", full.get("valid").unwrap().clone()),
        ("level", full.get("level").unwrap().clone()),
        ("properties", full.get("properties").unwrap().clone()),
        ("policy", full.get("policy").unwrap().clone()),
        ("unresolved_signers", full.get("unresolved_signers").unwrap().clone()),
        ("checks", arr(r.checks.iter().map(|c| arr([s(&c.name), s(c.status.name())])))),
    ])
}

fn scenarios(k: &Keys, nitro: &Value) -> Vec<(String, Value)> {
    let ls = log_setup(k);
    let demo = Demo;
    let prod = k.sk("producer");
    let mut out: Vec<(String, Value)> = Vec::new();

    // Subjects
    let (signed, signed_id) = sign_record(&demo, &note("signed note", 3), &[&prod]).unwrap();
    let unsigned = note("unsigned note", 4);
    let (multi, _) = sign_record(&demo, &note("two signers", 5), &[&prod, &k.sk("outsider")]).unwrap();
    let mut badsig = signed.clone();
    badsig.as_obj_mut().unwrap().insert("text".into(), s("changed after signing"));
    let (att_note, att_id) = attested_note(k);
    assert_eq!(nitro.get("subject").and_then(Value::as_str), Some(att_id.as_str()), "regenerate the Nitro fixture for this subject");

    // Bundles
    let mut recs = vec![note("r1", 10), note("r2", 20), note("r3", 12)];
    recs.sort_by_key(|r| demo.committed_record_id(r).unwrap());
    let rec_ids: Vec<Id> = recs.iter().map(|r| demo.committed_record_id(r).unwrap()).collect();
    let body = |sum: &str, inline: Value, prev: Value, start: &str, end: &str| {
        obj([
            ("schema", s(BATCH)),
            ("created_at", s(end)),
            ("producer", obj([("key_id", s(&prod.public().key_id()))])),
            ("window", obj([("start", s(start)), ("end", s(end))])),
            ("records", obj([("count", Value::Int(recs.len() as i64)), ("root", s(merkle::root(&demo.domain(), &rec_ids).as_str())), ("inline", inline)])),
            ("result", obj([("sum", s(sum))])),
            ("limitations", arr([s(LIMITATION)])),
            ("prev", prev),
        ])
    };
    let dom = demo.domain();
    let (b1, b1_id) = sign_bundle(&dom, "id", "batch", body(&sum_of(&recs), arr(recs.clone()), Value::Null, "2026-01-10T00:00:00Z", "2026-01-10T01:00:00Z"), &prod);
    let (b_wrong, _) = sign_bundle(&dom, "id", "batch", body("999", arr(recs.clone()), Value::Null, "2026-01-10T00:00:00Z", "2026-01-10T01:00:00Z"), &prod);
    let (b_digests, _) = sign_bundle(&dom, "id", "batch", body(&sum_of(&recs), Value::Null, Value::Null, "2026-01-10T00:00:00Z", "2026-01-10T01:00:00Z"), &prod);
    let (b2, _) = sign_bundle(&dom, "id", "batch", body(&sum_of(&recs), arr(recs.clone()), s(b1_id.as_str()), "2026-01-10T01:00:00Z", "2026-01-10T02:00:00Z"), &prod);
    let (b2_overlap, _) = sign_bundle(&dom, "id", "batch", body(&sum_of(&recs), arr(recs.clone()), s(b1_id.as_str()), "2026-01-10T00:30:00Z", "2026-01-10T02:00:00Z"), &prod);
    let (b2_badlink, _) = sign_bundle(&dom, "id", "batch", body(&sum_of(&recs), arr(recs.clone()), s(signed_id.as_str()), "2026-01-10T01:00:00Z", "2026-01-10T02:00:00Z"), &prod);

    // Anchor: batch [x0, signed_id, att_id, x3] at log index 2; the log has 4 leaves.
    let x0 = Domain::envelope().digest("test", &Value::Int(900)).unwrap();
    let x3 = Domain::envelope().digest("test", &Value::Int(903)).unwrap();
    let batch_ids = vec![x0.clone(), signed_id.clone(), att_id.clone(), x3.clone()];
    let (aroot, aproofs) = anchor::batch(&batch_ids).unwrap();
    let mut ls2 = log_setup(k);
    ls2.log.append(Domain::envelope().digest("test", &Value::Int(800)).unwrap().as_str().as_bytes());
    ls2.log.append(Domain::envelope().digest("test", &Value::Int(801)).unwrap().as_str().as_bytes());
    let leaf_index = ls2.log.append(aroot.as_str().as_bytes());
    ls2.log.append(Domain::envelope().digest("test", &Value::Int(802)).unwrap().as_str().as_bytes());
    let mut cp = ls2.log.signed_checkpoint();
    for (i, t) in [(0usize, T + 100), (1, T + 200), (2, T + 50)] {
        cp = ls2.witnesses[i].cosign(&cp, &[], t).unwrap();
    }
    let mut cp_one = ls2.log.signed_checkpoint();
    let mut w_single = Witness::new("witness-0.example.org", k.sk("witness_0"), ls2.log.vkey());
    cp_one = w_single.cosign(&cp_one, &[], T + 100).unwrap();
    let incl = ls2.log.inclusion(leaf_index, ls2.log.size());
    let receipt = |note_txt: &str| AnchorReceipt {
        anchored_root: aroot.clone(),
        count: batch_ids.len() as u64,
        log_type: "envelope-log".into(),
        log_id: LOG_ORIGIN.into(),
        entry: anchor::envelope_log_entry(leaf_index, note_txt, &incl),
        anchored_at: "2026-01-11T00:00:00Z".into(),
    };
    let sidecar_with = |subject: &Id, anchors: Vec<(AnchorReceipt, merkle::Proof)>, atts: Vec<AttestationRecord>, cos: Vec<Cosignature>| {
        let mut sc = Sidecar::new(subject);
        sc.anchors = anchors;
        sc.attestations = atts;
        sc.cosignatures = cos;
        sc.to_value()
    };
    let p_signed = aproofs[1].clone();
    let p_att = aproofs[2].clone();
    let alias = merkle::Proof { index: 0, count: 4, path: p_signed.path.clone() };

    let pol_basic = policy_value(k, &ls, Some(1), &["signed", "anchored"], 2, 1, vec![], vec![], &["cosigner_a", "cosigner_b"], 2, None);
    let measurement = nitro.get("measurement").and_then(Value::as_str).unwrap();
    let att_pol = |max_age: i64| obj([("type", s("aws-nitro/1")), ("measurements", arr([s(measurement)])), ("max_age_seconds", Value::Int(max_age))]);
    let pol_att = |max_age: i64| policy_value(k, &ls, Some(2), &["signed", "anchored", "attested"], 2, 1, vec![], vec![att_pol(max_age)], &["cosigner_a"], 1, None);
    let nitro_ev = |field: &str| b64_decode_strict(nitro.get(field).and_then(Value::as_str).unwrap()).unwrap();
    let att_rd = AttestationRecord { att_type: "aws-nitro/1".into(), subject: att_id.clone(), binding: Binding::ReportData, evidence: nitro_ev("report_data"), enclave_sig: None };
    let att_ek = AttestationRecord {
        att_type: "aws-nitro/1".into(),
        subject: att_id.clone(),
        binding: Binding::EnclaveKey,
        evidence: nitro_ev("enclave_key"),
        enclave_sig: Some(nitro_ev("enclave_sig_b64")),
    };
    let att_debug = AttestationRecord { evidence: nitro_ev("debug_enclave"), ..att_rd.clone() };
    let att_expired = AttestationRecord { evidence: nitro_ev("expired_leaf"), ..att_rd.clone() };
    let att_wrong = AttestationRecord { evidence: nitro_ev("wrong_subject"), ..att_rd.clone() };
    let chain_log = obj([
        ("type", s("chain")),
        ("id", s("sui:testnet")),
        ("log_key", Value::Null),
        ("witnesses", arr([])),
        ("witness_threshold", Value::Int(0)),
        ("package", s("0x0000000000000000000000000000000000000000000000000000000000000abc")),
    ]);

    let mut list = vec![
        Scenario { name: "01-record-signed", about: "A signed record: valid, signed, level 0.", subject: signed.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "02-record-unsigned", about: "An unsigned record is valid but not signed and has no level.", subject: unsigned.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "03-record-unresolved-signer", about: "sig_set with one unpinned signer: that signature is ignored and listed; the record is signed.", subject: multi.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "04-record-bad-signature", about: "Content changed after signing: the pinned key's signature fails.", subject: badsig.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "05-bundle-reproduced", about: "A bundle whose result reproduces.", subject: b1.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "06-bundle-wrong-result", about: "A falsified result fails reproduction, so the bundle is invalid and has no level.", subject: b_wrong.clone(), prev: None, sidecar: None, policy: Some(pol_basic.clone()), keys: vec!["producer"], test_root: false },
        Scenario { name: "07-bundle-digests-only", about: "Digests-only: records checks and reproduction are skipped.", subject: b_digests.clone(), prev: None, sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "08-chain-link", about: "Second bundle linked to the first.", subject: b2.clone(), prev: Some(b1.clone()), sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "09-chain-overlap", about: "Windows overlap: chain.order fails.", subject: b2_overlap.clone(), prev: Some(b1.clone()), sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario { name: "10-chain-bad-link", about: "prev names another id: chain.link fails.", subject: b2_badlink.clone(), prev: Some(b1.clone()), sidecar: None, policy: None, keys: vec!["producer"], test_root: false },
        Scenario {
            name: "11-anchored",
            about: "Anchored in the witnessed log; time bound is the 2nd witness time (w = 2) even though one witness backdated.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![(receipt(&cp), p_signed.clone())], vec![], vec![])),
            policy: Some(pol_basic.clone()),
            keys: vec!["producer", "cosigner_a", "cosigner_b"],
            test_root: false,
        },
        Scenario {
            name: "12-anchor-alias-position",
            about: "A proof claiming another position fails against the counted root; the subject stays valid but is not anchored.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![(receipt(&cp), alias)], vec![], vec![])),
            policy: Some(pol_basic.clone()),
            keys: vec!["producer"],
            test_root: false,
        },
        Scenario {
            name: "13-anchor-too-few-witnesses",
            about: "Only one witness cosigned but the policy needs two.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![(receipt(&cp_one), p_signed.clone())], vec![], vec![])),
            policy: Some(pol_basic.clone()),
            keys: vec!["producer"],
            test_root: false,
        },
        Scenario {
            name: "14-cosigned",
            about: "Two pinned cosigners: cosigned. The ladder stops at 1 because attested and inputs_attested do not hold.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![(receipt(&cp), p_signed.clone())], vec![], vec![Cosignature::create(&signed_id, &k.sk("cosigner_a")), Cosignature::create(&signed_id, &k.sk("cosigner_b"))])),
            policy: Some(pol_basic.clone()),
            keys: vec!["producer", "cosigner_a", "cosigner_b"],
            test_root: false,
        },
        Scenario {
            name: "15-cosigner-is-signer",
            about: "A cosignature by the subject's own signer fails as an element and does not affect validity.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![], vec![], vec![Cosignature::create(&signed_id, &prod)])),
            policy: Some(policy_value(k, &ls, None, &[], 2, 1, vec![], vec![], &["producer"], 1, None)),
            keys: vec!["producer"],
            test_root: false,
        },
        Scenario {
            name: "16-attested-report-data",
            about: "Synthetic Nitro document under the test root names the subject in user_data: attested, level 2.",
            subject: att_note.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&att_id, vec![(receipt(&cp), p_att.clone())], vec![att_rd.clone()], vec![])),
            policy: Some(pol_att(3600)),
            keys: vec!["enclave"],
            test_root: true,
        },
        Scenario {
            name: "17-attested-enclave-key",
            about: "Enclave-key binding: the enclave key signed the subject and the anchor falls within max_age.",
            subject: att_note.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&att_id, vec![(receipt(&cp), p_att.clone())], vec![att_ek.clone()], vec![])),
            policy: Some(pol_att(3600)),
            keys: vec!["enclave"],
            test_root: true,
        },
        Scenario {
            name: "18-enclave-key-too-old",
            about: "Enclave-key binding, but the anchor time bound is later than document time + max_age (60 s).",
            subject: att_note.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&att_id, vec![(receipt(&cp), p_att.clone())], vec![att_ek.clone()], vec![])),
            policy: Some(pol_att(60)),
            keys: vec!["enclave"],
            test_root: true,
        },
        Scenario {
            name: "19-attestation-negatives",
            about: "Debug enclave, expired leaf certificate and wrong subject all fail; and without the test root configured, the real verifier refuses the chain.",
            subject: att_note.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&att_id, vec![(receipt(&cp), p_att.clone())], vec![att_debug, att_expired, att_wrong], vec![])),
            policy: Some(pol_att(3600)),
            keys: vec!["enclave"],
            test_root: true,
        },
        Scenario {
            name: "20-no-test-root",
            about: "The same valid document with only the AWS root pinned: the chain is refused.",
            subject: att_note.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&att_id, vec![], vec![att_rd.clone()], vec![])),
            policy: Some(pol_att(3600)),
            keys: vec!["enclave"],
            test_root: false,
        },
        Scenario {
            name: "21-log-threshold",
            about: "The policy accepts two logs and requires both (log_threshold 2). Only the witnessed log confirmed the anchor, so anchored does not hold.",
            subject: signed.clone(),
            prev: None,
            sidecar: Some(sidecar_with(&signed_id, vec![(receipt(&cp), p_signed.clone())], vec![], vec![])),
            policy: Some(policy_value(k, &ls, Some(1), &["anchored"], 2, 2, vec![chain_log.clone()], vec![], &["cosigner_a"], 1, None)),
            keys: vec!["producer"],
            test_root: false,
        },
        Scenario {
            name: "22-signer-class",
            about: "signer_classes excludes the resolver's class (pinned), so the record is valid but not signed.",
            subject: signed.clone(),
            prev: None,
            sidecar: None,
            policy: Some(policy_value(k, &ls, None, &[], 2, 1, vec![], vec![], &["cosigner_a"], 1, Some(vec!["governance"]))),
            keys: vec!["producer"],
            test_root: false,
        },
    ];

    let root = b64_decode_strict(nitro.get("test_root_der_b64").and_then(Value::as_str).unwrap()).unwrap();
    // Intended outcomes, asserted so a verifier regression cannot slip into the vectors.
    let want: BTreeMap<&str, (bool, Option<u8>)> = [
        ("01-record-signed", (true, Some(0))),
        ("02-record-unsigned", (true, None)),
        ("03-record-unresolved-signer", (true, Some(0))),
        ("04-record-bad-signature", (false, None)),
        ("05-bundle-reproduced", (true, Some(0))),
        ("06-bundle-wrong-result", (false, None)),
        ("07-bundle-digests-only", (true, Some(0))),
        ("08-chain-link", (true, Some(0))),
        ("09-chain-overlap", (false, None)),
        ("10-chain-bad-link", (false, None)),
        ("11-anchored", (true, Some(1))),
        ("12-anchor-alias-position", (true, Some(0))),
        ("13-anchor-too-few-witnesses", (true, Some(0))),
        ("14-cosigned", (true, Some(1))),
        ("15-cosigner-is-signer", (true, Some(0))),
        ("16-attested-report-data", (true, Some(2))),
        ("17-attested-enclave-key", (true, Some(2))),
        ("18-enclave-key-too-old", (true, Some(1))),
        ("19-attestation-negatives", (true, Some(1))),
        ("20-no-test-root", (true, Some(0))),
        ("21-log-threshold", (true, Some(0))),
        ("22-signer-class", (true, None)),
    ]
    .into_iter()
    .collect();
    for sc in list.drain(..) {
        let r = run(&sc, k, &root);
        let (valid, level) = want[sc.name];
        assert_eq!((r.valid(), r.level), (valid, level), "{}: {:#?}", sc.name, r.checks);
        let v = obj([
            ("about", s(sc.about)),
            ("subject", sc.subject.clone()),
            ("prev", sc.prev.clone().unwrap_or(Value::Null)),
            ("sidecar", sc.sidecar.clone().unwrap_or(Value::Null)),
            ("policy", sc.policy.clone().unwrap_or(Value::Null)),
            ("pinned_keys", arr(sc.keys.iter().map(|n| s(n)))),
            ("nitro_test_root", Value::Bool(sc.test_root)),
            ("expect", expect_value(&r)),
        ]);
        out.push((sc.name.to_string(), v));
    }

    // Chain verification with an independent anchored-id list.
    let keys = k.pinned(&["producer"]);
    let v = Verifier::new(&Demo, &keys);
    let good = v.verify_chain(&[b1.clone(), b2.clone()], &[None, None], Some(std::slice::from_ref(&b1_id)));
    let missing = v.verify_chain(std::slice::from_ref(&b2), &[None], Some(std::slice::from_ref(&b1_id)));
    assert!(good.valid() && !missing.valid());
    let chain_expect = |cr: &envelope::verify::ChainReport| {
        obj([
            ("valid", Value::Bool(cr.valid())),
            ("checks", arr(cr.checks.iter().map(|c| arr([s(&c.name), s(c.status.name())])))),
        ])
    };
    out.push((
        "23-chain-verification".into(),
        obj([
            ("about", s("Chain of two bundles with an independent anchored-id list; then the same list against a chain missing its first element.")),
            ("elements", arr([b1.clone(), b2.clone()])),
            ("anchored_ids", ids(std::slice::from_ref(&b1_id))),
            ("pinned_keys", arr([s("producer")])),
            ("expect", chain_expect(&good)),
            ("truncated_elements", arr([b2.clone()])),
            ("truncated_expect", chain_expect(&missing)),
        ]),
    ));

    // Result attestation (spec sec. 16) for scenario 11's subject and policy.
    let pol = Policy::from_value(&pol_basic).unwrap();
    let keys = k.pinned(&["producer", "cosigner_a", "cosigner_b"]);
    let mut v = Verifier::new(&Demo, &keys);
    v.policy = Some(&pol);
    let side = sidecar_with(&signed_id, vec![(receipt(&cp), p_signed.clone())], vec![], vec![]);
    let r = v.verify(&signed, None, Some(&side));
    let (ra, ra_id) = result_attestation(&Demo, &r, &pol, obj([("text", s("signed note"))]), "recorded", None, None).unwrap();
    out.push((
        "24-result-attestation".into(),
        obj([
            ("about", s("Result attestation derived from scenario 11: deterministic under a satisfied policy.")),
            ("subject", signed.clone()),
            ("sidecar", side),
            ("policy", pol_basic.clone()),
            ("policy_digest", s(pol.digest().unwrap().as_str())),
            ("pinned_keys", arr([s("producer"), s("cosigner_a"), s("cosigner_b")])),
            ("profile_subject", obj([("text", s("signed note"))])),
            ("status", s("recorded")),
            ("result", ra),
            ("result_id", s(ra_id.as_str())),
        ]),
    ));

    // Signed-form id (spec sec. 5.1).
    let signed_form = Domain::new("demo", 1).unwrap().digest("note.signed", &signed).unwrap();
    out.push((
        "25-signed-form-id".into(),
        obj([
            ("about", s("Record id (signatures removed) and signed-form id (signatures included).")),
            ("record", signed.clone()),
            ("record_id", s(signed_id.as_str())),
            ("signed_id", s(signed_form.as_str())),
        ]),
    ));
    out
}

fn nitro_real() -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../envelope/tests/fixtures");
    let mut cases = Vec::new();
    for (f, debug) in [("nitro-fixed_valid_attestation.hex", true), ("nitro-valid_pcr16_attestation.hex", false)] {
        let ev = unhex(std::fs::read_to_string(dir.join(f)).unwrap().trim()).unwrap();
        let (doc, _, _) = envelope::nitro::parse(&ev).unwrap();
        envelope::nitro::verify_chain(&doc, &[envelope::nitro::aws_root_der()], (doc.timestamp_ms / 1000) as i64).unwrap();
        cases.push(obj([
            ("source", s("Mysten Labs, sui-types nitro_attestation_tests.rs (Apache-2.0)")),
            ("evidence_b64", s(&b64(&ev))),
            ("timestamp_ms", Value::Int(doc.timestamp_ms as i64)),
            ("measurement", s(&doc.measurement().unwrap())),
            ("chain_valid_at_document_time", Value::Bool(true)),
            ("chain_valid_one_day_later", Value::Bool(false)),
            ("debug_enclave", Value::Bool(debug)),
        ]));
    }
    obj([("aws_root_sha256", s(&hex(&sha256(&envelope::nitro::aws_root_der())))), ("documents", arr(cases))])
}

fn generate(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let k = Keys::new();
    let nitro = json::parse(&std::fs::read(dir.join("attestation/nitro-synthetic.json")).expect("attestation/nitro-synthetic.json (run tools/make_nitro_fixture.py)")).unwrap();
    let mut files = vec![
        ("keys.json".to_string(), k.to_value()),
        ("encoding.json".to_string(), encoding()),
        ("digest.json".to_string(), digests()),
        ("merkle.json".to_string(), merkle_vectors()),
        ("signatures.json".to_string(), signatures(&k)),
        ("tlog.json".to_string(), tlog_vectors(&k)),
        ("attestation/nitro-aws-real.json".to_string(), nitro_real()),
    ];
    for (name, v) in scenarios(&k, &nitro) {
        files.push((format!("cases/{name}.json"), v));
    }
    files.into_iter().map(|(n, v)| (dir.join(n), pretty::render(&v).into_bytes())).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("subject") => println!("{}", attested_note(&Keys::new()).1),
        Some("write") => {
            let dir = PathBuf::from(&args[2]);
            for (p, b) in generate(&dir) {
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, b).unwrap();
            }
            println!("wrote vectors to {}", dir.display());
        }
        Some("check") => {
            let dir = PathBuf::from(&args[2]);
            let mut bad = 0;
            for (p, b) in generate(&dir) {
                match std::fs::read(&p) {
                    Ok(old) if old == b => {}
                    _ => {
                        eprintln!("differs: {}", p.display());
                        bad += 1;
                    }
                }
            }
            if bad > 0 {
                std::process::exit(1);
            }
            println!("all vectors reproduce");
        }
        _ => eprintln!("usage: envelope-vectors subject | write <dir> | check <dir>"),
    }
}
