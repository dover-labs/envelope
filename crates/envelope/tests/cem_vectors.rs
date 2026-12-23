//! CEM v1 test vectors, read unchanged through Envelope with the CEM v1 profile
//! (spec sec. 15.3, sec. 17). Vectors live in the sibling `cem` package; set CEM_VECTORS to
//! override the path.

mod support;
use support::cem_v1::CemV1;

use envelope::digest::{hex, sha256, Domain, Id};
use envelope::json::{self, Value};
use envelope::keys::{PinnedKeys, PublicKey, SecretKey};
use envelope::merkle;
use envelope::verify::{Status, Verifier};
use std::path::PathBuf;

fn dir() -> PathBuf {
    std::env::var("CEM_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../cem/testvectors/v1"))
}

fn require_external_vectors() {
    assert!(
        dir().join("common.json").is_file(),
        "external CEM vectors missing at {}; set CEM_VECTORS or checkout sibling cem repo",
        dir().display()
    );
}

fn load(rel: &str) -> Value {
    json::parse(&std::fs::read(dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap()
}

#[test]
fn cem_v1_self_contained_bundle_and_mutations() {
    use envelope::json::obj;
    use envelope::profile::Profile;
    use support::cem_v1::LIMITATIONS;

    let cem = Domain::new("cem", 1).unwrap();
    let sk = SecretKey::from_seed(&[0x42u8; 32]);
    let pk = sk.public();
    let profile = obj([
        ("schema", Value::from("cem.profile/1")),
        ("version", Value::from("1.0")),
        ("scope", obj([("nodes", Value::Arr(vec![Value::from("gpu-node-01")]))])),
    ]);
    let profile_id = cem.digest("profile", &profile).unwrap();

    let mk_obs = |ts: &str, val: &str| {
        obj([
            ("schema", Value::from("cem.observation/1")),
            (
                "source",
                obj([
                    ("adapter", Value::from("dcgm")),
                    ("adapter_version", Value::from("1.0.0")),
                    ("class", Value::from("guest-observed")),
                ]),
            ),
            ("node", Value::from("gpu-node-01")),
            ("gpu", Value::from("0")),
            ("gpu_uuid", Value::from("GPU-00000000-0000-0000-0000-000000000001")),
            ("metric", Value::from("gpu.power_watts")),
            ("unit", Value::from("W")),
            ("definition", Value::from("dcgm:power_usage@1")),
            ("value", Value::from(val)),
            ("observed_at", Value::from(ts)),
            ("raw_digest", Value::Null),
            ("extra", Value::Obj(Default::default())),
        ])
    };
    let obs1 = mk_obs("2026-10-16T00:00:10Z", "310");
    let obs2 = mk_obs("2026-10-16T00:00:20Z", "315");
    let leaves = vec![
        CemV1.committed_record_id(&obs1).unwrap(),
        CemV1.committed_record_id(&obs2).unwrap(),
    ];
    let obs_root = merkle::root(&cem, &leaves);
    let window = obj([
        ("start", Value::from("2026-10-16T00:00:00Z")),
        ("end", Value::from("2026-10-16T00:01:00Z")),
    ]);
    let profile_ref = obj([("digest", Value::from(profile_id.as_str()))]);
    let evaluation = obj([
        ("window", window.clone()),
        ("profile", profile_ref.clone()),
        ("engine", Value::from("cem-eval/1")),
        ("status", Value::from("matched")),
    ]);
    let body = obj([
        ("schema", Value::from("cem.bundle/1")),
        ("created_at", Value::from("2026-10-16T00:01:05Z")),
        (
            "collector",
            obj([
                ("id", Value::from("collector-01")),
                ("software", Value::from("cem-ref/1.0")),
                ("key_id", Value::from(pk.key_id())),
            ]),
        ),
        ("profile", profile_ref),
        ("engine", Value::from("cem-eval/1")),
        ("window", window),
        (
            "observations",
            obj([
                ("count", Value::Int(2)),
                ("root", Value::from(obs_root.as_str())),
                ("inline", Value::Arr(vec![obs1, obs2])),
            ]),
        ),
        ("evaluation", evaluation),
        ("source_classes", Value::Arr(vec![Value::from("guest-observed")])),
        (
            "limitations",
            Value::Arr(LIMITATIONS.iter().map(|s| Value::from(*s)).collect()),
        ),
        ("prev", Value::Null),
    ]);

    let (bundle, bundle_id) =
        envelope::container::sign_bundle(&cem, "bundle_id", "bundle", body, &sk);
    let keys = PinnedKeys::new(vec![pk]);
    let mut v = Verifier::new(&CemV1, &keys);
    v.params = Some(&profile);
    let bytes = bundle.to_canonical();
    let r = v.verify_bytes(&bytes, None, None);
    assert!(r.valid() && r.signed && !r.reproduced, "checks: {:?}", r.checks);
    assert_eq!(r.subject.as_ref(), Some(&bundle_id));

    // Negative 1: tampered body fails id check.
    let mut bad = bundle.clone();
    bad.as_obj_mut()
        .unwrap()
        .get_mut("body")
        .unwrap()
        .as_obj_mut()
        .unwrap()
        .insert("created_at".into(), Value::from("2026-10-16T00:02:00Z"));
    assert_eq!(v.verify(&bad, None, None).status_of("id"), Some(Status::Fail));

    // Negative 2: wrong pinned key fails key.pinned.
    let other = PinnedKeys::new(vec![SecretKey::from_seed(&[0x99u8; 32]).public()]);
    assert_eq!(
        Verifier::new(&CemV1, &other).verify(&bundle, None, None).status_of("key.pinned"),
        Some(Status::Fail)
    );

    // Negative 3: reordered inline observations fail records.root.
    let mut reordered = bundle.clone();
    if let Value::Arr(a) = reordered
        .as_obj_mut()
        .unwrap()
        .get_mut("body")
        .unwrap()
        .as_obj_mut()
        .unwrap()
        .get_mut("observations")
        .unwrap()
        .as_obj_mut()
        .unwrap()
        .get_mut("inline")
        .unwrap()
    {
        a.swap(0, 1);
    }
    assert_eq!(v.verify(&reordered, None, None).status_of("records.root"), Some(Status::Fail));
}

#[test]
#[ignore = "requires sibling cem/testvectors/v1 or CEM_VECTORS env var"]
fn common_vectors() {
    require_external_vectors();
    let c = load("common.json");
    let cem = Domain::new("cem", 1).unwrap();
    let ex = c.get("canonical_example").unwrap();
    assert_eq!(ex.get("input").unwrap().to_canonical_string(), s(ex, "canonical_utf8"));
    assert_eq!(cem.digest(s(ex, "digest_kind"), ex.get("input").unwrap()).unwrap().as_str(), s(ex, "digest"));
    let m = c.get("merkle").unwrap();
    let leaves: Vec<Id> = m.get("leaves").unwrap().as_arr().unwrap().iter().map(|x| Id::parse(x.as_str().unwrap()).unwrap()).collect();
    for (n, want) in m.get("roots").unwrap().as_obj().unwrap() {
        let n: usize = n.parse().unwrap();
        assert_eq!(merkle::root(&cem, &leaves[..n]).as_str(), want.as_str().unwrap());
    }
    let profile = load("profile.json");
    assert_eq!(cem.digest("profile", &profile).unwrap().as_str(), s(&c, "profile_digest"));
    let seed: [u8; 32] = envelope::digest::unhex(s(&c, "test_key_seed_hex")).unwrap().try_into().unwrap();
    let sk = SecretKey::from_seed(&seed);
    assert_eq!(hex(sk.public().raw()), s(&c, "public_key_hex"));
    assert_eq!(sk.public().key_id(), s(&c, "key_id"));
}

#[test]
#[ignore = "requires sibling cem/testvectors/v1 or CEM_VECTORS env var"]
fn every_case_evaluation_canonical_bytes() {
    require_external_vectors();
    for case in ["a", "b", "c", "d", "e", "f", "g"] {
        let exp = load(&format!("case-{case}/expected.json"));
        let ev = load(&format!("case-{case}/evaluation.json"));
        assert_eq!(hex(&sha256(&ev.to_canonical())), s(&exp, "evaluation_canonical_sha256"), "case {case}");
    }
}

fn verifier_parts() -> (Value, PinnedKeys) {
    let c = load("common.json");
    let pk = PublicKey::from_hex(s(&c, "public_key_hex")).unwrap();
    (load("profile.json"), PinnedKeys::new(vec![pk]))
}

#[test]
#[ignore = "requires sibling cem/testvectors/v1 or CEM_VECTORS env var"]
fn case_a_bundle_verifies_through_envelope() {
    require_external_vectors();
    let exp = load("case-a/expected.json");
    let bytes = std::fs::read(dir().join("case-a/bundle.json")).unwrap();
    let bundle = json::parse(&bytes).unwrap();
    let (profile, keys) = verifier_parts();
    let mut v = Verifier::new(&CemV1, &keys);
    v.params = Some(&profile);
    let r = v.verify_bytes(&bytes, None, None);
    for c in &r.checks {
        let want = match c.name.as_str() {
            "result.reproduce" | "chain.link" | "chain.order" => Status::Skipped,
            _ => Status::Pass,
        };
        assert_eq!(c.status, want, "{} {:?} {}", c.name, c.status, c.detail);
    }
    assert!(r.valid() && r.signed && !r.reproduced);
    assert_eq!(r.level, Some(0));
    assert_eq!(r.inputs_attested, None);
    assert_eq!(r.subject.as_ref().unwrap().as_str(), s(&exp, "bundle_id"));
    // observations root and first observation digest
    let body = bundle.get("body").unwrap();
    assert_eq!(body.path("observations.root").and_then(Value::as_str), Some(s(&exp, "in_scope_observations_root")));
    let first = &body.path("observations.inline").unwrap().as_arr().unwrap()[0];
    assert_eq!(CemV1.domain_digest_observation(first), s(&exp, "first_in_scope_observation_digest"));
    // deterministic Ed25519: re-signing reproduces the vector signature
    let c = load("common.json");
    let seed: [u8; 32] = envelope::digest::unhex(s(&c, "test_key_seed_hex")).unwrap().try_into().unwrap();
    let (rebuilt, id) = envelope::container::sign_bundle(&Domain::new("cem", 1).unwrap(), "bundle_id", "bundle", body.clone(), &SecretKey::from_seed(&seed));
    assert_eq!(id.as_str(), s(&exp, "bundle_id"));
    assert_eq!(rebuilt.path("signature.value").and_then(Value::as_str), Some(s(&exp, "signature_b64")));
    assert_eq!(rebuilt.to_canonical(), bundle.to_canonical());
}

#[test]
#[ignore = "requires sibling cem/testvectors/v1 or CEM_VECTORS env var"]
fn case_a_negative_mutations() {
    require_external_vectors();
    let bytes = std::fs::read(dir().join("case-a/bundle.json")).unwrap();
    let bundle = json::parse(&bytes).unwrap();
    let (profile, keys) = verifier_parts();
    let mut v = Verifier::new(&CemV1, &keys);
    v.params = Some(&profile);
    // 1. body changed after signing
    let mut b = bundle.clone();
    b.as_obj_mut().unwrap().get_mut("body").unwrap().as_obj_mut().unwrap().insert("created_at".into(), Value::from("2026-10-16T00:02:00Z"));
    let r = v.verify(&b, None, None);
    assert_eq!(r.status_of("id"), Some(Status::Fail));
    assert!(!r.valid() && !r.signed && r.level.is_none());
    // 2. wrong pinned key
    let other = PinnedKeys::new(vec![SecretKey::from_seed(&[9u8; 32]).public()]);
    let v2 = Verifier::new(&CemV1, &other);
    let r = v2.verify(&bundle, None, None);
    assert_eq!(r.status_of("key.pinned"), Some(Status::Fail));
    assert!(!r.valid());
    // 3. reordered inline observations
    let mut b = bundle.clone();
    let inline = b.as_obj_mut().unwrap().get_mut("body").unwrap().as_obj_mut().unwrap().get_mut("observations").unwrap().as_obj_mut().unwrap().get_mut("inline").unwrap();
    if let Value::Arr(a) = inline {
        a.swap(0, 1);
    }
    let r = v.verify(&b, None, None);
    assert_eq!(r.status_of("records.root"), Some(Status::Fail));
    // 4. a different parameter document
    let mut p2 = profile.clone();
    p2.as_obj_mut().unwrap().insert("version".into(), Value::from("other"));
    let mut v3 = Verifier::new(&CemV1, &keys);
    v3.params = Some(&p2);
    assert_eq!(v3.verify(&bundle, None, None).status_of("profile.digest"), Some(Status::Fail));
    // 5. strict input: a duplicated key
    let txt = String::from_utf8(bytes.clone()).unwrap().replacen("{", "{\"bundle_id\":\"x\",", 1);
    assert_eq!(v.verify_bytes(txt.as_bytes(), None, None).status_of("input.strict"), Some(Status::Fail));
}

trait ObsDigest {
    fn domain_digest_observation(&self, o: &Value) -> String;
}
impl ObsDigest for CemV1 {
    fn domain_digest_observation(&self, o: &Value) -> String {
        use envelope::profile::Profile;
        self.committed_record_id(o).unwrap().as_str().to_string()
    }
}
