//! `envelope`: command-line tool for Envelope v1.
//!
//! envelope canonical <file> canonical bytes of a JSON document
//! envelope digest <ns> <major> <kind> <file> digest of a JSON document
//! envelope keygen new Ed25519 key: seed, public key, key id
//! envelope batch <ids-file> counted anchor-batch root and proofs (one id per line)
//! envelope verify <ns> <subject> [--key HEX]... [--policy FILE] [--sidecar FILE] [--prev FILE]
//! verify a signed record under a generic profile
//!
//! The generic profile treats any `<ns>.<kind>/<n>` schema as a signed record and does
//! not check record structure: domain profiles do that (spec sec. 15).

use envelope::digest::{hex, Domain, Id};
use envelope::json::{self, Value};
use envelope::keys::{PinnedKeys, PublicKey, SecretKey};
use envelope::policy::Policy;
use envelope::profile::{Container, HookResult, Profile};
use envelope::verify::Verifier;
use rand_core::{OsRng, RngCore};
use std::process::exit;
use zeroize::Zeroize;

struct Generic {
    domain: Domain,
}

impl Profile for Generic {
    fn domain(&self) -> Domain {
        self.domain.clone()
    }
    fn container(&self, schema: &str) -> Option<Container> {
        self.record_kind(schema).map(|_| Container::record())
    }
    fn check_structure(&self, _schema: &str, _value: &Value) -> HookResult {
        HookResult::Skipped("generic profile: record structure is not checked".into())
    }
    fn committed_record_id(&self, _record: &Value) -> Result<Id, String> {
        Err("generic profile has no bundles".into())
    }
    fn check_records(&self, _b: &Value, _r: &[Value], _p: Option<&Value>) -> HookResult {
        HookResult::Skipped("generic profile has no bundles".into())
    }
}

fn read_json(path: &str) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    json::parse(&bytes).unwrap_or_else(|e| die(&format!("{path}: {e}")))
}

fn die(msg: &str) -> ! {
    eprintln!("envelope: {msg}");
    exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("canonical") if args.len() == 2 => {
            println!("{}", read_json(&args[1]).to_canonical_string());
        }
        Some("digest") if args.len() == 5 => {
            let major: u32 = args[2].parse().unwrap_or_else(|_| die("major must be a positive integer"));
            let d = Domain::new(&args[1], major).unwrap_or_else(|e| die(e));
            println!("{}", d.digest(&args[3], &read_json(&args[4])).unwrap_or_else(|e| die(e)));
        }
        Some("keygen") if args.len() == 1 => {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let sk = SecretKey::from_seed(&seed);
            let mut seed_hex = hex(&seed);
            seed.zeroize();
            println!("seed_hex   {}", seed_hex);
            seed_hex.zeroize();
            println!("public_hex {}", hex(sk.public().raw()));
            println!("key_id     {}", sk.public().key_id());
        }
        Some("batch") if args.len() == 2 => {
            let text = std::fs::read_to_string(&args[1]).unwrap_or_else(|e| die(&e.to_string()));
            let ids: Vec<Id> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| Id::parse(l.trim()).unwrap_or_else(|| die(&format!("not an identifier: {l}"))))
                .collect();
            let (root, proofs) = envelope::anchor::batch(&ids).unwrap_or_else(|e| die(e));
            let out = json::obj([
                ("anchored_root", Value::from(root.as_str())),
                ("count", Value::Int(ids.len() as i64)),
                ("proofs", Value::Arr(ids.iter().zip(&proofs).map(|(i, p)| json::obj([("id", Value::from(i.as_str())), ("proof", p.to_value())])).collect())),
            ]);
            println!("{}", out.to_canonical_string());
        }
        Some("verify") if args.len() >= 3 => {
            let domain = Domain::new(&args[1], 1).unwrap_or_else(|e| die(e));
            let subject = std::fs::read(&args[2]).unwrap_or_else(|e| die(&e.to_string()));
            let mut keys = PinnedKeys::default();
            let (mut policy_v, mut sidecar, mut prev) = (None, None, None);
            let mut i = 3;
            while i < args.len() {
                let val = args.get(i + 1).unwrap_or_else(|| die("missing option value"));
                match args[i].as_str() {
                    "--key" => keys.push(PublicKey::from_hex(val).unwrap_or_else(|| die("bad public key"))),
                    "--policy" => policy_v = Some(read_json(val)),
                    "--sidecar" => sidecar = Some(std::fs::read(val).unwrap_or_else(|e| die(&e.to_string()))),
                    "--prev" => prev = Some(read_json(val)),
                    other => die(&format!("unknown option {other}")),
                }
                i += 2;
            }
            let policy = policy_v.as_ref().map(|p| Policy::from_value(p).unwrap_or_else(|e| die(&e)));
            let profile = Generic { domain };
            let mut v = Verifier::new(&profile, &keys);
            v.policy = policy.as_ref();
            let r = v.verify_bytes(&subject, prev.as_ref(), sidecar.as_deref());
            for c in &r.checks {
                println!("{:<12} {:<20} {}", c.status.name().to_uppercase(), c.name, c.detail);
            }
            println!("valid: {}  level: {}  properties: {}", r.valid(), r.level.map(|l| l.to_string()).unwrap_or_else(|| "none".into()), r.properties().iter().map(|p| p.name()).collect::<Vec<_>>().join(", "));
            for l in &r.limitations {
                println!("note: {l}");
            }
            exit(if r.valid() { 0 } else { 1 });
        }
        _ => {
            eprintln!("usage: envelope canonical FILE | digest NS MAJOR KIND FILE | keygen | batch IDS_FILE | verify NS SUBJECT [--key HEX]... [--policy FILE] [--sidecar FILE] [--prev FILE]");
            exit(2);
        }
    }
}
