//! The demo conformance profile (`ns = "demo"`), defined in `testvectors/v1/README.md`.

use envelope::digest::{Domain, Id};
use envelope::json::{obj, parse_timestamp, Value};
use envelope::profile::{Container, HookResult, Profile, Roles};

pub struct Demo;

pub const NOTE: &str = "demo.note/1";
pub const BATCH: &str = "demo.batch/1";
pub const LIMITATION: &str = "Demo profile: for conformance testing only.";

fn exact(v: &Value, keys: &[&str]) -> bool {
    v.as_obj().map(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))).unwrap_or(false)
}

/// An unsigned note's structure: exactly schema, text, n.
fn note_ok(v: &Value) -> bool {
    exact(v, &["schema", "text", "n"])
        && v.get("schema").and_then(Value::as_str) == Some(NOTE)
        && v.get("text").and_then(Value::as_str).is_some()
        && v.get("n").and_then(Value::as_int).map(|n| n >= 0).unwrap_or(false)
}

pub fn note(text: &str, n: i64) -> Value {
    obj([("schema", Value::from(NOTE)), ("text", Value::from(text)), ("n", Value::Int(n))])
}

pub fn sum_of(records: &[Value]) -> String {
    records.iter().filter_map(|r| r.get("n").and_then(Value::as_int)).sum::<i64>().to_string()
}

impl Profile for Demo {
    fn domain(&self) -> Domain {
        Domain::new("demo", 1).unwrap()
    }

    fn container(&self, schema: &str) -> Option<Container> {
        match schema {
            NOTE => Some(Container::record()),
            BATCH => Some(Container::Bundle {
                id_member: "id".into(),
                bundle_kind: "batch".into(),
                roles: Roles {
                    schema: "schema".into(),
                    created_at: "created_at".into(),
                    producer_key_id: "producer.key_id".into(),
                    window: Some("window".into()),
                    records: "records".into(),
                    result: Some("result".into()),
                    profile_ref: None,
                    engine: None,
                    limitations: "limitations".into(),
                    prev: "prev".into(),
                },
            }),
            _ => None,
        }
    }

    fn check_structure(&self, schema: &str, v: &Value) -> HookResult {
        let ok = match schema {
            NOTE => {
                let mut u = v.clone();
                if let Some(m) = u.as_obj_mut() {
                    m.remove("sig");
                    m.remove("sig_set");
                }
                note_ok(&u)
            }
            BATCH => {
                exact(v, &["schema", "created_at", "producer", "window", "records", "result", "limitations", "prev"])
                    && v.get("created_at").and_then(Value::as_str).and_then(parse_timestamp).is_some()
                    && v.get("producer").map(|p| exact(p, &["key_id"])).unwrap_or(false)
                    && v.get("window").map(|w| exact(w, &["start", "end"])).unwrap_or(false)
                    && v.get("records").map(|r| exact(r, &["count", "root", "inline"])).unwrap_or(false)
                    && v.get("result").map(|r| exact(r, &["sum"]) && r.get("sum").and_then(Value::as_str).map(envelope::json::is_decimal_string).unwrap_or(false)).unwrap_or(false)
                    && v.get("limitations").and_then(Value::as_arr).map(|a| a.len() == 1 && a[0].as_str() == Some(LIMITATION)).unwrap_or(false)
                    && (matches!(v.get("prev"), Some(Value::Null)) || v.get("prev").and_then(Value::as_str).and_then(Id::parse).is_some())
            }
            _ => false,
        };
        if ok {
            HookResult::Pass
        } else {
            HookResult::Fail(format!("{schema} structure"))
        }
    }

    fn committed_record_id(&self, record: &Value) -> Result<Id, String> {
        self.domain().digest("note", record).map_err(str::to_string)
    }

    fn check_records(&self, _body: &Value, records: &[Value], _params: Option<&Value>) -> HookResult {
        let mut prev: Option<Id> = None;
        for r in records {
            if !note_ok(r) {
                return HookResult::Fail("committed records must be unsigned demo notes".into());
            }
            let id = self.committed_record_id(r).unwrap();
            if let Some(p) = &prev {
                if &id <= p {
                    return HookResult::Fail("records not strictly increasing by id".into());
                }
            }
            prev = Some(id);
        }
        HookResult::Pass
    }

    fn reproduce(&self, body: &Value, records: &[Value], _params: &Value) -> HookResult {
        let want = body.path("result.sum").and_then(Value::as_str);
        if want == Some(sum_of(records).as_str()) {
            HookResult::Pass
        } else {
            HookResult::Fail("result.sum differs from the sum of n".into())
        }
    }

    fn limitations(&self) -> Vec<String> {
        vec![LIMITATION.to_string()]
    }
}
