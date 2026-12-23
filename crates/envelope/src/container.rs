//! Signed records and bundles (spec sec. 5): identifiers, signatures and builders.

use crate::digest::{Domain, Id};
use crate::json::{obj, Value};
use crate::keys::{SecretKey, SignatureObj, DOMAIN_BUNDLE, DOMAIN_SIG};
use crate::profile::{Container, Profile, Roles};

/// A parsed subject.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Subject {
    Record { value: Value, schema: String, id: Id, sigs: Vec<SignatureObj> },
    Bundle { value: Value, schema: String, id: Id, stated_id: String, body: Value, sig: Option<SignatureObj>, roles: Roles },
}

impl Subject {
    pub fn id(&self) -> &Id {
        match self {
            Subject::Record { id, .. } | Subject::Bundle { id, .. } => id,
        }
    }
    pub fn schema(&self) -> &str {
        match self {
            Subject::Record { schema, .. } | Subject::Bundle { schema, .. } => schema,
        }
    }
    pub fn value(&self) -> &Value {
        match self {
            Subject::Record { value, .. } | Subject::Bundle { value, .. } => value,
        }
    }
}

/// Why a value could not be read as a subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapeError(pub String);

/// The record with its signature members removed (spec sec. 5.1).
pub fn unsigned_record(value: &Value, sig_member: &str, sig_set_member: &str) -> Value {
    let mut v = value.clone();
    if let Some(m) = v.as_obj_mut() {
        m.remove(sig_member);
        m.remove(sig_set_member);
    }
    v
}

/// Identifier of a signed record under a profile.
pub fn record_id(profile: &dyn Profile, value: &Value) -> Result<Id, ShapeError> {
    let schema = value
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| ShapeError("record has no string schema".into()))?;
    let Some(Container::Record { sig_member, sig_set_member }) = profile.container(schema) else {
        return Err(ShapeError(format!("profile defines no record schema {schema}")));
    };
    let kind = profile.record_kind(schema).ok_or_else(|| ShapeError("no kind for schema".into()))?;
    profile
        .domain()
        .digest(&kind, &unsigned_record(value, &sig_member, &sig_set_member))
        .map_err(|e| ShapeError(e.into()))
}

/// Read a value as a subject of the profile, checking the container shape (check 2)
/// and computing the identifier. The schema must be one the profile defines (check 3).
pub fn parse_subject(profile: &dyn Profile, value: &Value) -> Result<Subject, (&'static str, ShapeError)> {
    let m = value.as_obj().ok_or(("container.shape", ShapeError("subject is not an object".into())))?;
    // A record carries its schema at top level and the profile names it a record
    // schema; otherwise the value must be a bundle with a body.
    let top_schema = m.get("schema").and_then(Value::as_str);
    let is_record = matches!(top_schema.and_then(|s| profile.container(s)), Some(Container::Record { .. }));
    if !is_record {
        let body = m
            .get("body")
            .ok_or(("schema", ShapeError("value is neither a record of the profile nor a bundle".into())))?;
        let schema = body
            .get("schema")
            .and_then(Value::as_str)
            .ok_or(("schema", ShapeError("bundle body has no string schema".into())))?
            .to_string();
        let Some(Container::Bundle { id_member, bundle_kind, roles }) = profile.container(&schema) else {
            return Err(("schema", ShapeError(format!("profile defines no bundle schema {schema}"))));
        };
        let expected: [&str; 3] = [id_member.as_str(), "body", "signature"];
        if m.len() != 3 || !expected.iter().all(|k| m.contains_key(*k)) {
            return Err(("container.shape", ShapeError(format!("bundle must have exactly {id_member}, body, signature"))));
        }
        let stated_id = m[&id_member]
            .as_str()
            .ok_or(("container.shape", ShapeError("bundle id is not a string".into())))?
            .to_string();
        let sig = SignatureObj::from_value(&m["signature"]);
        let id = profile
            .domain()
            .digest(&bundle_kind, body)
            .map_err(|e| ("id", ShapeError(e.into())))?;
        Ok(Subject::Bundle { value: value.clone(), schema, id, stated_id, body: body.clone(), sig, roles })
    } else {
        let schema = m
            .get("schema")
            .and_then(Value::as_str)
            .ok_or(("schema", ShapeError("record has no string schema".into())))?
            .to_string();
        let Some(Container::Record { sig_member, sig_set_member }) = profile.container(&schema) else {
            return Err(("schema", ShapeError(format!("profile defines no record schema {schema}"))));
        };
        let has_sig = m.contains_key(&sig_member);
        let has_set = m.contains_key(&sig_set_member);
        if has_sig && has_set {
            return Err(("container.shape", ShapeError("record has both sig and sig_set".into())));
        }
        let mut sigs = Vec::new();
        if has_sig {
            sigs.push(
                SignatureObj::from_value(&m[&sig_member])
                    .ok_or(("container.shape", ShapeError("malformed sig".into())))?,
            );
        }
        if has_set {
            let arr = m[&sig_set_member]
                .as_arr()
                .ok_or(("container.shape", ShapeError("sig_set is not an array".into())))?;
            if arr.is_empty() {
                return Err(("container.shape", ShapeError("sig_set is empty".into())));
            }
            for s in arr {
                sigs.push(SignatureObj::from_value(s).ok_or(("container.shape", ShapeError("malformed sig_set entry".into())))?);
            }
            let mut ids: Vec<&str> = sigs.iter().map(|s| s.key_id.as_str()).collect();
            ids.sort();
            ids.dedup();
            if ids.len() != sigs.len() {
                return Err(("container.shape", ShapeError("sig_set repeats a key id".into())));
            }
        }
        let id = record_id(profile, value).map_err(|e| ("id", e))?;
        Ok(Subject::Record { value: value.clone(), schema, id, sigs })
    }
}

/// Sign a record: compute its id without signature members and attach `sig`
/// (one key) or `sig_set` (several keys).
pub fn sign_record(profile: &dyn Profile, unsigned: &Value, keys: &[&SecretKey]) -> Result<(Value, Id), ShapeError> {
    let id = record_id(profile, unsigned)?;
    let schema = unsigned.get("schema").and_then(Value::as_str).unwrap_or_default().to_string();
    let Some(Container::Record { sig_member, sig_set_member }) = profile.container(&schema) else {
        return Err(ShapeError("not a record schema".into()));
    };
    let domain = profile.domain();
    let mut v = unsigned_record(unsigned, &sig_member, &sig_set_member);
    let m = v.as_obj_mut().ok_or_else(|| ShapeError("record is not an object".into()))?;
    match keys {
        [] => {}
        [k] => {
            m.insert(sig_member, k.sign_id(&domain, DOMAIN_SIG, &id).to_value());
        }
        many => {
            let sigs = many.iter().map(|k| k.sign_id(&domain, DOMAIN_SIG, &id).to_value()).collect();
            m.insert(sig_set_member, Value::Arr(sigs));
        }
    }
    Ok((v, id))
}

/// Build a signed bundle from a body.
pub fn sign_bundle(domain: &Domain, id_member: &str, bundle_kind: &str, body: Value, key: &SecretKey) -> (Value, Id) {
    let id = domain.digest(bundle_kind, &body).expect("canonical body");
    let sig = key.sign_id(domain, DOMAIN_BUNDLE, &id);
    let v = obj([
        (id_member, Value::from(id.as_str())),
        ("body", body),
        ("signature", sig.to_value()),
    ]);
    (v, id)
}
