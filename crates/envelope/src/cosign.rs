//! Co-signatures, `envelope.cosignature/1` (spec sec. 10).

use crate::digest::{Domain, Id};
use crate::json::{obj, Value};
use crate::keys::{b64_decode_strict, valid_key_id, KeyResolver, SecretKey, DOMAIN_COSIGNATURE};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosignature {
    pub subject: Id,
    pub key_id: String,
    pub value: String,
}

impl Cosignature {
    pub fn create(subject: &Id, key: &SecretKey) -> Self {
        let s = key.sign_id(&Domain::envelope(), DOMAIN_COSIGNATURE, subject);
        Cosignature { subject: subject.clone(), key_id: s.key_id, value: s.value }
    }

    pub fn to_value(&self) -> Value {
        obj([
            ("schema", Value::from("envelope.cosignature/1")),
            ("subject", Value::from(self.subject.as_str())),
            ("key_id", Value::from(self.key_id.clone())),
            ("value", Value::from(self.value.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, String> {
        let m = v.as_obj().ok_or("cosignature is not an object")?;
        let keys = ["schema", "subject", "key_id", "value"];
        if m.len() != 4 || !keys.iter().all(|k| m.contains_key(*k)) {
            return Err("cosignature must have exactly schema, subject, key_id, value".into());
        }
        if m["schema"].as_str() != Some("envelope.cosignature/1") {
            return Err("cosignature schema".into());
        }
        let subject = m["subject"].as_str().and_then(Id::parse).ok_or("subject")?;
        let key_id = m["key_id"].as_str().filter(|k| valid_key_id(k)).ok_or("key_id")?.to_string();
        let value = m["value"].as_str().ok_or("value")?.to_string();
        Ok(Cosignature { subject, key_id, value })
    }

    /// Verify the signature with a resolved key.
    pub fn verify(&self, resolver: &dyn KeyResolver) -> Result<(), String> {
        let pk = resolver.resolve(&self.key_id).ok_or("cosigner key not pinned")?;
        let sig = b64_decode_strict(&self.value).filter(|s| s.len() == 64).ok_or("malformed signature value")?;
        let msg = crate::keys::message(&Domain::envelope(), DOMAIN_COSIGNATURE, &self.subject);
        if pk.verify(&msg, &sig) {
            Ok(())
        } else {
            Err("signature fails".into())
        }
    }
}
