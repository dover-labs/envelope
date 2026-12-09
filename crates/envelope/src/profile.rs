//! The domain-profile interface (spec sec. 5.3, sec. 15).
//!
//! Envelope's library code holds no profile-specific logic. A profile tells the
//! verifier how its subjects are shaped and how to judge what Envelope cannot.

use crate::digest::{Domain, Id};
use crate::json::Value;

/// Member paths for the bundle body roles (spec sec. 5.3). Paths are dotted, such as
/// `collector.key_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roles {
    pub schema: String,
    pub created_at: String,
    pub producer_key_id: String,
    pub window: Option<String>,
    pub records: String,
    pub result: Option<String>,
    pub profile_ref: Option<String>,
    pub engine: Option<String>,
    pub limitations: String,
    pub prev: String,
}

/// The two container shapes (spec sec. 5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Container {
    /// A signed record with a `sig` or `sig_set` member (names may differ).
    Record { sig_member: String, sig_set_member: String },
    /// A bundle `{<id member>, body, signature}`.
    Bundle { id_member: String, bundle_kind: String, roles: Roles },
}

impl Container {
    /// The standard record shape with members `sig` and `sig_set`.
    pub fn record() -> Self {
        Container::Record { sig_member: "sig".into(), sig_set_member: "sig_set".into() }
    }
}

/// Outcome of a profile hook that may not apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookResult {
    Pass,
    Fail(String),
    /// The hook does not apply or is not implemented; the detail says why.
    Skipped(String),
}

/// A domain profile (spec sec. 15.1).
pub trait Profile {
    /// Namespace and major version.
    fn domain(&self) -> Domain;

    /// The container shape for a subject schema id, or `None` if the profile does not
    /// define that schema.
    fn container(&self, schema: &str) -> Option<Container>;

    /// The digest kind for a signed record of this schema (spec sec. 5.1). The default
    /// strips `<ns>.` and `/<version>`.
    fn record_kind(&self, schema: &str) -> Option<String> {
        let ns = self.domain();
        let rest = schema.strip_prefix(&format!("{}.", ns.ns()))?;
        let (kind, ver) = rest.rsplit_once('/')?;
        if ver.is_empty() || !ver.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        Some(kind.to_string())
    }

    /// Closed-schema check of a record (signed-record shape) or of a bundle body.
    fn check_structure(&self, schema: &str, value: &Value) -> HookResult;

    /// Consistency rules inside a bundle body, such as window and engine agreeing with
    /// the result (check 8).
    fn check_metadata(&self, _body: &Value) -> HookResult {
        HookResult::Pass
    }

    /// Identifier of one committed (inline) record, used for the records root.
    fn committed_record_id(&self, record: &Value) -> Result<Id, String>;

    /// Validity and strict ordering of inline committed records (check 10). `params`
    /// is the profile parameter document if the caller supplied one.
    fn check_records(&self, body: &Value, records: &[Value], params: Option<&Value>) -> HookResult;

    /// Digest of a profile parameter document (check 11), if the profile has one.
    fn params_digest(&self, _params: &Value) -> Option<Id> {
        None
    }

    /// Re-run the engine (check 12). Return `Skipped` when the engine is not implemented.
    fn reproduce(&self, _body: &Value, _records: &[Value], _params: &Value) -> HookResult {
        HookResult::Skipped("engine not implemented by this verifier".into())
    }

    /// Whether every committed input meets the profile's hardware-attested requirement
    /// under the policy's profile section. `None` means not applicable.
    fn inputs_attested(&self, _subject: &Value, _policy_profile: Option<&Value>) -> Option<bool> {
        None
    }

    /// The profile's mandatory limitation strings, appended after Envelope's.
    fn limitations(&self) -> Vec<String> {
        Vec::new()
    }
}
