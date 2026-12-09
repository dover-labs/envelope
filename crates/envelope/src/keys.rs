//! Ed25519 keys, key ids, signature objects and domain-separated signatures (spec sec. 4).

use crate::digest::{hex, sha256, Domain, Id};
use crate::json::{obj, Value};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

/// Signature domains (spec sec. 4.3).
pub const DOMAIN_SIG: &str = "sig";
pub const DOMAIN_BUNDLE: &str = "bundle-signature";
pub const DOMAIN_COSIGNATURE: &str = "cosignature";
pub const DOMAIN_ENCLAVE: &str = "enclave-sig";

/// `"ed25519:" || hex(SHA-256(public key))`.
pub fn key_id(public_key: &[u8; 32]) -> String {
    format!("ed25519:{}", hex(&sha256(public_key)))
}

/// `prefix || domain || 0x00 || ascii(id)`.
pub fn message(domain: &Domain, sig_domain: &str, id: &Id) -> Vec<u8> {
    let mut m = domain.prefix();
    m.extend_from_slice(sig_domain.as_bytes());
    m.push(0);
    m.extend_from_slice(id.as_str().as_bytes());
    m
}

/// Strict, canonical base64 decoding (spec sec. 2.5).
pub fn b64_decode_strict(s: &str) -> Option<Vec<u8>> {
    let raw = STANDARD.decode(s).ok()?;
    if STANDARD.encode(&raw) == s {
        Some(raw)
    } else {
        None
    }
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// A public key that passed the strict checks: canonical encoding and not small order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    raw: [u8; 32],
    vk: VerifyingKey,
}

impl PublicKey {
    pub fn from_bytes(raw: &[u8; 32]) -> Option<Self> {
        if !canonical_point(raw) {
            return None;
        }
        let vk = VerifyingKey::from_bytes(raw).ok()?;
        if vk.is_weak() {
            return None;
        }
        Some(PublicKey { raw: *raw, vk })
    }
    pub fn from_hex(s: &str) -> Option<Self> {
        let b = crate::digest::unhex(s)?;
        PublicKey::from_bytes(&b.try_into().ok()?)
    }
    pub fn raw(&self) -> &[u8; 32] {
        &self.raw
    }
    pub fn key_id(&self) -> String {
        key_id(&self.raw)
    }
    /// Strict verification of a 64-byte signature over `msg` (spec sec. 4.2).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(sig64): Result<[u8; 64], _> = sig.try_into() else { return false };
        let r: [u8; 32] = sig64[..32].try_into().unwrap();
        if !canonical_point(&r) {
            return false;
        }
        let s = ed25519_dalek::Signature::from_bytes(&sig64);
        self.vk.verify_strict(msg, &s).is_ok()
    }
}

/// A point encoding is canonical when it decompresses and recompresses to itself.
fn canonical_point(b: &[u8; 32]) -> bool {
    match CompressedEdwardsY(*b).decompress() {
        Some(p) => p.compress().to_bytes() == *b,
        None => false,
    }
}

/// A signing key held by a producer, cosigner or log.
pub struct SecretKey {
    sk: SigningKey,
}

impl SecretKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        SecretKey { sk: SigningKey::from_bytes(seed) }
    }
    pub fn public(&self) -> PublicKey {
        PublicKey::from_bytes(&self.sk.verifying_key().to_bytes()).expect("generated keys are valid")
    }
    pub fn sign_raw(&self, msg: &[u8]) -> [u8; 64] {
        self.sk.sign(msg).to_bytes()
    }
    /// A signature object over `message(domain, sig_domain, id)`.
    pub fn sign_id(&self, domain: &Domain, sig_domain: &str, id: &Id) -> SignatureObj {
        let sig = self.sign_raw(&message(domain, sig_domain, id));
        SignatureObj { key_id: self.public().key_id(), value: b64(&sig) }
    }
}

/// The signature object `{alg, key_id, value}` (spec sec. 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureObj {
    pub key_id: String,
    pub value: String,
}

impl SignatureObj {
    pub fn to_value(&self) -> Value {
        obj([
            ("alg", Value::from("ed25519")),
            ("key_id", Value::from(self.key_id.clone())),
            ("value", Value::from(self.value.clone())),
        ])
    }
    /// Parse a signature object: exactly the three members, `alg` = `ed25519`.
    pub fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_obj()?;
        if m.len() != 3 || m.get("alg")?.as_str()? != "ed25519" {
            return None;
        }
        let key_id = m.get("key_id")?.as_str()?.to_string();
        if !valid_key_id(&key_id) {
            return None;
        }
        Some(SignatureObj { key_id, value: m.get("value")?.as_str()?.to_string() })
    }
    /// Verify under `pk` over `message(domain, sig_domain, id)`.
    pub fn verify(&self, pk: &PublicKey, domain: &Domain, sig_domain: &str, id: &Id) -> bool {
        if self.key_id != pk.key_id() {
            return false;
        }
        match b64_decode_strict(&self.value) {
            Some(sig) if sig.len() == 64 => pk.verify(&message(domain, sig_domain, id), &sig),
            _ => false,
        }
    }
}

pub fn valid_key_id(s: &str) -> bool {
    match s.strip_prefix("ed25519:") {
        Some(h) => h.len() == 64 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        None => false,
    }
}

/// Pinned keys, resolved by key id (spec sec. 4.1).
pub trait KeyResolver {
    fn resolve(&self, key_id: &str) -> Option<PublicKey>;
    /// The key's class (spec sec. 12.3), such as `pinned`, `governance` or
    /// `self-registered`. Resolvers that know only pinned keys use the default.
    fn class(&self, key_id: &str) -> Option<String> {
        self.resolve(key_id).map(|_| "pinned".to_string())
    }
}

/// A fixed set of pinned keys.
#[derive(Clone, Debug, Default)]
pub struct PinnedKeys {
    keys: Vec<PublicKey>,
}

impl PinnedKeys {
    pub fn new(keys: Vec<PublicKey>) -> Self {
        PinnedKeys { keys }
    }
    pub fn push(&mut self, k: PublicKey) {
        self.keys.push(k);
    }
}

impl KeyResolver for PinnedKeys {
    fn resolve(&self, key_id: &str) -> Option<PublicKey> {
        self.keys.iter().find(|k| k.key_id() == key_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cem_test_key() {
        let seed: [u8; 32] = crate::digest::unhex("8d30f77aaf16a977c9c8716d4b556fadeef17e137b05daf5f86a3d7f665c9258")
            .unwrap()
            .try_into()
            .unwrap();
        let sk = SecretKey::from_seed(&seed);
        assert_eq!(hex(sk.public().raw()), "8601b946e52f83a456b8b75e1461dc3df30bed7582311c510a2ba7298107f9be");
        assert_eq!(sk.public().key_id(), "ed25519:fc27923b8cbdaa88c3d7a960897a94f6ca0661e442e67973729dbf60d0481666");
    }

    #[test]
    fn rejects_bad_keys_and_sigs() {
        // identity point (small order)
        let mut ident = [0u8; 32];
        ident[0] = 1;
        assert!(PublicKey::from_bytes(&ident).is_none());
        // non-canonical base64
        assert!(b64_decode_strict("QQ").is_none());
        assert!(b64_decode_strict("QR==").is_none());
        assert_eq!(b64_decode_strict("QQ==").unwrap(), b"A");
        let sk = SecretKey::from_seed(&[7u8; 32]);
        let d = Domain::envelope();
        let id = d.digest("test", &Value::Int(1)).unwrap();
        let s = sk.sign_id(&d, DOMAIN_SIG, &id);
        assert!(s.verify(&sk.public(), &d, DOMAIN_SIG, &id));
        assert!(!s.verify(&sk.public(), &d, DOMAIN_COSIGNATURE, &id));
        assert!(!s.verify(&sk.public(), &Domain::new("cem", 1).unwrap(), DOMAIN_SIG, &id));
        // S + L (malleated) must fail
        let mut raw = b64_decode_strict(&s.value).unwrap();
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for k in 0..32 {
            let t = raw[32 + k] as u16 + l[k] as u16 + carry;
            raw[32 + k] = t as u8;
            carry = t >> 8;
        }
        let bad = SignatureObj { key_id: s.key_id.clone(), value: b64(&raw) };
        assert!(!bad.verify(&sk.public(), &d, DOMAIN_SIG, &id));
    }
}
