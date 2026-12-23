//! Envelope Merkle roots and inclusion proofs (spec sec. 3.3-3.4).
//!
//! Odd nodes are promoted, never duplicated, so two different leaf lists cannot share
//! a root through padding. This is CEM v1's construction with the domain prefix as a
//! parameter.

use crate::digest::{hex, unhex, Domain, Id};
use crate::json::{obj, Value};
use sha2::{Digest, Sha256};

fn h(domain: &Domain, tag: u8, data: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(domain.prefix());
    s.update(b"merkle\0");
    s.update([tag]);
    for d in data {
        s.update(d);
    }
    s.finalize().into()
}

pub fn leaf(domain: &Domain, id: &Id) -> [u8; 32] {
    h(domain, 0x00, &[id.as_str().as_bytes()])
}

pub fn node(domain: &Domain, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    h(domain, 0x01, &[l, r])
}

pub fn empty(domain: &Domain) -> [u8; 32] {
    h(domain, 0x02, &[])
}

/// Merkle root over identifiers in the order given.
pub fn root(domain: &Domain, ids: &[Id]) -> Id {
    if ids.is_empty() {
        return Id::from_hash(empty(domain));
    }
    let mut level: Vec<[u8; 32]> = ids.iter().map(|i| leaf(domain, i)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut k = 0;
        while k + 1 < level.len() {
            next.push(node(domain, &level[k], &level[k + 1]));
            k += 2;
        }
        if level.len() % 2 == 1 {
            next.push(*level.last().unwrap());
        }
        level = next;
    }
    Id::from_hash(level[0])
}

/// An inclusion proof (spec sec. 3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub index: u64,
    pub count: u64,
    pub path: Vec<[u8; 32]>,
}

impl Proof {
    pub fn to_value(&self) -> Value {
        obj([
            ("index", Value::Int(self.index as i64)),
            ("count", Value::Int(self.count as i64)),
            ("path", Value::Arr(self.path.iter().map(|p| Value::Str(hex(p))).collect())),
        ])
    }
    /// Parse a proof object, rejecting unknown members and malformed hashes.
    pub fn from_value(v: &Value) -> Option<Proof> {
        let m = v.as_obj()?;
        if m.len() != 3 {
            return None;
        }
        let index = m.get("index")?.as_int()?;
        let count = m.get("count")?.as_int()?;
        if index < 0 || count < 1 {
            return None;
        }
        let mut path = Vec::new();
        for p in m.get("path")?.as_arr()? {
            let s = p.as_str()?;
            let b = unhex(s)?;
            if b.len() != 32 {
                return None;
            }
            path.push(b.try_into().ok()?);
        }
        Some(Proof { index: index as u64, count: count as u64, path })
    }
}

/// Build the inclusion proof for position `index`.
pub fn prove(domain: &Domain, ids: &[Id], index: usize) -> Option<Proof> {
    if index >= ids.len() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = ids.iter().map(|i| leaf(domain, i)).collect();
    let mut i = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        let n = level.len();
        if !(i == n - 1 && n % 2 == 1) {
            let sib = if i.is_multiple_of(2) { i + 1 } else { i - 1 };
            path.push(level[sib]);
        }
        let mut next = Vec::with_capacity(n.div_ceil(2));
        let mut k = 0;
        while k + 1 < n {
            next.push(node(domain, &level[k], &level[k + 1]));
            k += 2;
        }
        if n % 2 == 1 {
            next.push(level[n - 1]);
        }
        level = next;
        i /= 2;
    }
    Some(Proof { index: index as u64, count: ids.len() as u64, path })
}

/// The top hash a proof leads to (spec sec. 3.4), or `None` for a malformed proof.
pub fn proof_top(domain: &Domain, id: &Id, proof: &Proof) -> Option<[u8; 32]> {
    if proof.count == 0 || proof.index >= proof.count {
        return None;
    }
    let mut hcur = leaf(domain, id);
    let (mut i, mut n) = (proof.index, proof.count);
    let mut j = 0usize;
    while n > 1 {
        if !(i == n - 1 && n % 2 == 1) {
            let sib = proof.path.get(j)?;
            j += 1;
            hcur = if i.is_multiple_of(2) { node(domain, &hcur, sib) } else { node(domain, sib, &hcur) };
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    (j == proof.path.len()).then_some(hcur)
}

/// Top hash over identifiers (the 32 bytes before the `sha256:` rendering).
pub fn top(domain: &Domain, ids: &[Id]) -> [u8; 32] {
    root(domain, ids).hash_bytes()
}

/// Counted root (spec sec. 3.5): `SHA-256(P || 0x03 || u64_be(n) || top)`, n >= 1.
pub fn counted_root(domain: &Domain, ids: &[Id]) -> Option<Id> {
    if ids.is_empty() {
        return None;
    }
    Some(counted_from_top(domain, ids.len() as u64, &top(domain, ids)))
}

pub fn counted_from_top(domain: &Domain, n: u64, top: &[u8; 32]) -> Id {
    Id::from_hash(h(domain, 0x03, &[&n.to_be_bytes(), top]))
}

/// Verify a proof against a counted root (spec sec. 3.5). Positions are unique here.
pub fn verify_counted(domain: &Domain, root_id: &Id, id: &Id, proof: &Proof) -> bool {
    match proof_top(domain, id, proof) {
        Some(t) => counted_from_top(domain, proof.count, &t) == *root_id,
        None => false,
    }
}

/// Verify an inclusion proof against a plain root (spec sec. 3.4).
/// Plain roots do not fix positions; use counted roots when position matters.
pub fn verify(domain: &Domain, root_id: &Id, id: &Id, proof: &Proof) -> bool {
    proof_top(domain, id, proof).is_some_and(|h| Id::from_hash(h) == *root_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cem() -> Domain {
        Domain::new("cem", 1).unwrap()
    }

    fn leaves() -> Vec<Id> {
        [
            "sha256:1b1edf6d3d65ec5a34958195ac36390d923ee3c74d1880c01526f06078e42f11",
            "sha256:6ce81ba900fed8b0a38cbdab8fbcebdbfdecf526ada123ef18291b538ad31065",
            "sha256:217af841a5b4e6de51de2a6c1588f0008adb076589b29966df3e9f7224521df1",
            "sha256:524f98bd114578ae8f0bc67456388609f70759aced6fdf251fa77beca752f845",
            "sha256:e79b71b4180e2f7ca5ce1372b0420d3d1147953a7679853abf26afa5bbc5f44e",
        ]
        .iter()
        .map(|s| Id::parse(s).unwrap())
        .collect()
    }

    #[test]
    fn cem_vector_roots() {
        let want = [
            "sha256:a27737f4e768e79f33187dd364b7882eacd88f45ebf085fdf1d9d40760a0787a",
            "sha256:255a4ea88f58c1d16d2b1b1aa2c8baf3ab81872c1fe9e20e30602aae372d7d51",
            "sha256:fdf152652505bc8fc0fc8a71f7419f50d628e328b4b7cef9a8f64bbc855673d9",
            "sha256:f5e87c18c1b140a8e334ddb2e88af885528ae9ae9ea2d5b89cf6c017208dd334",
            "sha256:8cc04385f1e328818d33bbca84cef00e9340259732e1b1a237900cf1643e54a5",
            "sha256:f30969cb80235b756add3a185415300af7e171870ad9188ab04403eccd5073fa",
        ];
        let l = leaves();
        for n in 0..=5 {
            assert_eq!(root(&cem(), &l[..n]).as_str(), want[n], "n={n}");
        }
    }

    #[test]
    fn proofs_all_positions_and_sizes() {
        let d = Domain::envelope();
        let ids: Vec<Id> = (0..37).map(|k| d.digest("test", &Value::Int(k)).unwrap()).collect();
        for n in 1..=ids.len() {
            let r = root(&d, &ids[..n]);
            for i in 0..n {
                let p = prove(&d, &ids[..n], i).unwrap();
                assert!(verify(&d, &r, &ids[i], &p), "n={n} i={i}");
                // wrong position, wrong leaf, extra path entry, truncated path
                let mut q = p.clone();
                q.index = ((i + 1) % n) as u64;
                if n > 1 {
                    assert!(!verify(&d, &r, &ids[i], &q));
                }
                assert!(!verify(&d, &r, &ids[(i + 1) % ids.len()], &p));
                let mut q = p.clone();
                q.path.push([0u8; 32]);
                assert!(!verify(&d, &r, &ids[i], &q));
                if !p.path.is_empty() {
                    let mut q = p.clone();
                    q.path.pop();
                    assert!(!verify(&d, &r, &ids[i], &q));
                }
                assert_eq!(Proof::from_value(&p.to_value()).unwrap(), p);
            }
        }
    }

    #[test]
    fn plain_positions_are_malleable_counted_are_not() {
        let d = Domain::envelope();
        let ids: Vec<Id> = (0..5).map(|k| d.digest("test", &Value::Int(k)).unwrap()).collect();
        let r = root(&d, &ids);
        let p = prove(&d, &ids, 4).unwrap();
        // The last of five leaves also verifies at (1, 2) against the plain root.
        let alias = Proof { index: 1, count: 2, path: p.path.clone() };
        assert!(verify(&d, &r, &ids[4], &alias));
        // Against the counted root, only (4, 5) works.
        let cr = counted_root(&d, &ids).unwrap();
        assert!(verify_counted(&d, &cr, &ids[4], &p));
        assert!(!verify_counted(&d, &cr, &ids[4], &alias));
        for n in 1..=5usize {
            let cr = counted_root(&d, &ids[..n]).unwrap();
            for i in 0..n {
                assert!(verify_counted(&d, &cr, &ids[i], &prove(&d, &ids[..n], i).unwrap()));
            }
        }
        assert_ne!(counted_root(&d, &ids).unwrap(), r);
    }

    #[test]
    fn domain_separation() {
        let l = leaves();
        assert_ne!(root(&cem(), &l), root(&Domain::envelope(), &l));
    }
}
