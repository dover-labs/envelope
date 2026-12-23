//! The Envelope transparency log (spec sec. 8): RFC 6962 Merkle trees, C2SP signed notes,
//! checkpoints and timestamped witness cosignatures.

use crate::digest::sha256;
use crate::keys::{b64, b64_decode_strict, PublicKey, SecretKey};
use sha2::{Digest, Sha256};

pub const ALG_ED25519: u8 = 0x01;
pub const ALG_COSIGNATURE_V1: u8 = 0x04;
const EM_DASH: &str = "\u{2014}";

// RFC 6962 hashing

pub fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    h.finalize().into()
}

pub fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

fn split(n: usize) -> usize {
    // Largest power of two strictly below n (n >= 2).
    1usize << (n - 1).ilog2()
}

/// Merkle tree hash of leaf hashes (RFC 6962 sec. 2.1).
pub fn tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(b""),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&tree_hash(&leaves[..k]), &tree_hash(&leaves[k..]))
        }
    }
}

/// Inclusion proof for leaf `m` (RFC 6962 sec. 2.1.1), ordered from the leaf upward.
pub fn inclusion_proof(leaves: &[[u8; 32]], m: usize) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_proof(&leaves[..k], m);
        p.push(tree_hash(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(&leaves[k..], m - k);
        p.push(tree_hash(&leaves[..k]));
        p
    }
}

/// Verify an inclusion proof (RFC 9162 sec. 2.1.3.2).
pub fn verify_inclusion(leaf: &[u8; 32], index: u64, size: u64, path: &[[u8; 32]], root: &[u8; 32]) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *root
}

/// Consistency proof between sizes `m` and `n = leaves.len()` (RFC 6962 sec. 2.1.2).
pub fn consistency_proof(leaves: &[[u8; 32]], m: usize) -> Vec<[u8; 32]> {
    fn sub(leaves: &[[u8; 32]], m: usize, b: bool) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if m == n {
            return if b { Vec::new() } else { vec![tree_hash(leaves)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(&leaves[..k], m, b);
            p.push(tree_hash(&leaves[k..]));
            p
        } else {
            let mut p = sub(&leaves[k..], m - k, false);
            p.push(tree_hash(&leaves[..k]));
            p
        }
    }
    if m == 0 || m > leaves.len() {
        return Vec::new();
    }
    sub(leaves, m, true)
}

/// Verify a consistency proof (RFC 9162 sec. 2.1.4.2).
pub fn verify_consistency(m: u64, n: u64, first: &[u8; 32], second: &[u8; 32], proof: &[[u8; 32]]) -> bool {
    if m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && first == second;
    }
    if m == 0 {
        return proof.is_empty();
    }
    if proof.is_empty() {
        return false;
    }
    let mut path: Vec<[u8; 32]> = Vec::with_capacity(proof.len() + 1);
    if m.is_power_of_two() {
        path.push(*first);
    }
    path.extend_from_slice(proof);
    let (mut fn_, mut sn) = (m - 1, n - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    fr == *first && sr == *second && sn == 0
}

// C2SP signed notes and verifier keys

/// The 4-byte key id: first four bytes of `SHA-256(name || 0x0A || alg || public key)`.
pub fn note_key_id(name: &str, alg: u8, pk: &[u8; 32]) -> u32 {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0A, alg]);
    h.update(pk);
    let d: [u8; 32] = h.finalize().into();
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

/// A C2SP verifier key: `<name>+<hex key id>+<base64(alg || public key)>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VKey {
    pub name: String,
    pub alg: u8,
    pub key: PublicKey,
}

impl VKey {
    pub fn new(name: &str, alg: u8, key: PublicKey) -> Self {
        VKey { name: name.to_string(), alg, key }
    }
    pub fn key_id(&self) -> u32 {
        note_key_id(&self.name, self.alg, self.key.raw())
    }
    pub fn encode(&self) -> String {
        let mut material = vec![self.alg];
        material.extend_from_slice(self.key.raw());
        format!("{}+{:08x}+{}", self.name, self.key_id(), b64(&material))
    }
    pub fn parse(s: &str) -> Option<VKey> {
        // Names cannot contain '+', but base64 can: split from the left.
        let mut parts = s.splitn(3, '+');
        let name = parts.next()?;
        let hex_id = parts.next()?;
        let material = parts.next()?;
        if !valid_key_name(name) || hex_id.len() != 8 || !hex_id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return None;
        }
        let raw = b64_decode_strict(material)?;
        if raw.len() != 33 || !(raw[0] == ALG_ED25519 || raw[0] == ALG_COSIGNATURE_V1) {
            return None;
        }
        let key = PublicKey::from_bytes(&raw[1..].try_into().ok()?)?;
        let v = VKey { name: name.to_string(), alg: raw[0], key };
        if format!("{:08x}", v.key_id()) != hex_id {
            return None;
        }
        Some(v)
    }
}

/// Key names are non-empty, with no Unicode spaces and no `+`.
pub fn valid_key_name(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c == '+')
}

/// One signature line of a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSig {
    pub name: String,
    pub key_id: u32,
    pub sig: Vec<u8>,
}

impl NoteSig {
    pub fn line(&self) -> String {
        let mut b = self.key_id.to_be_bytes().to_vec();
        b.extend_from_slice(&self.sig);
        format!("{} {} {}\n", EM_DASH, self.name, b64(&b))
    }
}

/// Split a signed note into its text (ending in a newline) and signature lines.
pub fn parse_note(note: &str) -> Option<(String, Vec<NoteSig>)> {
    if note.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return None;
    }
    let idx = note.rfind("\n\n")?;
    let text = &note[..idx + 1];
    let sigs_part = &note[idx + 2..];
    if sigs_part.is_empty() || !sigs_part.ends_with('\n') {
        return None;
    }
    let mut sigs = Vec::new();
    for line in sigs_part[..sigs_part.len() - 1].split('\n') {
        let rest = line.strip_prefix(EM_DASH)?.strip_prefix(' ')?;
        let (name, b) = rest.split_once(' ')?;
        if !valid_key_name(name) {
            return None;
        }
        let raw = b64_decode_strict(b)?;
        if raw.len() < 5 {
            return None;
        }
        let key_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        sigs.push(NoteSig { name: name.to_string(), key_id, sig: raw[4..].to_vec() });
    }
    if sigs.is_empty() || sigs.len() > 100 {
        return None;
    }
    Some((text.to_string(), sigs))
}

/// A parsed checkpoint body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
}

impl Checkpoint {
    pub fn text(&self) -> String {
        format!("{}\n{}\n{}\n", self.origin, self.size, b64(&self.root))
    }
    /// Parse exactly three lines: origin, size without leading zeros, base64 root.
    pub fn parse_text(text: &str) -> Option<Checkpoint> {
        let body = text.strip_suffix('\n')?;
        let lines: Vec<&str> = body.split('\n').collect();
        if lines.len() != 3 {
            return None;
        }
        let origin = lines[0];
        if !valid_origin(origin) {
            return None;
        }
        let size_s = lines[1];
        if size_s.is_empty() || !size_s.bytes().all(|c| c.is_ascii_digit()) || (size_s.len() > 1 && size_s.starts_with('0')) {
            return None;
        }
        let size: u64 = size_s.parse().ok()?;
        let root: [u8; 32] = b64_decode_strict(lines[2])?.try_into().ok()?;
        Some(Checkpoint { origin: origin.to_string(), size, root })
    }
    /// The message a witness signs (C2SP tlog-cosignature, Ed25519).
    pub fn cosignature_message(&self, time: u64) -> Vec<u8> {
        format!("cosignature/v1\ntime {}\n{}", time, self.text()).into_bytes()
    }
}

/// Log origins: `^[A-Za-z0-9._/-]{1,128}$` (spec sec. 8.1).
pub fn valid_origin(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

/// Result of verifying a checkpoint note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub checkpoint: Checkpoint,
    /// One entry per distinct witness public key with a valid cosignature: (name, timestamp).
    pub witnesses: Vec<(String, u64)>,
}

impl VerifiedCheckpoint {
    /// The `w`-th earliest witness timestamp (spec sec. 8.4); `None` if fewer than `w`
    /// witnesses verified or `w` is zero.
    pub fn time_bound(&self, w: usize) -> Option<u64> {
        if w == 0 || self.witnesses.len() < w {
            return None;
        }
        let mut ts: Vec<u64> = self.witnesses.iter().map(|x| x.1).collect();
        ts.sort_unstable();
        Some(ts[w - 1])
    }
}

/// Verify a checkpoint note against a pinned log key and witness keys (spec sec. 8.4,
/// items 1-3). Signatures from unknown keys are ignored. A known key whose signature
/// fails rejects the note.
pub fn verify_checkpoint(note: &str, origin: &str, log_key: &VKey, witnesses: &[VKey], threshold: usize) -> Result<VerifiedCheckpoint, String> {
    let (text, sigs) = parse_note(note).ok_or("malformed signed note")?;
    let cp = Checkpoint::parse_text(&text).ok_or("malformed checkpoint text")?;
    if cp.origin != origin || log_key.name != origin || log_key.alg != ALG_ED25519 {
        return Err("origin mismatch".into());
    }
    let mut log_ok = false;
    let mut seen: Vec<[u8; 32]> = Vec::new();
    let mut verified: Vec<(String, u64)> = Vec::new();
    for s in &sigs {
        if s.name == log_key.name && s.key_id == log_key.key_id() {
            if !log_key.key.verify(text.as_bytes(), &s.sig) {
                return Err("log signature fails".into());
            }
            log_ok = true;
            continue;
        }
        if let Some(w) = witnesses.iter().find(|w| w.name == s.name && w.key_id() == s.key_id) {
            if w.alg != ALG_COSIGNATURE_V1 || s.sig.len() != 72 {
                return Err(format!("malformed cosignature from {}", w.name));
            }
            let t = u64::from_be_bytes(s.sig[..8].try_into().unwrap());
            if !w.key.verify(&cp.cosignature_message(t), &s.sig[8..]) {
                return Err(format!("cosignature from {} fails", w.name));
            }
            // Count public keys, not names: the cosigned message omits the name.
            // A key with several cosignatures counts once, with its earliest time.
            match seen.iter().position(|k| k == w.key.raw()) {
                None => {
                    seen.push(*w.key.raw());
                    verified.push((w.name.clone(), t));
                }
                Some(i) => verified[i].1 = verified[i].1.min(t),
            }
        }
    }
    if !log_ok {
        return Err("no valid log signature".into());
    }
    if verified.len() < threshold {
        return Err(format!("{} of {} required witness cosignatures", verified.len(), threshold));
    }
    Ok(VerifiedCheckpoint { checkpoint: cp, witnesses: verified })
}

// A minimal log and witness, used by the CLI, tests and vectors.

/// An in-memory append-only log of anchored roots.
pub struct Log {
    pub origin: String,
    key: SecretKey,
    leaves: Vec<[u8; 32]>,
}

impl Log {
    pub fn new(origin: &str, key: SecretKey) -> Self {
        assert!(valid_origin(origin));
        Log { origin: origin.to_string(), key, leaves: Vec::new() }
    }
    pub fn vkey(&self) -> VKey {
        VKey::new(&self.origin, ALG_ED25519, self.key.public())
    }
    /// Append a leaf (the ASCII bytes of an anchored root) and return its index.
    pub fn append(&mut self, leaf: &[u8]) -> u64 {
        self.leaves.push(leaf_hash(leaf));
        (self.leaves.len() - 1) as u64
    }
    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint { origin: self.origin.clone(), size: self.size(), root: tree_hash(&self.leaves) }
    }
    /// The checkpoint as a note signed by the log.
    pub fn signed_checkpoint(&self) -> String {
        let text = self.checkpoint().text();
        let v = self.vkey();
        let sig = NoteSig { name: self.origin.clone(), key_id: v.key_id(), sig: self.key.sign_raw(text.as_bytes()).to_vec() };
        format!("{}\n{}", text, sig.line())
    }
    pub fn inclusion(&self, index: u64, size: u64) -> Vec<[u8; 32]> {
        inclusion_proof(&self.leaves[..size as usize], index as usize)
    }
    pub fn consistency(&self, old: u64, new: u64) -> Vec<[u8; 32]> {
        consistency_proof(&self.leaves[..new as usize], old as usize)
    }
}

/// A witness that cosigns only checkpoints consistent with the last one it cosigned.
pub struct Witness {
    pub name: String,
    key: SecretKey,
    log: VKey,
    last: Option<Checkpoint>,
}

impl Witness {
    pub fn new(name: &str, key: SecretKey, log: VKey) -> Self {
        assert!(valid_key_name(name));
        Witness { name: name.to_string(), key, log, last: None }
    }
    pub fn vkey(&self) -> VKey {
        VKey::new(&self.name, ALG_COSIGNATURE_V1, self.key.public())
    }
    /// Verify the log's signature and consistency with the last cosigned checkpoint,
    /// then return the note with this witness's cosignature appended.
    pub fn cosign(&mut self, note: &str, consistency: &[[u8; 32]], time: u64) -> Result<String, String> {
        let v = verify_checkpoint(note, &self.log.name, &self.log, &[], 0)?;
        let cp = v.checkpoint;
        if let Some(last) = &self.last {
            if !verify_consistency(last.size, cp.size, &last.root, &cp.root, consistency) {
                return Err("checkpoint inconsistent with the last one cosigned".into());
            }
        }
        let mut payload = time.to_be_bytes().to_vec();
        payload.extend_from_slice(&self.key.sign_raw(&cp.cosignature_message(time)));
        let line = NoteSig { name: self.name.clone(), key_id: self.vkey().key_id(), sig: payload }.line();
        self.last = Some(cp);
        Ok(format!("{note}{line}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n).map(|i| leaf_hash(format!("leaf-{i}").as_bytes())).collect()
    }

    #[test]
    fn rfc6962_known_root() {
        // RFC 6962 test vector: the empty tree hash.
        assert_eq!(
            crate::digest::hex(&tree_hash(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn inclusion_and_consistency_exhaustive() {
        let all = leaves(40);
        for n in 1..=all.len() {
            let root = tree_hash(&all[..n]);
            for m in 0..n {
                let p = inclusion_proof(&all[..n], m);
                assert!(verify_inclusion(&all[m], m as u64, n as u64, &p, &root), "incl n={n} m={m}");
                assert!(!verify_inclusion(&all[(m + 1) % n], m as u64, n as u64, &p, &root) || n == 1);
                let mut q = p.clone();
                q.push([1u8; 32]);
                assert!(!verify_inclusion(&all[m], m as u64, n as u64, &q, &root));
            }
            for m in 1..=n {
                let p = consistency_proof(&all[..n], m);
                let r1 = tree_hash(&all[..m]);
                assert!(verify_consistency(m as u64, n as u64, &r1, &root, &p), "cons m={m} n={n}");
                if m < n {
                    let bad = tree_hash(&leaves(m + 1)[1..]);
                    assert!(!verify_consistency(m as u64, n as u64, &bad, &root, &p));
                }
            }
        }
    }

    #[test]
    fn time_bound_is_wth_earliest() {
        let mut log = Log::new("log.example.org/envelope", SecretKey::from_seed(&[1u8; 32]));
        log.append(b"sha256:00");
        let mut ws: Vec<Witness> = (0..3)
            .map(|k| Witness::new(&format!("w{k}.example.org"), SecretKey::from_seed(&[10 + k as u8; 32]), log.vkey()))
            .collect();
        let mut note = log.signed_checkpoint();
        // Witness 0 backdates to time 5; the others sign honestly.
        for (k, t) in [(0usize, 5u64), (1, 1_000), (2, 2_000)] {
            note = ws[k].cosign(&note, &[], t).unwrap();
        }
        let keys: Vec<VKey> = ws.iter().map(|w| w.vkey()).collect();
        let v = verify_checkpoint(&note, &log.origin, &log.vkey(), &keys, 2).unwrap();
        assert_eq!(v.time_bound(1), Some(5));
        assert_eq!(v.time_bound(2), Some(1_000));
        assert_eq!(v.time_bound(3), Some(2_000));
        assert_eq!(v.time_bound(4), None);
        let _ = &mut ws;
    }

    #[test]
    fn checkpoint_witness_flow() {
        let mut log = Log::new("log.example.org/envelope", SecretKey::from_seed(&[1u8; 32]));
        let mut w = Witness::new("witness.example.org/w1", SecretKey::from_seed(&[2u8; 32]), log.vkey());
        log.append(b"sha256:00");
        let n1 = w.cosign(&log.signed_checkpoint(), &[], 1_800_000_000).unwrap();
        let v = verify_checkpoint(&n1, &log.origin, &log.vkey(), &[w.vkey()], 1).unwrap();
        assert_eq!(v.time_bound(1), Some(1_800_000_000));
        // A second name for the same witness key does not count twice.
        let alias = VKey::new("witness.example.org/alias", ALG_COSIGNATURE_V1, w.vkey().key);
        assert!(verify_checkpoint(&n1, &log.origin, &log.vkey(), &[w.vkey(), alias], 2).is_err());
        // vkey round trip, including keys whose base64 contains '+'
        for b in 0u8..=40 {
            let v = VKey::new("n.example/x", ALG_ED25519, SecretKey::from_seed(&[b; 32]).public());
            assert_eq!(VKey::parse(&v.encode()).unwrap(), v);
        }
        assert_eq!(VKey::parse(&w.vkey().encode()).unwrap(), w.vkey());
        assert_eq!(VKey::parse(&log.vkey().encode()).unwrap(), log.vkey());
        // growth with consistency
        log.append(b"sha256:01");
        log.append(b"sha256:02");
        let proof = log.consistency(1, 3);
        assert!(w.cosign(&log.signed_checkpoint(), &proof, 1_800_000_100).is_ok());
        // a forked log is refused
        let mut fork = Log::new("log.example.org/envelope", SecretKey::from_seed(&[1u8; 32]));
        fork.append(b"sha256:ff");
        fork.append(b"sha256:fe");
        fork.append(b"sha256:fd");
        fork.append(b"sha256:fc");
        assert!(w.cosign(&fork.signed_checkpoint(), &fork.consistency(3, 4), 1_800_000_200).is_err());
        // threshold not met
        assert!(verify_checkpoint(&log.signed_checkpoint(), &log.origin, &log.vkey(), &[w.vkey()], 1).is_err());
        // tampered size
        let bad = n1.replacen("\n1\n", "\n2\n", 1);
        assert!(verify_checkpoint(&bad, &log.origin, &log.vkey(), &[w.vkey()], 0).is_err());
    }
}
