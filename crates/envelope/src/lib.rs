//! Envelope v1 core library (`spec/v1.md`).
//!
//! Modules:
//! - [`json`]: strict parsing and canonical encoding (sec. 2)
//! - [`digest`], [`merkle`]: digests, identifiers, Merkle roots, and proofs (sec. 3)
//! - [`keys`]: Ed25519 keys and domain-separated signatures (sec. 4)
//! - [`container`]: signed records and bundles (sec. 5)
//! - [`anchor`], [`tlog`]: anchor receipts and witnessed logs (sec. 7-8)
//! - [`attestation`]: attestations (sec. 9), with AWS Nitro under the `nitro` feature
//! - [`cosign`], [`sidecar`]: co-signatures and sidecars (sec. 10-11)
//! - [`policy`], [`verify`]: chains, properties, levels, policy, and verification (sec. 6, 12-13)
//! - [`profile`]: domain-profile interface (sec. 15)

pub mod json;
pub mod digest;
pub mod merkle;
pub mod keys;
pub mod profile;
pub mod container;
pub mod tlog;
pub mod policy;
pub mod anchor;
pub mod cosign;
pub mod sidecar;
pub mod attestation;
#[cfg(feature = "nitro")]
pub mod nitro;
pub mod verify;
