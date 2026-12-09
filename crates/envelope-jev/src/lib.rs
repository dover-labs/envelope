//! TypeSafe Jev v1 (`ns = "jev"`, `major = 1`) domain profile for Envelope v1.
//!
//! Modules:
//! - [`q4`]: Q4 shift-and-add evaluator and deterministic Q8 logit classifier
//! - [`asic`]: `hardwired-asic/1` X.509 DER photomask & security fuse attestation verifier
//! - [`profile`]: [`profile::JevV1`] implementing [`envelope::profile::Profile`]

pub mod asic;
pub mod profile;
pub mod q4;
