# Changelog (`envelope`)

## [1.0.0-rc1] - 2026-12-08

### Added
- Envelope v1 core (`spec/v1.md`), CLI, chain-agnostic anchor and enclave registry requirements, and Python conformance suite.
- TypeSafe Jev v1 profile (`spec/jev-v1.md`, `crates/envelope-jev`, `schemas/jev-v1/jev-v1.schema.json`).
- CA-pinned Ed25519 X.509 `hardwired-asic/1` verification, checked Q4 shift-and-add evaluation (Rust and ISO C99), and 10 golden vectors.
- Lean 4 lemmas in `spec/proofs/JevQ4ShiftAdd.lean` (2 theorems, 0 `sorry`).
- CI workflow for Rust, vector parity, ISO C99 (`-DNDEBUG`), Python conformance, and Lean 4.
