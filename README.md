# Envelope

Envelope defines a format for signed, chained, anchored, and attested evidence.

## Scope

- **Core (`crates/envelope`, `spec/v1.md`):** Canonical JSON, SHA-256 digests, Merkle proofs, strict Ed25519 signatures, signed bundles, witness logs, chain-anchor host requirements, and AWS Nitro attestation verification.
- **CLI (`crates/envelope-cli`):** Runs `canonical`, `digest`, `keygen`, `batch`, and `verify`.
- **TypeSafe Jev v1 (`crates/envelope-jev`, `spec/jev-v1.md`, `c/jev_q4.h`):** Evaluates checked Q4 shift-and-add gates (`ns = "jev"`). Verifies CA-pinned X.509 Ed25519 `hardwired-asic/1` chains and 10 Rust and C99 golden vectors.
- **Lean 4 Q4 Lemmas (`spec/proofs/JevQ4ShiftAdd.lean`):** Checks 2 theorems (0 `sorry`) for Q4 shift-and-add equivalence and calibration-band order.
- **Conformance (`conformance/check.py`):** Verifies the core vector suite from `spec/v1.md`.

## Layout

| Path | Contents |
| :--- | :--- |
| `spec/v1.md` | Envelope v1 specification |
| `spec/jev-v1.md` | TypeSafe Jev v1 profile specification |
| `spec/proofs/` | Lean 4 lemmas (`JevQ4ShiftAdd.lean`) |
| `crates/envelope` | Rust reference core |
| `crates/envelope-cli` | CLI verifier and batch tool |
| `crates/envelope-jev` | TypeSafe Jev v1 profile crate |
| `crates/envelope-vectors` | Core vector generator and parity checker |
| `c/` | ISO C99 Q4 verifier (`jev_q4.h`) and tests |
| `schemas/` | Closed JSON Schemas (`jev-v1`) |
| `testvectors/` | Core vectors (`v1`) and Jev Q4 golden vectors (`jev-v1`) |
| `conformance/` | Python conformance checker (`requirements.txt`) |

## Verification

Run these commands from the repository root:

```bash
cargo test --workspace --release
cargo run --release -p envelope-vectors -- check testvectors/v1
pip install -r conformance/requirements.txt && python3 conformance/check.py
cc -std=c99 -O3 -Wall -Wextra -Werror -DNDEBUG -Ic c/test_jev_q4.c -o /tmp/test_jev_q4 && /tmp/test_jev_q4
lean spec/proofs/JevQ4ShiftAdd.lean
```

## Boundaries

- Anchoring detects history tampering after commitment. It does not prove sensor honesty.
- Hardware and TEE attestations label input provenance. They do not prevent physical hardware attacks.
- Reference code is unaudited unless `CHANGELOG.md` lists a signed audit report.

## Optional Rails

Opt-in agentic, HTTP API, chain-anchor, content-addressed storage, attestation, and metering adapters live under [`rails/`](rails/README.md). Core Rust, C99, and Lean 4 verifiers remain offline and zero-dependency.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
