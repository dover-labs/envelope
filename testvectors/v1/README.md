# Envelope Test Vectors, Version 1

This directory holds conformance test vectors for `../../spec/v1.md`.
A conforming implementation reproduces every value here.

Run these commands to regenerate or verify vectors:

```bash
cargo run -p envelope-vectors -- write testvectors/v1
cargo run -p envelope-vectors -- check testvectors/v1
```

Each JSON file uses pretty-printed JSON with sorted keys.
Compare canonical bytes (spec sec. 2.2), not raw file bytes, when a vector is a JSON value.

## Keys (`keys.json`)

`keys.json` stores public Ed25519 test seeds for each party.
Do not use these seeds for production evidence.

| Name | Role |
| :--- | :--- |
| `producer` | Signs records and bundles |
| `cosigner_a`, `cosigner_b` | Co-signers |
| `outsider` | Unpinned key |
| `log` | Envelope-log key, origin `log.example.org/envelope-conformance` |
| `witness_0` to `witness_2` | Witnesses, names `witness-<i>.example.org` |
| `enclave` | Enclave key in synthetic Nitro documents (seed = SHA-256 of `enclave`) |

## Demo Profile (`ns = "demo"`, `major = 1`)

Scenario vectors use this profile for conformance tests only.

### Record Schema (`demo.note/1`)

Container: signed record with members `sig` and `sig_set` and kind `note`.
Apart from `sig` or `sig_set`, each note has exactly:

- `schema`: `"demo.note/1"`
- `text`: string
- `n`: integer `>= 0`

### Bundle Schema (`demo.batch/1`)

The id member is `id` and the bundle kind is `batch`.
The body has exactly these members:

| Member | Content | Role (spec sec. 5.3) |
| :--- | :--- | :--- |
| `schema` | `"demo.batch/1"` | schema |
| `created_at` | timestamp | created_at |
| `producer` | `{key_id}` | `producer.key_id` is the producer key |
| `window` | `{start, end}` | window |
| `records` | `{count, root, inline}` | records |
| `result` | `{sum}` as decimal string | result |
| `limitations` | `["Demo profile: for conformance testing only."]` | limitations |
| `prev` | id or `null` | prev |

- **Committed records:** Inline records are unsigned notes without `sig` or `sig_set`. Each record id is `digest("demo", 1, "note", record)`. Records appear in strictly increasing string order by id.
- **Engine:** `result.sum` equals the sum of `n` across all inline records as a decimal string. This profile has no parameter document, so `profile.digest` is `skipped`. Reproduction runs when records are inline.
- **Hardware inputs:** `inputs_attested` is `not_applicable`.
- **Profile limitation:** `Demo profile: for conformance testing only.`

## Files

| File | Contents |
| :--- | :--- |
| `encoding.json` | `accept`: input text and canonical form. `reject`: base64 input bytes that strict input (sec. 2.6) rejects, with reason. |
| `digest.json` | `(ns, major, kind, value)` inputs and digests. |
| `merkle.json` | 9 leaves under `envelope/v1/`: plain roots (0-9), counted roots (1-9), all proofs, and one malleability case (sec. 3.4-3.5). |
| `signatures.json` | Public keys, domains, ids, messages, signatures, and expected validity. Covers non-canonical `S`, small-order keys, wrong domains, and non-canonical base64. |
| `tlog.json` | RFC 6962 inclusion and consistency proofs for 7 leaves. Includes a 3-witness checkpoint (1 backdated), time bounds (`w` = 1, 2, 3), and a tampered note. |
| `attestation/nitro-aws-real.json` | Two AWS Nitro documents from the Sui test suite (Mysten Labs, Apache-2.0). Each chain verifies at document time and fails one day later. The first is a debug enclave. |
| `attestation/nitro-synthetic.json` | Synthetic documents under a test root (`tools/make_nitro_fixture.py`): `report_data`, `enclave_key` with `enclave_sig_b64`, `debug_enclave`, `wrong_subject`, and `expired_leaf`. |
| `cases/NN-*.json` | Full verification scenarios. |

## Scenario Files (`cases/`)

Cases 01-22 contain a subject, `pinned_keys`, and optional `prev`, `sidecar`, and `policy` fields.
When `nitro_test_root` is `true`, the verifier accepts the test root alongside the AWS root.
The `expect` object holds:

- `subject`, `valid`, `level` (`null` if none), `policy` (`null` without a policy), and `unresolved_signers`.
- `properties`, each `"true"`, `"false"`, or `"not_applicable"`.
- `checks`: ordered list of `[name, status]`. Comparison omits informative detail strings.

Additional cases:

- **Case 23:** Checks a full chain and a truncated chain against an independent list of anchored ids.
- **Case 24:** Derives a result attestation (sec. 16) with subject `{"text": "signed note"}`, status `"recorded"`, `window: null`, and `profile_digest: null`.
- **Case 25:** Provides a record id and its signed-form id (sec. 5.1).

Every resolved key has class `pinned`.
