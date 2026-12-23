# TypeSafe Jev Profile, Version 1 (`ns = "jev"`, `major = 1`)

Status: `v1.0.0-rc1`. Key words `MUST`, `MUST NOT`, `SHOULD`, and `MAY` follow RFC 2119.

| Companion | Location |
| :--- | :--- |
| Envelope base specification | `spec/v1.md` |
| Rust reference crate | `crates/envelope-jev` |
| ISO C99 Q4 evaluator | `c/jev_q4.h` |
| JSON Schema | `schemas/jev-v1/jev-v1.schema.json` |
| Q4 golden vectors | `testvectors/jev-v1/q4_golden_vectors.tsv` |
| Lean 4 Q4 lemmas | `spec/proofs/JevQ4ShiftAdd.lean` |

## 1. Scope

TypeSafe Jev v1 defines an Envelope v1 domain profile (`ns = "jev"`, `major = 1`).
It specifies integer classifier records, bundles, result attestations, Q4 shift-and-add evaluation, and CA-pinned `hardwired-asic/1` attestations.

All encoding, canonical JSON, digest, Merkle, signature, and strict-input rules inherit from `spec/v1.md`.
The domain prefix is `jev/v1/`.

## 2. Profile Registration

| Item | Value |
| :--- | :--- |
| Namespace, major | `jev`, `1` |
| Atomic record container | `jev.gate-result/1` (kind `gate-result`, signature member `sig`) |
| Bundle container | `jev.bundle/1` (id member `bundle_id`, kind `bundle`) |
| Parameter document | `jev.classifier-ref/1` (kind `classifier-ref`) |
| Engine | `jev-eval/1` |
| Allowed `source_classes` | `hardwired-asic`, `tee-enclave`, `wasm-det`, `zkvm-proof` |

## 3. Record Schemas

Every schema is closed. Verifiers MUST reject unknown members.

### 3.1 Classifier Reference (`jev.classifier-ref/1`)

```
{
  "schema": "jev.classifier-ref/1",
  "classifier_id": "sha256:...",
  "name": "<[a-z0-9-]{1,64}>",
  "version": <int >= 1>,
  "topology_class": "<non-empty string>",
  "parameter_count": <int >= 1>,
  "weights_digest": "sha256:...",
  "mask_digest": "sha256:..." | null,
  "vocabulary": ["<distinct non-empty ASCII>", ...],
  "calibration_thresholds": {
    "tier_a_min_margin_q8": <0..255>,
    "tier_b_min_margin_q8": <0..255>
  },
  "created_at": "<RFC 3339 UTC>"
}
```

- `vocabulary` MUST contain at least 2 distinct non-empty ASCII strings.
- `tier_a_min_margin_q8` MUST be greater than or equal to `tier_b_min_margin_q8`.
- `classifier_id` MUST equal `digest("jev", 1, "classifier-ref", record without classifier_id)`.

### 3.2 Gate Result (`jev.gate-result/1`)

```
{
  "schema": "jev.gate-result/1",
  "classifier_ref": "sha256:...",
  "input_digest": "sha256:...",
  "discriminant": <0..65535>,
  "enum_output": "<non-empty ASCII>",
  "confidence_q8": <0..255>,
  "margin_q8": <0..255>,
  "calibration_band": "TIER_A_HIGH_CERTAINTY" | "TIER_B_MODERATE_CERTAINTY" | "TIER_C_LOW_CONFIDENCE",
  "hardware_execution_cycles": <0..4294967295> | null,
  "observed_at": "<RFC 3339 UTC>",
  "sig"?: { "alg": "ed25519", "key_id": "ed25519:...", "value": "<b64>" }
}
```

When verified against a `jev.classifier-ref/1` parameter document:
- `classifier_ref` MUST equal `classifier_id`.
- `enum_output` MUST equal `vocabulary[discriminant]`.
- `calibration_band` MUST equal the band derived from `margin_q8` and `calibration_thresholds` (sec. 4.3).
- Committed record ID is `digest("jev", 1, "gate-result", record without sig)`.

### 3.3 Bundle (`jev.bundle/1`)

Bundle wrapper: `{ "bundle_id", "body", "signature" }`.
Body members: `schema`, `created_at`, `emitter: { key_id }`, `classifier: { id, digest }`, `engine: "jev-eval/1"`, `window: { start, end }`.
Additional body members: `results: { count, root, inline }`, `summary`, `source_classes`, `limitations`, `prev`.

- `source_classes` MUST be sorted, unique, and drawn from sec. 2.
- `limitations` MUST begin with all 8 verbatim clauses in sec. 6.
- Inline `jev.gate-result/1` records MUST satisfy `window.start <= observed_at < window.end`.
- Inline records MUST appear in strictly increasing `(observed_at, input_digest, record_id)` order.
- `jev-eval/1` recomputes `summary` as a map from each inline record `enum_output` to its count.

### 3.4 Result Attestation (`jev.result/1`)

```
{
  "schema": "jev.result/1",
  "subject_id": "sha256:...",
  "classifier_digest": "sha256:...",
  "window": { "start": "<RFC 3339 UTC>", "end": "<RFC 3339 UTC>" },
  "discriminant": <0..65535>,
  "enum_output": "<non-empty ASCII>",
  "status": "<non-empty string>",
  "trust_level": <0..255>,
  "properties": ["<sorted property names>", ...],
  "policy_digest": "sha256:...",
  "anchor": {
    "log": { "type": "<string>", "id": "<string>" },
    "anchored_root": "sha256:...",
    "time_bound": "<RFC 3339 UTC>"
  }
}
```

Compute its digest as `digest("jev", 1, "result", record)`.

## 4. Q4 Shift-and-Add Evaluator (`shift-add-tree/q4`)

Evaluation uses integer arithmetic only. Implementations MUST NOT use floating-point operations.

### 4.1 Shift-and-Add Multiplication and Matrix-Vector Product

Weights `w` are signed 4-bit integers in `[-8, 7]`. Verifiers MUST reject any weight outside `[-8, 7]`.
Compute `shift_add_mul(x, w)` over signed 64-bit integers using checked doubling (`x + x`), addition, subtraction, and negation only.
Any intermediate or final overflow in `shift_add_mul` or accumulator addition `acc + term` MUST fail closed and return an error.

Given input vector `x[0..cols]` (`int32_t`), weight matrix `W[rows * cols]` (`int8_t`), and `bias[0..rows]` (`int64_t`):

```
y[r] = bias[r] + sum_{c=0..cols-1} shift_add_mul((int64_t)x[c], W[r * cols + c])
```

### 4.2 Fixed-Point Q8 Logit Classification

Input `logits_q8` MUST have length in `[2, 65535]`.
1. Select `best_idx` with maximum `logits_q8[i]`. Break ties by smallest index.
2. For each `i`, compute `delta = logits_q8[i] - best_val` (clamped at `-16 * 177 = -2832` without signed overflow).
3. Compute `w_i = exp_neg_q8_to_q16(delta)`:
   - If `delta <= -2832`, return `0`.
   - Set `neg = -delta`, `k = neg / 177`, `r = neg % 177`.
   - Compute `t1 = r << 8`, `t2 = (r * r) >> 1`, `t3 = (r * r * r) / (6 * 256)`.
   - Compute `poly = sat_sub(sat_sub(65536, t1) + t2, t3)` and return `poly >> k`.
4. Let `sum_w = sum(w_i)`. Fail closed if `sum_w == 0`.
5. Let `w_max = w[best_idx]` and `w_second = max_{i != best_idx} w[i]`.
6. Compute:
   - `confidence_q8 = min(255, floor((w_max * 256) / sum_w))`
   - `margin_q8 = min(255, floor((sat_sub(w_max, w_second) * 256) / sum_w))`

### 4.3 Calibration Bands

- If `margin_q8 >= tier_a_min_margin_q8`: `TIER_A_HIGH_CERTAINTY` (`0`)
- Else if `margin_q8 >= tier_b_min_margin_q8`: `TIER_B_MODERATE_CERTAINTY` (`1`)
- Else: `TIER_C_LOW_CONFIDENCE` (`2`)

## 5. Hardwired Silicon Attestation (`hardwired-asic/1`)

An `envelope.attestation/1` record with `type = "hardwired-asic/1"` MUST satisfy all checks below. Any failure returns `Invalid`.

1. **Binding:** `binding` MUST be `"enclave-key"`. `enclave_sig` MUST be a 64-byte strict Ed25519 signature.
2. **Evidence format:** `evidence` MUST be a canonical DER `SEQUENCE` of 2 to 6 X.509 v3 certificates `[root_ca, ..., device_leaf]`. Zero trailing bytes are allowed. Each certificate MUST be at most 4096 bytes.
3. **Pinned root:** `trusted_roots` MUST be non-empty. `chain[0]` MUST match one entry in `trusted_roots` byte for byte.
4. **Chain checks:** At `observed_at` (Unix seconds):
   - Every certificate MUST be valid at `observed_at`.
   - Every CA certificate (`i < n - 1`) MUST have critical `BasicConstraints` with `ca = true` and `KeyUsage` `keyCertSign`.
   - Every CA certificate MUST satisfy `pathLenConstraint`.
   - The leaf certificate (`i == n - 1`) MUST NOT have `ca = true` or `pathLenConstraint`. It MUST have `KeyUsage` `digitalSignature`.
   - For every `i > 0`, `cert[i].issuer` MUST equal `cert[i - 1].subject`.
   - For every `i > 0`, `signatureAlgorithm` MUST be Ed25519 (`1.3.101.112`) with absent parameters. The strict Ed25519 signature over `tbsCertificate` MUST verify under `cert[i - 1]`.
5. **Mandatory leaf OID extensions:** Experimental profile OIDs under `1.3.6.1.3` (`iso.org.dod.internet.experimental`). Each MUST appear once:
   - `1.3.6.1.3.20261.1`: 32-byte raw SHA-256 `mask_digest`, equal to expected `mask_digest`.
   - `1.3.6.1.3.20261.2`: non-empty silicon serial / PUF bytes.
   - `1.3.6.1.3.20261.3`: 1-byte security fuse mask with bits `0x07` set. Bit 0 disables JTAG, bit 1 disables scan chains, and bit 2 disables weight override.
6. **Device signature:** The leaf Ed25519 public key MUST strictly verify `enclave_sig` over `envelope/v1/enclave-sig || 0x00 || ascii(subject)`.

## 6. Mandatory Limitations

Every `jev.bundle/1` MUST begin `limitations` with the 4 base Envelope clauses (`spec/v1.md` sec. 14) followed verbatim by these 4 clauses:

1. `A TypeSafe Jev decision classification reflects a statistical mapping from input representations to discrete output tokens under frozen model parameters. It does not constitute a legal finding, judicial ruling, or factual certification.`
2. `Hardwired silicon execution guarantees that model weights have not been modified post-fabrication and that execution followed declared shift-and-add topology. It does not guarantee that the training dataset was unbiased or that the classifier is free from domain specification errors.`
3. `Confidence scores and calibration bands represent model-internal probability distributions and margin deltas. They do not represent real-world error probabilities when inputs diverge from the training distribution.`
4. `The assignment of administrative consequences to classifier discriminants is governed entirely by downstream smart contracts and administrative protocols. The Jev profile establishes evidence of classification, never the consequence of a decision.`
